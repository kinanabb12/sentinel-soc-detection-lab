"""Load the Sentinel rule files and run a Python equivalent of each query.

This is NOT a KQL engine. Each function below re-implements one query so its
logic can be tested without a Sentinel workspace. Thresholds are read from the
`let` statements inside the KQL, so the two versions cannot drift apart on values.
The query text itself still has to be run in Sentinel or Azure Data Explorer.
"""

import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import yaml

_LET = re.compile(r"^let (\w+) = (.+);\s*$", re.M)
_TIMESPAN = re.compile(r"^(\d+)([mhd])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


@dataclass(frozen=True)
class Alert:
    rule: str
    entity: str
    start: datetime
    end: datetime
    details: str


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def parameters(query: str) -> dict:
    """Read numeric, timespan and dynamic([...]) constants from a KQL query."""
    found = {}
    for name, raw in _LET.findall(query):
        span = _TIMESPAN.match(raw)
        if span:
            found[name] = timedelta(**{_UNITS[span[2]]: int(span[1])})
        elif raw.isdigit():
            found[name] = int(raw)
        elif raw.startswith("dynamic(") and raw.endswith(")"):
            found[name] = json.loads(raw[8:-1])
    return found


def load_rules(folder: Path) -> dict[str, dict]:
    return {path.stem: yaml.safe_load(path.read_text(encoding="utf-8"))
            for path in sorted(folder.glob("*.yaml"))}


def _bin(when: datetime, size: timedelta) -> datetime:
    """Same fixed buckets as KQL bin() for sizes that divide a day evenly."""
    midnight = when.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight + (when - midnight) // size * size


def _with_result(signins: list[dict], result: str) -> list[tuple[datetime, dict]]:
    return [(parse_time(r["TimeGenerated"]), r) for r in signins if r["ResultType"] == result]


def brute_force(signins, audits, p):
    groups = defaultdict(list)
    for when, row in _with_result(signins, "50126"):
        groups[(row["UserPrincipalName"], row["IPAddress"], _bin(when, p["window"]))].append(when)
    return [Alert("brute_force", user, min(times), max(times), f"{len(times)} failures from {ip}")
            for (user, ip, _), times in groups.items() if len(times) >= p["failureThreshold"]]


def success_after_failures(signins, audits, p):
    failures = defaultdict(list)
    for when, row in _with_result(signins, "50126"):
        failures[(row["UserPrincipalName"], row["IPAddress"])].append(when)
    first = {}
    for when, row in sorted(_with_result(signins, "0"), key=lambda item: item[0]):
        key = (row["UserPrincipalName"], row["IPAddress"])
        recent = [t for t in failures[key] if when - p["lookback"] <= t <= when]
        if len(recent) >= p["failureThreshold"] and key not in first:
            first[key] = Alert("success_after_failures", key[0], min(recent), when,
                               f"success from {key[1]} after {len(recent)} failures")
    return list(first.values())


def password_spray(signins, audits, p):
    groups = defaultdict(list)
    for when, row in _with_result(signins, "50126"):
        groups[(row["IPAddress"], _bin(when, p["window"]))].append((when, row["UserPrincipalName"]))
    alerts = []
    for (ip, _), rows in groups.items():
        users = {user for _, user in rows}
        if len(users) >= p["userThreshold"]:
            times = [when for when, _ in rows]
            alerts.append(Alert("password_spray", ip, min(times), max(times),
                                f"{len(users)} accounts, {len(rows)} failures"))
    return alerts


def distance_km(a: dict, b: dict) -> float:
    """Great-circle distance. KQL uses an ellipsoid, so results differ by under 1%."""
    lat1, lon1, lat2, lon2 = map(math.radians, (a["latitude"], a["longitude"], b["latitude"], b["longitude"]))
    h = (math.sin((lat2 - lat1) / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2)
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


def impossible_travel(signins, audits, p):
    by_user = defaultdict(list)
    for when, row in sorted(_with_result(signins, "0"), key=lambda item: item[0]):
        by_user[row["UserPrincipalName"]].append((when, row))
    alerts = []
    for user, rows in by_user.items():
        for (before, a), (after, b) in zip(rows, rows[1:]):
            km = distance_km(a["LocationDetails"]["geoCoordinates"], b["LocationDetails"]["geoCoordinates"])
            hours = (after - before) / timedelta(hours=1)
            if km >= p["minDistanceKm"] and km > p["maxSpeedKmh"] * hours:
                alerts.append(Alert("impossible_travel", user, before, after,
                                    f"{a['Location']} to {b['Location']}, {km:.0f} km in {hours:.1f} h"))
    return alerts


def privileged_role(signins, audits, p):
    alerts = []
    for row in audits:
        if row["OperationName"] != "Add member to role" or row["Result"].lower() != "success":
            continue
        for target in row["TargetResources"]:
            for change in target["modifiedProperties"]:
                role = (change["newValue"] or "").strip('"')
                if change["displayName"] == "Role.DisplayName" and role in p["privilegedRoles"]:
                    when, actor = parse_time(row["TimeGenerated"]), row["InitiatedBy"]["user"]
                    alerts.append(Alert("privileged_role", actor["userPrincipalName"], when, when,
                                        f"{role} granted to {target['userPrincipalName']} from {actor['ipAddress']}"))
    return alerts


IMPLEMENTATIONS = {f.__name__: f for f in (brute_force, success_after_failures, password_spray,
                                           impossible_travel, privileged_role)}


def run_all(rules: dict[str, dict], signins: list[dict], audits: list[dict]) -> list[Alert]:
    alerts = []
    for name, rule in rules.items():
        alerts += IMPLEMENTATIONS[name](signins, audits, parameters(rule["query"]))
    return sorted(alerts, key=lambda a: (a.start, a.rule, a.entity))
