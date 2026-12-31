"""Create synthetic sign-in and audit logs with known attacks hidden inside.

Column names follow the Microsoft Sentinel SigninLogs and AuditLogs tables.
All users are invented and external addresses are RFC 5737 documentation ranges.
The seed is fixed, so the data and every published result can be reproduced.
"""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DOMAIN = "contoso.example"
START = datetime(2026, 11, 2, tzinfo=timezone.utc)
DAYS = 7
PLACES = {
    "dubai": ("AE", "Dubai", 25.2048, 55.2708),
    "london": ("GB", "London", 51.5072, -0.1276),
    "nairobi": ("KE", "Nairobi", -1.2921, 36.8219),
    "saopaulo": ("BR", "Sao Paulo", -23.5505, -46.6333),
}
STAFF = ["amina.yusuf", "brian.otieno", "chen.wei", "dalia.haddad", "elena.rossi", "farid.khan",
         "grace.njeri", "hugo.martin", "ines.costa", "jonas.berg", "khadija.ali", "liam.murphy",
         "maya.patel", "noah.kim", "omar.saleh"]
IT_ADMIN = "it.admin"
OFFICE_IP, VPN_IP = "192.0.2.10", "192.0.2.200"
RESULTS = {"0": "Success", "50126": "Invalid username or password"}


def upn(name: str) -> str:
    return f"{name}@{DOMAIN}"


def stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def signin(when: datetime, name: str, ip: str, place: str, result: str = "0",
           app: str = "Office 365 Exchange Online", agent: str = "Mozilla/5.0") -> dict:
    country, city, latitude, longitude = PLACES[place]
    return {
        "TimeGenerated": stamp(when), "UserPrincipalName": upn(name), "IPAddress": ip,
        "Location": country,
        "LocationDetails": {"city": city, "countryOrRegion": country,
                            "geoCoordinates": {"latitude": latitude, "longitude": longitude}},
        "ResultType": result, "ResultDescription": RESULTS[result],
        "AppDisplayName": app, "UserAgent": agent,
    }


def role_added(when: datetime, actor: str, ip: str, target: str, role: str) -> dict:
    return {
        "TimeGenerated": stamp(when), "OperationName": "Add member to role",
        "Category": "RoleManagement", "Result": "success",
        "InitiatedBy": {"user": {"userPrincipalName": upn(actor), "ipAddress": ip}},
        "TargetResources": [{"type": "User", "userPrincipalName": upn(target), "modifiedProperties": [
            {"displayName": "Role.ObjectID", "oldValue": None, "newValue": "\"synthetic-role-id\""},
            {"displayName": "Role.DisplayName", "oldValue": None, "newValue": f"\"{role}\""}]}],
    }


def scenario(key: str, kind: str, rules: list[str], entity: str, start: datetime, end: datetime,
             note: str) -> dict:
    """Ground truth: what happened, and which rules ought to notice it."""
    return {"id": key, "kind": kind, "expected_rules": rules, "entity": entity,
            "start": stamp(start), "end": stamp(end), "note": note}


def build(seed: int = 42) -> tuple[list[dict], list[dict], list[dict]]:
    """Return (sign-in rows, audit rows, ground truth)."""
    rng = random.Random(seed)
    signins, audits, truth = [], [], []

    # Ordinary work: two sign-ins per weekday from the office, some with a typing mistake.
    for day in range(DAYS):
        if (START + timedelta(days=day)).weekday() >= 5:
            continue
        for name in [*STAFF, IT_ADMIN]:
            for hour in (5, 10):  # 09:00 and 14:00 in Dubai
                when = START + timedelta(days=day, hours=hour, seconds=rng.randrange(3600))
                if rng.random() < 0.12:
                    signins.append(signin(when - timedelta(seconds=15), name, OFFICE_IP, "dubai", "50126"))
                signins.append(signin(when, name, OFFICE_IP, "dubai"))

    def day(offset: int, hour: int, minute: int = 0) -> datetime:
        return START + timedelta(days=offset, hours=hour, minutes=minute)

    # S1: brute force on maya.patel, successful sign-in, then a privileged role is granted.
    first, attacker, agent = day(2, 11, 41), "203.0.113.45", "python-requests/2.32"
    for i in range(36):
        signins.append(signin(first + timedelta(seconds=14 * i), "maya.patel", attacker, "saopaulo",
                              "50126", agent=agent))
    success = first + timedelta(seconds=14 * 36)
    signins.append(signin(success, "maya.patel", attacker, "saopaulo", agent=agent))
    signins.append(signin(success + timedelta(minutes=4), "maya.patel", attacker, "saopaulo",
                          app="Azure Portal", agent=agent))
    granted = success + timedelta(minutes=9)
    audits.append(role_added(granted, "maya.patel", attacker, "maya.patel", "Global Administrator"))
    truth.append(scenario("S1", "malicious",
                          ["brute_force", "success_after_failures", "impossible_travel", "privileged_role"],
                          upn("maya.patel"), first, granted, "Account takeover and privilege escalation"))

    # S2: password spray across 14 accounts, none successful.
    first = day(3, 8, 5)
    for i, name in enumerate(STAFF[:14]):
        signins.append(signin(first + timedelta(minutes=2 * i), name, "198.51.100.23", "london", "50126"))
    truth.append(scenario("S2", "malicious", ["password_spray"], "198.51.100.23", first,
                          first + timedelta(minutes=26), "Password spray, no account compromised"))

    # S3: a patient spray, one account every 40 minutes. Built to evade the threshold.
    first = day(5, 0, 10)
    for i, name in enumerate(STAFF[:12]):
        signins.append(signin(first + timedelta(minutes=40 * i), name, "198.51.100.77", "london", "50126"))
    truth.append(scenario("S3", "malicious", ["password_spray"], "198.51.100.77", first,
                          first + timedelta(minutes=440), "Low-and-slow password spray"))

    # B1: a user forgets a password. Four failures, then success.
    first = day(1, 6, 30)
    for i in range(4):
        signins.append(signin(first + timedelta(seconds=25 * i), "hugo.martin", OFFICE_IP, "dubai", "50126"))
    signins.append(signin(first + timedelta(minutes=3), "hugo.martin", OFFICE_IP, "dubai"))
    truth.append(scenario("B1", "benign", [], upn("hugo.martin"), first, first + timedelta(minutes=3),
                          "Forgotten password"))

    # B2: the corporate VPN exits in London, so a user appears to jump from Dubai and back.
    first = day(3, 7, 30)
    signins.append(signin(first, "elena.rossi", VPN_IP, "london"))
    truth.append(scenario("B2", "benign", [], upn("elena.rossi"), first, first + timedelta(hours=4),
                          "Corporate VPN exit in another country"))

    # B3: real travel. Dubai on Thursday, Nairobi on Saturday.
    first = day(5, 9)
    signins.append(signin(first, "grace.njeri", "192.0.2.140", "nairobi"))
    truth.append(scenario("B3", "benign", [], upn("grace.njeri"), first, first, "Genuine business travel"))

    # B4: an approved administrator change. The rule should fire; an analyst closes it.
    first = day(1, 9, 15)
    audits.append(role_added(first, IT_ADMIN, OFFICE_IP, "omar.saleh", "Security Administrator"))
    truth.append(scenario("B4", "benign", ["privileged_role"], upn(IT_ADMIN), first, first,
                          "Approved role change (benign positive)"))

    order = lambda row: (row["TimeGenerated"], json.dumps(row, sort_keys=True))
    return sorted(signins, key=order), sorted(audits, key=order), truth


def write(folder: Path) -> dict[str, int]:
    folder.mkdir(parents=True, exist_ok=True)
    signins, audits, truth = build()
    for name, rows in (("SigninLogs.json", signins), ("AuditLogs.json", audits)):
        text = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    (folder / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {"signins": len(signins), "audits": len(audits), "scenarios": len(truth)}
