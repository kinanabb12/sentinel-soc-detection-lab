import re
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soclab import generate
from soclab.__main__ import load, timeline
from soclab.evaluate import evaluate, to_markdown
from soclab.rules import IMPLEMENTATIONS, load_rules, parameters, run_all

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "detections")
NOON = datetime(2026, 11, 4, 12, tzinfo=timezone.utc)


def fire(name, signins=(), audits=()):
    return IMPLEMENTATIONS[name](list(signins), list(audits), parameters(RULES[name]["query"]))


def tries(count, result="50126", user=None, step=5, ip="203.0.113.9", place="dubai", start=NOON):
    return [generate.signin(start + timedelta(seconds=step * i), user or f"user{i}", ip, place, result)
            for i in range(count)]


class RuleFileTests(unittest.TestCase):
    def test_every_rule_has_a_tested_implementation(self):
        self.assertEqual(set(RULES), set(IMPLEMENTATIONS))

    def test_required_sentinel_fields(self):
        ids = set()
        for name, rule in RULES.items():
            with self.subTest(rule=name):
                ids.add(uuid.UUID(rule["id"]))
                self.assertIn(rule["severity"], {"Informational", "Low", "Medium", "High"})
                self.assertEqual((rule["kind"], rule["triggerOperator"], rule["triggerThreshold"]), ("Scheduled", "gt", 0))
                self.assertTrue(rule["tactics"])
                for technique in rule["relevantTechniques"]:
                    self.assertRegex(technique, r"^T\d{4}(\.\d{3})?$")
                self.assertTrue(rule["queryFrequency"] and rule["queryPeriod"])
        self.assertEqual(len(ids), len(RULES))

    def test_mapped_entities_exist_in_the_query(self):
        for name, rule in RULES.items():
            for entity in rule["entityMappings"]:
                for field in entity["fieldMappings"]:
                    with self.subTest(rule=name, column=field["columnName"]):
                        self.assertRegex(rule["query"], rf"\b{field['columnName']}\b")

    def test_brackets_and_quotes_balance(self):
        for name, rule in RULES.items():
            with self.subTest(rule=name):
                text = re.sub(r"'[^']*'|\"[^\"]*\"", "", rule["query"])
                self.assertNotRegex(text, "[\"']")
                self.assertEqual((text.count("("), text.count("[")), (text.count(")"), text.count("]")))


class RuleLogicTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        self.assertEqual(len(fire("brute_force", tries(9, user="amina"))), 0)
        self.assertEqual(len(fire("brute_force", tries(10, user="amina"))), 1)

    def test_brute_force_can_be_split_by_a_window_boundary(self):
        # Known weakness of bin(): 16 failures across a boundary look like 8 + 8.
        rows = tries(16, user="amina", start=NOON - timedelta(seconds=40))
        self.assertEqual(fire("brute_force", rows), [])

    def test_success_after_failures_needs_same_address_and_recent_failures(self):
        failures = tries(10, user="amina")
        later = lambda minutes, ip="203.0.113.9": tries(1, "0", "amina", ip=ip, start=NOON + timedelta(minutes=minutes))
        self.assertEqual(len(fire("success_after_failures", failures + later(5))), 1)
        self.assertEqual(len(fire("success_after_failures", failures + later(5) + later(6))), 1)
        self.assertEqual(fire("success_after_failures", failures + later(5, "192.0.2.10")), [])
        self.assertEqual(fire("success_after_failures", failures + later(90)), [])

    def test_spray_counts_accounts_not_attempts(self):
        self.assertEqual(len(fire("password_spray", tries(8))), 1)
        self.assertEqual(fire("password_spray", tries(7)), [])
        self.assertEqual(fire("password_spray", tries(50, user="amina")), [])

    def test_travel_speed(self):
        # Dubai to London is about 5,470 km, a little over six hours at 900 km/h.
        for hours, expected in ((1, 1), (6, 1), (7, 0)):
            rows = tries(1, "0", "amina") + tries(1, "0", "amina", place="london", start=NOON + timedelta(hours=hours))
            with self.subTest(hours=hours):
                self.assertEqual(len(fire("impossible_travel", rows)), expected)

    def test_travel_handles_simultaneous_sign_ins(self):
        rows = tries(1, "0", "amina") + tries(1, "0", "amina", place="london")
        self.assertEqual(len(fire("impossible_travel", rows)), 1)

    def test_only_successful_privileged_roles_alert(self):
        row = lambda role: generate.role_added(NOON, "a", "192.0.2.10", "b", role)
        failed = row("Global Administrator") | {"Result": "failure"}
        self.assertEqual(len(fire("privileged_role", audits=[row("Global Administrator")])), 1)
        self.assertEqual(fire("privileged_role", audits=[row("Directory Readers"), failed]), [])


class DatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signins, cls.audits, cls.truth = load(ROOT / "samples")
        cls.result = evaluate(run_all(RULES, cls.signins, cls.audits), cls.truth)

    def test_committed_samples_match_the_generator(self):
        with tempfile.TemporaryDirectory() as folder:
            generate.write(Path(folder))
            for name in ("SigninLogs.json", "AuditLogs.json", "ground_truth.json"):
                self.assertEqual((Path(folder) / name).read_bytes(), (ROOT / "samples" / name).read_bytes())

    def test_published_results_match_a_fresh_run(self):
        fresh = to_markdown(self.result, self.truth, len(self.signins), len(self.audits))
        self.assertEqual((ROOT / "docs" / "findings.md").read_text(encoding="utf-8"), fresh)

    def test_documented_misses_and_noise(self):
        self.assertEqual(self.result["missed"], [("password_spray", "S3")])
        noisy = {(a.rule, key) for a, label, key in self.result["alerts"] if label == "false positive"}
        self.assertEqual(noisy, {("impossible_travel", "B2")})

    def test_no_account_was_compromised_by_the_spray(self):
        rows = timeline(self.signins, self.audits, "198.51.100.23")
        self.assertEqual(len(rows), 14)
        self.assertTrue(all("sign-in 50126" in row for row in rows))

    def test_documented_result_of_the_slow_spray_hunt(self):
        # Same conditions as hunting/low-and-slow-spray.kql: 8+ accounts, 2 or fewer failures each, per day.
        users, failures = {}, {}
        for row in self.signins:
            if row["ResultType"] == "50126":
                key = (row["IPAddress"], row["TimeGenerated"][:10])
                users.setdefault(key, set()).add(row["UserPrincipalName"])
                failures[key] = failures.get(key, 0) + 1
        found = {key for key in users if len(users[key]) >= 8 and failures[key] / len(users[key]) <= 2}
        self.assertEqual(found, {("198.51.100.23", "2026-11-05"), ("198.51.100.77", "2026-11-07"),
                                 (generate.OFFICE_IP, "2026-11-05")})
