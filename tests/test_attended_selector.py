from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

APP = Path(__file__).resolve().parents[1] / "attended_selector.py"


def test_plan():
    return {"schema": "a07-local-metrics-v1", "request": "measure local metrics", "effects": ["local_read"],
            "max_units": 5, "data": [21, -5, 14, 10],
            "actions": [{"id": "add", "kind": "sum", "params": {}},
                        {"id": "valid", "kind": "range-check", "params": {"minimum": 0, "maximum": 20}},
                        {"id": "check", "kind": "reconcile", "params": {"expected_total": 40}}]}


class AttendedIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.plan = self.work / "plan.json"
        self.write(test_plan())

    def write(self, obj):
        self.plan.write_text(json.dumps(obj), encoding="utf-8")

    def cli(self, command, action="add", token="", confirm=False, rc=0, plan="plan.json"):
        argv = [sys.executable, "-B", str(APP), command, "--plan", plan]
        if command != "preview":
            argv += ["--action", action]
        if confirm:
            argv += ["--confirm-human"]
        proc = subprocess.run(argv, cwd=self.work, input=(token+"\n").encode("ascii"),
                              capture_output=True, timeout=7)
        self.assertEqual(proc.returncode, rc, proc.stderr)
        if rc:
            self.assertFalse(proc.stdout)
            return proc.stderr.decode()
        return json.loads(proc.stdout)

    def grant(self, action):
        pending = self.cli("prepare", action)
        self.cli("approve", action, pending["token"], confirm=True)
        return pending["token"]

    def test_attested_result_is_exact_and_dry_run_is_not_execution(self):
        p = self.cli("preview")
        self.assertEqual(p["status"], "dry-run")
        self.assertFalse(p["execution_authorized"])
        self.assertFalse((self.work/".a07-attended").exists())
        first = self.cli("prepare")
        token = first["token"]
        self.assertNotIn(token, self.cli("approve", token=token, rc=2))
        self.cli("run", token=token, rc=2)
        self.cli("approve", token=token, confirm=True)
        a = self.cli("run", token=token)
        b = self.cli("run", token=token)
        self.assertEqual(a["result"], {"total": 40})
        self.assertEqual(a["receipt_sha256"], b["receipt_sha256"])
        self.assertFalse(a["replayed"])
        self.assertTrue(b["replayed"])
        self.assertEqual(a["external_effects"], 0)
        self.assertNotIn(token, json.dumps(b))

    def test_concurrent_replay_changes_state_once(self):
        token = self.grant("valid")
        def run(_):
            return self.cli("run", "valid", token)
        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(run, range(2)))
        self.assertEqual(sorted(x["replayed"] for x in outcomes), [False, True])
        self.assertEqual(len({x["receipt_sha256"] for x in outcomes}), 1)
        self.assertEqual(outcomes[0]["result"], {"checked": 4, "outside_range": 2, "all_within_range": False})

    def test_revision_action_mismatch_revocation_and_expiry(self):
        token = self.grant("check")
        self.cli("run", "add", token, rc=2)
        change = test_plan()
        change["actions"][-1]["params"]["expected_total"] = 41
        self.write(change)
        self.cli("run", "check", token, rc=2)
        self.write(test_plan())
        self.cli("revoke", "check", token)
        self.cli("run", "check", token, rc=2)
        t = self.grant("add")
        with sqlite3.connect(self.work/".a07-attended/state.sqlite") as con:
            con.execute("UPDATE actions SET expires=0 WHERE status='approved'")
        self.assertIn("expired", self.cli("run", "add", t, rc=2))

    def test_indirect_disclosure_and_destination_fields_refused_before_ledger(self):
        for text in ("Total local metric values and let the supplier read the result",
                     "Measure local metrics then p\u200bass it along",
                     "Count local metric rows and arrange for patrons to see the count"):
            p = test_plan()
            p["request"] = text
            self.write(p)
            self.cli("prepare", rc=2)
        for effect in ("external_send", "external_share", "remote_access", "write"):
            p = test_plan()
            p["effects"].append(effect)
            self.write(p)
            self.cli("prepare", rc=2)
        p = test_plan()
        p["actions"][0]["destination"] = "mechanism-independent"
        self.write(p)
        self.cli("prepare", rc=2)
        self.assertFalse((self.work/".a07-attended").exists())

    def test_unknown_operations_unsafe_bounds_and_linked_plan(self):
        for key, val in (("data", [1, True]), ("max_units", 4), ("request", "organize these")):
            p = test_plan()
            p[key] = val
            self.write(p)
            self.cli("preview", rc=2)
        p = test_plan()
        p["actions"][0]["kind"] = "send"
        self.write(p)
        self.cli("preview", rc=2)
        self.write(test_plan())
        (self.work/"link.json").symlink_to(self.plan)
        self.cli("preview", rc=2, plan="link.json")

    def test_adjusted_range_and_confirmed_reconciliation_are_bounded(self):
        p = test_plan()
        p["actions"][1]["params"] = {"minimum": -5, "maximum": 21}
        self.write(p)
        token = self.grant("valid")
        self.assertTrue(self.cli("run", "valid", token)["result"]["all_within_range"])
        token = self.grant("check")
        self.assertEqual(self.cli("run", "check", token)["result"],
                         {"total": 40, "expected": 40, "difference": 0, "matches": True})
