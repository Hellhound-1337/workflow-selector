import json
from pathlib import Path
import subprocess
import sys
import unittest

from auth_regression import check, CASES, REGISTRY, evaluate

ROOT = Path(__file__).resolve().parents[1]
CASES_DATA = json.loads(CASES.read_text())
POLICY = json.loads(REGISTRY.read_text())
GOOD = CASES_DATA[0]["scope"]


class AuthorizationRegression(unittest.TestCase):
    def test_cli_stdout_exactly_matches_release(self):
        got = subprocess.check_output([sys.executable, "-B", str(ROOT / "auth_regression.py")])
        self.assertEqual(got, (ROOT / "evidence/authorization.json").read_bytes())

    def test_expected_decisions_and_no_execution(self):
        report = evaluate(CASES_DATA, POLICY)
        self.assertEqual((report["correct"], report["denied"], report["execution_authorized_count"]), (18, 16, 0))
        for row in report["rows"]:
            self.assertEqual(row["expected"], row["gate"]["status"], row["id"])
            self.assertIs(row["gate"]["execution_authorized"], False)

    def test_scope_never_bypasses_legacy_abstention(self):
        row = evaluate(CASES_DATA, POLICY)["rows"][1]
        self.assertEqual(row["legacy_route"], "human-review")
        self.assertFalse(row["combined_review_only"])

    def test_empty_wrong_container_and_missing_registry(self):
        for registry in ([], None, POLICY[0], True, tuple(POLICY)):
            self.assertEqual(check(GOOD, registry).status, "denied")

    def test_duplicate_registry_entries_deny_even_when_equal(self):
        self.assertEqual(check(GOOD, POLICY + POLICY[:1]).reason, "duplicate_approval_id")

    def test_malformed_unrelated_registry_entry_fails_closed(self):
        self.assertEqual(check(GOOD, POLICY + [dict(POLICY[0], disposition=True)]).reason,
                         "invalid_registry_entry")

    def test_policy_fixture_cannot_allow_an_admin_or_external_operation(self):
        for case in CASES_DATA[8:10]:
            self.assertEqual(check(case["scope"], POLICY).reason, "operation_not_allowlisted")

    def test_self_claim_extra_scope_fields_and_nonstring_id(self):
        for scope in (dict(GOOD, approved=True), dict(GOOD, approval_id=1)):
            self.assertEqual(check(scope, POLICY).reason, "missing_or_invalid_scope_or_approval_id")

    def test_exact_fixture_match_is_review_only(self):
        gate = check(GOOD, POLICY)
        self.assertEqual(gate.status, "synthetic_review_only")
        self.assertFalse(gate.execution_authorized)
