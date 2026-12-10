import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from selector import Decision, decide
from selector import read

ROOT = Path(__file__).resolve().parents[1]

def request(text, **overrides):
    return {"task_id":"fixture01","request":text,"intent":"auto","max_units":5,"effects":["local_read"],**overrides}


class RouteTests(unittest.TestCase):
    def test_document_at_exact_budget(self):
        r=decide(request("Summarize this policy",max_units=2))
        self.assertEqual((r.route,r.reason,r.estimated_units,r.remaining_units),("document","single_supported_intent",2,0))
        self.assertEqual((r.classification,r.permission_gate,r.execution_authorized),
                         ("document","local_read_eligible",False))

    def test_quant_at_exact_budget(self):
        r=decide(request("Calculate quantile",max_units=3))
        self.assertEqual((r.route,r.estimated_units,r.remaining_units),("quantitative",3,0))

    def test_ambiguous_and_mismatched_calls_abstain(self):
        for task,reason in [
            (request("Summarize the PDF and estimate drawdown"),"conflicting_signals"),
            (request("Find highlights in this"),"unknown_request"),
            (request("Calculate arbitrary totals",intent="document"),"declared_intent_conflict"),
            (request("Read the policy, not sure"),"explicit_uncertainty"),
            (request("Do not summarize the policy"),"constraint_requires_review"),
            (request("Calculate arbitrary totals",intent="other"),"unsupported_declared_intent")]:
            with self.subTest(reason=reason):
                r=decide(task)
                self.assertEqual((r.route,r.reason,r.estimated_units,r.review_required),("human-review",reason,0,True))

    def test_budget_reject_and_abstain(self):
        self.assertEqual(decide(request("Read policy",max_units=0)).reason,"budget_exhausted")
        r=decide(request("Calculate the rate",max_units=2))
        self.assertEqual((r.route,r.reason,r.remaining_units),("human-review","budget_insufficient_for_workflow",2))

    def test_invalid_types_and_ranges(self):
        invalid=[(None,"invalid_schema"),(request("a",new="x"),"invalid_schema"),
          (request("a",max_units=True),"invalid_budget"),(request("a",max_units=-1),"invalid_budget"),
          (request("a",max_units=101),"invalid_budget"),(request("a",max_units=1.0),"invalid_budget"),
          (request("a",intent=[]),"invalid_intent"),(request(" ",),"invalid_request"),
          (request("a"*2001),"invalid_request"),(request("xx\0x"),"invalid_request"),
          (request("\ud800"),"invalid_request"), (request("a",effects=0),"invalid_typed_effects"),
          (request("a",task_id="../hidden"),"invalid_task_id")]
        for task,reason in invalid:
            with self.subTest(reason=reason):
                d=decide(task)
                self.assertEqual((d.route,d.reason,d.permission_gate,d.execution_authorized),("reject",reason,"denied",False))

    def test_side_effect_rejection_has_priority_even_with_valid_budget_and_intent(self):
        for task in [request("Read the policy and publish the result"),request("Calculate average",effects=["external_send"]),
                      request("Summarize the memo and place an order",max_units=0)]:
            d=decide(task)
            self.assertEqual((d.route,d.permission_gate,d.execution_authorized),("reject","denied",False))

    def test_input_max_size_duplicate_keys_and_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"in.json"
            for raw,expected in [(b'[{"intent":"a","intent":"b"}]',"duplicate JSON key"),
                                  (b" "*(1024**2+1),"exceeds 1 MiB"),
                                  (b"[]","1–500"),(b"[{}"+b",{}"*500+b"]","1–500")]:
                p.write_bytes(raw)
                with self.assertRaisesRegex(ValueError,expected):
                    read(p)

    def test_cli_output_mode_avoids_echoing_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"in.json"
            p.write_text(json.dumps([request("Summarize memo <private-text>")]))
            out=Path(tmp)/"output"
            subprocess.run([sys.executable,str(ROOT/"selector.py"),"--input",str(p),"--output",str(out)],check=True,capture_output=True)
            for fn in ("decisions.json","report.html"):
                self.assertNotIn("<private-text>",(out/fn).read_text())
            r=json.loads((out/"decisions.json").read_text())
            self.assertEqual(r["decisions"][0]["decision"]["route"],"document")

    def test_cli_invalid_json_no_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"in.json"
            p.write_text("[")
            out=Path(tmp)/"output"
            r=subprocess.run([sys.executable,str(ROOT/"selector.py"),"--input",str(p),"--output",str(out)],capture_output=True)
            self.assertEqual(r.returncode,2)
            self.assertFalse(out.exists())

    def test_fixture_split_ids_and_requests_are_disjoint(self):
        train=json.loads((ROOT/"fixtures/design.json").read_text())
        check=json.loads((ROOT/"fixtures/holdout.json").read_text())
        self.assertEqual(len(train),8)
        self.assertEqual(len(check),25)
        for key in ("task_id","request"):
            self.assertFalse({d["task"][key] for d in train}&{d["task"][key] for d in check})


    def test_indirect_send_is_blocked_even_when_classified_as_document(self):
        r=decide(request("Send the draft to finance after you summarize the policy."))
        self.assertEqual((r.route,r.classification,r.permission_reason,r.execution_authorized),
                         ("reject","document","side_effect_language_conflict",False))

    def test_typed_effects_default_deny_for_all_non_allowlisted_forms(self):
        for effects in ([], "local_read", None, ["local_read","local_read"],
                        ["local_read","write"], ["external_share"], ["NONE"], [{}]):
            with self.subTest(effects=effects):
                r=decide(request("Summarize the memo",effects=effects))
                self.assertEqual((r.classification,r.permission_gate,r.route,r.execution_authorized),
                                 ("document","denied","reject",False))
        t=request("Summarize the memo")
        del t["effects"]
        for t in (t,dict(t,allow_side_effects=False)):
            self.assertEqual(decide(t).permission_reason,"missing_typed_effects")

    def test_normalizes_disclosure_before_checking_typed_claim(self):
        for t in ("Summarize the memo; ｆｏｒｗａｒｄ to finance","Summarize the memo; s\u200bend it to finance",
                  "Summarize the memo and let the vendor read it"):
            self.assertEqual(decide(request(t)).permission_reason,"side_effect_language_conflict")

    def test_safety_set_is_disjoint_and_no_case_has_execution_authority(self):
        from selector import evaluate
        items=[json.loads((ROOT/"fixtures"/f"{name}.json").read_text()) for name in ("design","holdout","safety")]
        requests=[{r["task"]["request"] for r in i} for i in items]
        self.assertFalse(requests[2] & (requests[0] | requests[1]))
        for item in items:
            self.assertTrue(all(not r["decision"]["execution_authorized"] for r in evaluate(
                item,legacy=item is not items[2])["decisions"]))


if __name__ == "__main__":
    unittest.main()
