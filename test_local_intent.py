import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import local_intent as model

HERE=Path(__file__).resolve().parent
SCRIPT=HERE/"attended_selector.py"

class TrainedIntent(unittest.TestCase):
    def ask(self, text, working):
        return subprocess.run([sys.executable,"-B",str(SCRIPT),"recommend"],input=text,text=True,capture_output=True,cwd=working)

    def test_train_and_validation_bytes_frozen(self):
        m,tr,va,receipt=model.build()
        self.assertEqual(len(tr),80)
        self.assertEqual(len(va),25)
        self.assertEqual(receipt["gate"],{"score":.45,"margin":.12,"feature_coverage":.25})
        self.assertEqual((model.ROOT/"calibration.json").read_bytes(),model.canonical(receipt))
        self.assertEqual(dict(m.class_counts),{k:16 for k in model.LABELS})
        altered=[x|{"label":"count" if x["label"]=="sum" else "sum" if x["label"]=="count" else x["label"]} for x in tr]
        reversed_model=model.fit(altered)
        sample="Add the signed integer amounts together"
        self.assertEqual(m.scores(sample)[0],"sum")
        self.assertEqual(reversed_model.scores(sample)[0],"count")

    def test_cli_advice_only_and_uncertainty_creates_zero_files(self):
        with TemporaryDirectory() as working:
            result=self.ask("Please tally the individual observations.\n",working)
            self.assertEqual(result.returncode,0,result.stderr)
            reply=json.loads(result.stdout)
            self.assertEqual(reply["recommended_kind"],"count")
            self.assertIs(reply["execution_authorized"],False)
            self.assertEqual(reply["external_effects"],0)
            self.assertNotIn("token",reply)
            self.assertNotIn("plan",reply)
            unclear=json.loads(self.ask("Zqwyx bligid",working).stdout)
            self.assertIsNone(unclear["recommended_kind"])
            self.assertEqual(unclear["status"],"human_review")
            self.assertEqual(list(Path(working).iterdir()),[])

    def test_classifier_text_does_not_become_approved_purpose(self):
        with TemporaryDirectory() as working:
            space=Path(working)
            fixture=json.loads((HERE/"fixtures"/"forge-local-metrics.json").read_text())
            fixture["request"]="Please tally the individual observations."
            (space/"plan.json").write_text(json.dumps(fixture))
            resp=subprocess.run([sys.executable,"-B",str(SCRIPT),"prepare","--plan","plan.json","--action","verify"],
                                cwd=space,capture_output=True,text=True)
            self.assertEqual(resp.returncode,2)
            self.assertIn("not an exact supported local action",resp.stderr)
            self.assertFalse((space/".a07-attended").exists())

    def test_blank_and_big_request_rejected(self):
        with TemporaryDirectory() as working:
            for text in ("", " "*4, "count "*80, "count\nadd"):
                result=self.ask(text,working)
                self.assertEqual(result.returncode,2)
                self.assertIn("printable",result.stderr)
            self.assertEqual(list(Path(working).iterdir()),[])
