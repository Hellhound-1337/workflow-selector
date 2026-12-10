"""Operator workflow tests against actual CLI using private scratch copies."""
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
FILES=("a07_fixed_local.py","selector.py","auth_regression.py","frozen_v010.py","approved-local-policy.json","approved-fictional-metrics.csv")
EFFECT={"resource":"fictional-metrics-v1","transform":"group-counts-v1","destination":"private-receipt-v1",
        "classification":"synthetic","lineage":"pinned-fictional-fixture"}

class FixedLocalTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.path=Path(d.name)
        for x in FILES:shutil.copyfile(HERE/x,self.path/x)

    def call(self,command,token="",ok=True,confirmed=False,**override):
        options=[]
        if command!="inspect":
            e={**EFFECT,**override}
            options=[item for k,v in e.items() for item in ("--"+k,v)]
        if confirmed:options.append("--operator-confirmed")
        r=subprocess.run([sys.executable,"-B","a07_fixed_local.py",command,*options],cwd=self.path,
                          input=token+"\n",capture_output=True,text=True,timeout=10)
        self.assertEqual(r.returncode,0 if ok else 2,r.stderr)
        return json.loads(r.stdout) if ok else r.stderr

    def test_executed_once_with_explicit_confirmation(self):
        p=self.call("prepare")
        token=p["opaque_token"]
        self.assertEqual(self.call("inspect")["receipt_count"],0)
        self.assertIn("explicit human confirmation",self.call("confirm",token,ok=False))
        self.assertEqual(self.call("inspect")["receipt_count"],0)
        result=self.call("confirm",token,confirmed=True)
        self.assertEqual(result["result"],{"input_rows":4,"synthetic_totals":{"alpha":8,"beta":12},"total":20})
        self.assertEqual(result["external_effects"],0)
        self.assertNotIn(token,json.dumps(result))
        self.assertEqual(self.call("inspect")["receipt_count"],1)
        self.assertIn("already used",self.call("confirm",token,ok=False,confirmed=True))
        with sqlite3.connect(self.path/"operator-local-state"/"approval.sqlite") as c:
            h,payload=c.execute("SELECT receipt_sha256,payload FROM receipts").fetchone()
        self.assertEqual(h,hashlib.sha256(payload.encode()).hexdigest())
        self.assertEqual(result["receipt_sha256"],h)

    def test_revocation_blocks_and_preserves_receipts(self):
        token=self.call("prepare")["opaque_token"]
        self.assertEqual(self.call("revoke",token)["status"],"revoked")
        self.assertIn("revoked",self.call("confirm",token,ok=False,confirmed=True))
        self.assertEqual(self.call("inspect")["statuses"],{"revoked":1})
        self.assertEqual(self.call("inspect")["receipt_count"],0)

    def test_scope_and_disclosure_mismatch_refuse(self):
        token=self.call("prepare")["opaque_token"]
        for adverse in ({"destination":"shared-queue"},{"resource":"anything-else"}, {"transform":"execute"}, {"lineage":"unknown"},{"classification":"restricted"}):
            self.assertIn("not allowlisted",self.call("confirm",token,ok=False,confirmed=True,**adverse))
        self.assertIn("unknown capability",self.call("confirm","0"*64,ok=False,confirmed=True))
        self.assertEqual(self.call("inspect")["receipt_count"],0)

    def test_fixture_and_policy_changes_invalidate(self):
        token=self.call("prepare")["opaque_token"]
        p=self.path/"approved-fictional-metrics.csv";orig=p.read_bytes();p.write_bytes(orig+b"\n")
        self.assertIn("fictional data changed",self.call("confirm",token,ok=False,confirmed=True))
        p.write_bytes(orig)
        p=self.path/"approved-local-policy.json";p.write_bytes(p.read_bytes()+b"\n")
        self.assertIn("approval policy changed",self.call("confirm",token,ok=False,confirmed=True))
        self.assertEqual(self.call("inspect")["receipt_count"],0)

    def test_unknown_prepare_cannot_create_state(self):
        self.assertIn("not allowlisted",self.call("prepare",ok=False,lineage="unknown"))
        self.assertFalse((self.path/"operator-local-state").exists())

if __name__=="__main__":unittest.main()

