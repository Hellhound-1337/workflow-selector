import json,sqlite3,subprocess,sys,unittest,tempfile,shutil
from pathlib import Path
from test_fixed_local import FILES

ROOT=Path(__file__).resolve().parent
class TestIntents(unittest.TestCase):
 def setUp(self):
    tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
    self.path=Path(tmp.name)
    for x in (*FILES,"a07_two_intents.py","approved-validation-policy.json"):shutil.copyfile(ROOT/x,self.path/x)
 def call(self,op,intent=None,grant=None,token=None,approve=False,rc=0):
    args=[op]
    if intent:args+=["--intent",intent]
    if grant:args+=["--binding-sha256",grant["binding_sha256"]]
    if approve:args+=["--operator-confirmed"]
    p=subprocess.run([sys.executable,"-B","a07_two_intents.py",*args],input=(token if token is not None else grant["opaque_token"] if grant else "")+"\n",
       cwd=self.path,capture_output=True,text=True,timeout=12)
    self.assertEqual(p.returncode,rc,p.stderr)
    if rc:self.assertEqual(p.stdout,"");return
    return json.loads(p.stdout)
 def test_two_bound_different_receipts_and_refusals(self):
    a="group-counts";b="validate-coverage"
    self.call("prepare","unrecognized",rc=2)
    self.assertFalse((self.path/"operator-validation-state").exists())
    g=self.call("prepare",a);v=self.call("prepare",b)
    self.assertNotEqual(g["effect"]["destination"],v["effect"]["destination"])
    self.call("confirm",b,g,approve=True,rc=2) # same token and wrong binding
    self.call("confirm",b,v,token=g["opaque_token"],approve=True,rc=2) # correct binding, wrong token
    self.call("confirm",b,v,rc=2)
    for i in (a,b):self.assertEqual(self.call("inspect",i)["receipt_count"],0)
    self.call("revoke",b,v)
    self.call("confirm",b,v,approve=True,rc=2)
    vv=self.call("prepare",b)
    x=self.call("confirm",a,g,approve=True);y=self.call("confirm",b,vv,approve=True)
    self.assertEqual(x["result"],{"input_rows":4,"synthetic_totals":{"alpha":8,"beta":12},"total":20})
    self.assertEqual(y["result"],{"schema_valid":True,"input_rows":4,"cohorts_present":2,"every_expected_cohort_present":True})
    self.assertEqual(x["external_effects"],y["external_effects"])
    self.assertEqual(y["external_effects"],0)
    self.assertNotIn(vv["opaque_token"],json.dumps(y))
    self.call("confirm",b,vv,approve=True,rc=2)
    for i in (a,b):self.assertEqual(self.call("inspect",i)["receipt_count"],1)
    with sqlite3.connect(self.path/"operator-validation-state"/"validation.sqlite") as c:
       self.assertEqual(c.execute("SELECT COUNT(*) FROM validation_receipts").fetchone()[0],1)
 def test_validation_policy_and_fixture_pins(self):
    b="validate-coverage";v=self.call("prepare",b)
    for n in ("approved-validation-policy.json","approved-fictional-metrics.csv"):
       p=self.path/n;old=p.read_bytes();p.write_bytes(old+b"\n")
       self.call("confirm",b,v,approve=True,rc=2);p.write_bytes(old)
    self.assertEqual(self.call("inspect",b)["receipt_count"],0)
