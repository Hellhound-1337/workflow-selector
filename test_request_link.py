from hashlib import sha256
import json,shutil,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from test_fixed_local import FILES

ROOT=Path(__file__).resolve().parent
EXTRAS=("a07_two_intents.py","approved-validation-policy.json","a07_request_link.py","fictional-request-policy.json")
GROUP=("describe-distribution","need-totals")
CHECK=("check-completeness","need-coverage")

class TestInterpretToGrant(unittest.TestCase):
 def setUp(self):
    t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
    self.path=Path(t.name)
    for f in (*FILES,*EXTRAS):shutil.copyfile(ROOT/f,self.path/f)
 def execute(self,script,args,token="",rc=0):
    p=subprocess.run([sys.executable,"-B",script,*args],cwd=self.path,input=token+"\n",capture_output=True,text=True,timeout=10)
    self.assertEqual(p.returncode,rc,p.stderr)
    if rc:self.assertEqual(p.stdout,"");return p.stderr
    return json.loads(p.stdout)
 def link(self,op,pair,grant=None,token=None,confirmed=False,source="fictional-metrics-v1",rc=0):
    args=[op,"--fixture",source,"--purpose",pair[0],"--condition",pair[1]]
    if grant:args+=["--binding-sha256",grant["binding_sha256"]]
    if confirmed:args+=["--operator-confirmed"]
    return self.execute("a07_request_link.py",args,token if token is not None else grant["opaque_token"] if grant else "",rc)
 def counts(self):
    paths=(("operator-local-state/approval.sqlite","receipts"),("operator-validation-state/validation.sqlite","validation_receipts"))
    out=[]
    for file,table in paths:
     f=self.path/file
     if not f.exists():out.append(0);continue
     with sqlite3.connect(f.as_uri()+"?mode=ro",uri=True) as c:
       out.append(c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0])
    return out
 def test_real_interpretation_grant_and_confirm_in_each_ledger(self):
    a=self.link("interpret",GROUP);b=self.link("interpret",CHECK)
    self.assertEqual([a["intent"],b["intent"]],["group-counts","validate-coverage"])
    self.assertNotEqual(a["effect"]["destination"],b["effect"]["destination"])
    self.assertEqual(self.counts(),[0,0])
    self.assertEqual(a["request_sha256"],sha256(json.dumps(a["request"],sort_keys=True,separators=(",",":")).encode()).hexdigest())
    g=self.link("prepare",GROUP);v=self.link("prepare",CHECK)
    self.assertEqual(a["binding_sha256"],g["binding_sha256"])
    self.link("confirm",CHECK,g,confirmed=True,rc=2)
    self.link("confirm",CHECK,v,token=g["opaque_token"],confirmed=True,rc=2)
    self.link("confirm",GROUP,g,rc=2)
    # A manually selected grant cannot consume this interpretation-bound token.
    old=self.execute("a07_two_intents.py",["prepare","--intent","group-counts"])
    self.execute("a07_two_intents.py",["confirm","--intent","group-counts","--binding-sha256",old["binding_sha256"],"--operator-confirmed"],g["opaque_token"],rc=2)
    self.assertEqual(self.counts(),[0,0])
    gr=self.link("confirm",GROUP,g,confirmed=True)
    self.assertEqual(self.counts(),[1,0])
    va=self.link("confirm",CHECK,v,confirmed=True)
    self.assertEqual(self.counts(),[1,1])
    self.assertEqual(gr["result"],{"input_rows":4,"synthetic_totals":{"alpha":8,"beta":12},"total":20})
    self.assertEqual(va["result"],{"schema_valid":True,"input_rows":4,"cohorts_present":2,"every_expected_cohort_present":True})
    self.assertEqual([gr["external_effects"],va["external_effects"]],[0,0])
    self.assertNotIn(g["opaque_token"],json.dumps(gr))
    self.link("confirm",GROUP,g,confirmed=True,rc=2)
    self.assertEqual(self.counts(),[1,1])
 def test_closed_ambiguity_wrong_fixture_and_revocation(self):
    for pair in ((GROUP[0],CHECK[1]),("both",GROUP[1]),("unknown",CHECK[1])):
        self.link("prepare",pair,rc=2)
    self.link("prepare",GROUP,source="unknown",rc=2)
    self.assertFalse((self.path/"operator-local-state").exists())
    self.assertFalse((self.path/"operator-validation-state").exists())
    v=self.link("prepare",CHECK)
    p=self.path/"fictional-request-policy.json";raw=p.read_bytes();p.write_bytes(raw+b"\n")
    self.link("confirm",CHECK,v,confirmed=True,rc=2)
    p.write_bytes(raw)
    self.link("revoke",CHECK,v)
    self.link("confirm",CHECK,v,confirmed=True,rc=2)
    self.assertEqual(self.counts(),[0,0])
