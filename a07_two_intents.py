"""Choose one of two fixed fictional operations. No paths, tools, or real actions."""
import argparse
from contextlib import closing
import csv
import io
import json
import secrets
import sqlite3
import sys
import time

import a07_fixed_local as original

GROUP="group-counts"
CHECK="validate-coverage"
INTENTS=(GROUP,CHECK)
POLICY_SHA="5ee88391b25eaef706ee29d94cd111f7d8243300e0ff30a5f30c9c324f4dbd0b"
SCOPE={**original.SCOPE,"approval_id":"fictional-schema-review"}
EFFECT={**original.EFFECT,"transform":"validate-coverage-v1","destination":"private-validation-receipt-v1"}
ROOT=original.ROOT
STATE=ROOT/"operator-validation-state"

def authorize():
    # Neither intent widens the inherited selector or authorized data lineage.
    original.policy(original.EFFECT)
    raw=original.fixture()
    policy=original.read_small(ROOT/"approved-validation-policy.json")
    if original.digest(policy)!=POLICY_SHA:
        raise ValueError("pinned validation policy changed")
    p=json.loads(policy,object_pairs_hook=original.selector.unique_object)
    if p!={"schema":1,"approval":{**SCOPE,"disposition":"approved"},"fixture_sha256":original.EXPECTED_FIXTURE,"effect":EFFECT}:
        raise ValueError("validation grant scope mismatch")
    gate=original.auth_regression.check(SCOPE,[p["approval"]])
    route=original.selector.decide({"task_id":"fictional-coverage","request":"Calculate cohort coverage","intent":"quantitative",
        "max_units":3,"effects":["local_read"]})
    if gate.status!="synthetic_review_only" or route.route!="quantitative":
        raise ValueError("original policy or selector denied")
    return raw

def bound():
    return original.digest(original.encoded({"domain":"A07/fixed-local-fictional-validation/v1",
        "intent":CHECK,"scope":SCOPE,"effect":EFFECT,"policy_sha256":POLICY_SHA,
        "fixture_sha256":original.EXPECTED_FIXTURE}))

def validated_summary(raw):
    # Use the inherited validator unchanged. Do not publish the row values.
    result=original.aggregate(raw)
    cohorts={row[0] for row in list(csv.reader(io.StringIO(raw.decode("ascii")),strict=True))[1:]}
    return {"schema_valid":True,"input_rows":result["input_rows"],"cohorts_present":len(cohorts),
            "every_expected_cohort_present":cohorts=={"alpha","beta"}}

def ledger(create=False,read=False):
    if STATE.is_symlink() or STATE.exists() and not STATE.is_dir():
        raise ValueError("unexpected verification state directory")
    if create:STATE.mkdir(mode=0o700,exist_ok=True)
    p=STATE/"validation.sqlite"
    if p.is_symlink() or p.exists() and not p.is_file():
        raise ValueError("unexpected validation receipt store")
    if not create and not p.is_file():raise ValueError("no prepared validation store")
    for name in ("validation.sqlite-journal","validation.sqlite-wal","validation.sqlite-shm"):
        if (STATE/name).is_symlink():raise ValueError("unexpected linked SQLite sidecar")
    mode="ro" if read else "rwc" if create else "rw"
    con=sqlite3.connect(p.as_uri()+"?mode="+mode,uri=True,timeout=2)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        if create: con.executescript("""
            CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL,
                binding TEXT NOT NULL,status TEXT NOT NULL,expiry INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS validation_receipts(id TEXT PRIMARY KEY,sha256 TEXT NOT NULL,payload TEXT NOT NULL);
        """)
        return con
    except BaseException:
        con.close();raise

def prepare_validation():
    authorize()
    key,token=secrets.token_hex(16),secrets.token_hex(32)
    with closing(ledger(create=True)) as con, con:
        con.execute("INSERT INTO grants VALUES (?,?,?,?,?)",
                    (key,original.digest(token.encode()),bound(),"pending",int(time.time())+original.BOUND_SECONDS))
    return {"status":"pending_confirmation","request_id":key,"opaque_token":token,"binding_sha256":bound(),"effect":EFFECT}

def validation_change(op,token,confirmed):
    raw=authorize()
    if not original.TOKEN.fullmatch(token):raise ValueError("invalid capability")
    if op=="confirm" and confirmed is not True:raise ValueError("explicit operator confirmation required")
    with closing(ledger()) as con, con:
        con.execute("BEGIN IMMEDIATE")
        row=con.execute("SELECT id,binding,status,expiry FROM grants WHERE token_hash=?",(original.digest(token.encode()),)).fetchone()
        if not row or row[1]!=bound() or row[2]!="pending" or int(time.time())>=row[3]:
            raise ValueError("capability not active for this exact intent")
        key=row[0]
        if op=="revoke":
            con.execute("UPDATE grants SET status='revoked' WHERE id=?",(key,))
            return {"status":"revoked","request_id":key,"local_receipt_written":False}
        if op!="confirm":raise ValueError("unknown confirmation operation")
        r={"status":"completed_local_fictional_operation","request_id":key,"intent":CHECK,"effect":EFFECT,
            "fixture_sha256":original.EXPECTED_FIXTURE,"result":validated_summary(raw),"external_effects":0,"public_release":False}
        payload=original.encoded(r); checksum=original.digest(payload)
        con.execute("INSERT INTO validation_receipts VALUES (?,?,?)",(key,checksum,payload.decode()))
        con.execute("UPDATE grants SET status='used' WHERE id=?",(key,))
        return {**r,"receipt_sha256":checksum}

def inspect_validation():
    with closing(ledger(read=True)) as con:
        return {"statuses":dict(con.execute("SELECT status,COUNT(*) FROM grants GROUP BY status")),
                "receipt_count":con.execute("SELECT COUNT(*) FROM validation_receipts").fetchone()[0],
                "destination":EFFECT["destination"],"external_effects":0}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="op",required=True)
    sub.add_parser("catalog")
    for op in ("prepare","confirm","revoke","inspect"):
        q=sub.add_parser(op);q.add_argument("--intent",choices=INTENTS,required=True)
        if op in ("confirm","revoke"):q.add_argument("--binding-sha256",required=True)
        if op=="confirm":q.add_argument("--operator-confirmed",action="store_true")
    a=p.parse_args()
    try:
        if a.op=="catalog":
            out={GROUP:original.EFFECT,CHECK:EFFECT}
        elif a.op=="prepare":
            out=original.prepare(original.EFFECT) if a.intent==GROUP else prepare_validation()
        elif a.op=="inspect":
            out=original.inspect() if a.intent==GROUP else inspect_validation()
        else:
            expected=original.binding_hash(original.EFFECT) if a.intent==GROUP else bound()
            if a.binding_sha256!=expected:raise ValueError("intent binding mismatch")
            confirmed=getattr(a,"operator_confirmed",False)
            token=sys.stdin.readline(70).strip()
            out=original.apply(original.EFFECT,token,a.op,confirmed) if a.intent==GROUP else validation_change(a.op,token,confirmed)
        print(json.dumps(out,indent=2,allow_nan=False))
    except (OSError,ValueError,sqlite3.Error,TypeError,KeyError) as e:
        p.exit(2,f"A07 local intent refused: {e}\n")
if __name__=="__main__":main()
