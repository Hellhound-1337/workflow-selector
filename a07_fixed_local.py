"""A07 fixed fictional local aggregate. No connector, subprocess, URL, path argument or generic execution."""
import argparse
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time

import auth_regression
import selector

ROOT=Path(__file__).resolve().parent
TOKEN=re.compile(r"[0-9a-f]{64}")
STATE=ROOT/"operator-local-state"
CAPABILITY_DOMAIN="A07/fixed-local-fictional-summary/v1"
MODE="schema-pinned synthetic fixture"
EXPECTED_POLICY="3b68a8778f5d8a60381a35874c250d93de98ec10c3fb5045b1dd93388095719c"
EXPECTED_FIXTURE="0397523c5b5cc76483e7f4b9a1cecc0130319dc12b2c80d60769c2e603af257f"
SCOPE={"operation":"local_read","audience":"local_operator","classification":"synthetic",
       "resource":"fictional-metrics-v1","actor":"operator-one","approval_id":"fictional-metrics-read"}
EFFECT={"resource":SCOPE["resource"],"transform":"group-counts-v1","destination":"private-receipt-v1",
        "classification":"synthetic","lineage":"pinned-fictional-fixture"}
RECEIPT_FIELDS=("request_id","receipt_sha256","payload")
BOUND_SECONDS=180

def encoded(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def digest(x):
    return sha256(x).hexdigest()

def read_small(path):
    if path.is_symlink() or not path.is_file():raise ValueError("invalid fixed fixture")
    with path.open("rb") as f: raw=f.read(16385)
    if not 1<=len(raw)<=16384:raise ValueError("invalid fixed file size")
    return raw

def policy(effect):
    # Untrusted CLI values never become paths, executables or authorization.
    if effect!=EFFECT:raise ValueError("typed fixture, transformation, destination or lineage not allowlisted")
    raw=read_small(ROOT/"approved-local-policy.json")
    if digest(raw)!=EXPECTED_POLICY:raise ValueError("pinned approval policy changed")
    rule=json.loads(raw,object_pairs_hook=selector.unique_object)
    if set(rule)!={"schema","scope_registry","fixed_effect","fixture_sha256"} or rule["schema"]!=1 or rule["fixed_effect"]!=EFFECT or rule["fixture_sha256"]!=EXPECTED_FIXTURE:
        raise ValueError("invalid pinned approval rule")
    orig=auth_regression.check(SCOPE,rule["scope_registry"])
    selected=selector.decide({"task_id":"fictional-summary","request":"Calculate cohort totals","intent":"quantitative","max_units":3,
                              "effects":["local_read"]})
    if orig.status!="synthetic_review_only" or selected.route!="quantitative":
        raise ValueError("original policy or recommendation gate denied")
    return rule

def fixture():
    raw=read_small(ROOT/"approved-fictional-metrics.csv")
    if digest(raw)!=EXPECTED_FIXTURE:
        raise ValueError("pinned fictional data changed")
    return raw

def aggregate(raw):
    rows=list(csv.reader(io.StringIO(raw.decode("ascii")),strict=True))
    if not 2<=len(rows)<=40 or rows[0]!=["cohort","count"]: raise ValueError("invalid fictional CSV")
    groups={"alpha":0,"beta":0}
    for row in rows[1:]:
        if len(row)!=2 or row[0] not in groups or not re.fullmatch("[0-9]{1,4}",row[1]):
            raise ValueError("invalid fictional row")
        groups[row[0]]+=int(row[1])
    return {"input_rows":len(rows)-1,"synthetic_totals":groups,"total":sum(groups.values())}

def state_db(require_existing=False,readonly=False):
    if STATE.is_symlink() or (STATE.exists() and not STATE.is_dir()):
        raise ValueError("unexpected state directory")
    if not STATE.exists():
        if require_existing: raise ValueError("no prepared operator state")
        STATE.mkdir(mode=0o700)
    p=STATE/"approval.sqlite"
    if p.is_symlink() or (p.exists() and not p.is_file()):
        raise ValueError("unexpected operator database target")
    if require_existing and not p.is_file():raise ValueError("no prepared database")
    for name in ("approval.sqlite-journal","approval.sqlite-wal","approval.sqlite-shm"):
        if (STATE/name).is_symlink(): raise ValueError("unexpected linked SQLite sidecar")
    if readonly:
        return sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=2)
    con=sqlite3.connect(p,timeout=2)
    # One database transaction binds receipt creation and capability use.
    con.executescript("""
      PRAGMA trusted_schema=OFF;
      CREATE TABLE IF NOT EXISTS caps(
          request_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
          binding_hash TEXT NOT NULL, status TEXT NOT NULL, expiry INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(request_id TEXT PRIMARY KEY, receipt_sha256 TEXT NOT NULL, payload TEXT NOT NULL);
    """)
    return con

def prepare(effect):
    policy(effect);fixture()
    request_id=secrets.token_hex(16)
    token=secrets.token_hex(32)
    binding=binding_hash(effect)
    with state_db() as con:
        con.execute("INSERT INTO caps VALUES(?,?,?,?,?)",(request_id,digest(token.encode()),binding,"pending",int(time.time())+BOUND_SECONDS))
    return {"status":"pending_confirmation","request_id":request_id,"opaque_token":token,
            "authority":"not yet usable; explicit confirm of exact fixed effect required","effect":effect,"binding_sha256":binding}

def binding_hash(effect):
    return digest(encoded({"authority":CAPABILITY_DOMAIN,"scope":SCOPE,"effect":effect,
                  "policy_sha256":EXPECTED_POLICY,"fixture_sha256":EXPECTED_FIXTURE,
                  "destination_type":"one local SQLite receipt row, no external action"}))

def apply(effect,token,operation,operator_confirmed=False):
    policy(effect);raw=fixture()
    if operation=="confirm" and operator_confirmed is not True:
        raise ValueError("explicit human confirmation flag required")
    if type(token) is not str or not TOKEN.fullmatch(token):
        raise ValueError("invalid opaque capability")
    con=state_db(require_existing=True)
    try:
        with con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT request_id,binding_hash,status,expiry FROM caps WHERE token_hash=?",(digest(token.encode()),)).fetchone()
            if row is None:raise ValueError("unknown capability")
            identity,binding,status,end=row
            if binding!=binding_hash(effect) or status!="pending" or int(time.time())>=end:
                raise ValueError("capability mismatched, revoked, expired or already used")
            if operation=="revoke":
                con.execute("UPDATE caps SET status='revoked' WHERE request_id=?",(identity,))
                return {"status":"revoked","request_id":identity,"local_receipt_written":False}
            if operation!="confirm":raise ValueError("unknown capability operation")
            out={"status":"completed_local_fictional_operation","request_id":identity,"effect":effect,
                 "fixture_sha256":EXPECTED_FIXTURE,"scope":MODE,"result":aggregate(raw),"external_effects":0,
                 "public_release":False}
            rawresult=encoded(out)
            receipt=digest(rawresult)
            con.execute("INSERT INTO receipts VALUES(?,?,?)",(identity,receipt,rawresult.decode()))
            con.execute("UPDATE caps SET status='used' WHERE request_id=?",(identity,))
            return {**out,"receipt_sha256":receipt}
    finally:
        con.close()

def inspect():
    con=state_db(require_existing=True,readonly=True)
    try:
        return {"statuses":dict(con.execute("SELECT status,COUNT(*) FROM caps GROUP BY status")),
                "receipt_count":con.execute("SELECT COUNT(*) FROM receipts").fetchone()[0],
                "destination":"fixed private receipt database","external_effects":0}
    finally:
        con.close()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="op",required=True)
    sub.add_parser("inspect")
    for n in ("prepare","confirm","revoke"):
        q=sub.add_parser(n)
        for key in EFFECT:
            q.add_argument("--"+key,required=True)
        if n=="confirm":q.add_argument("--operator-confirmed",action="store_true")
    a=p.parse_args(argv)
    try:
        if a.op=="inspect":
            receipt=inspect()
        else:
            e={key:getattr(a,key) for key in EFFECT}
            token=sys.stdin.readline(70).strip() if a.op!="prepare" else None
            receipt=prepare(e) if a.op=="prepare" else apply(e,token,a.op,getattr(a,"operator_confirmed",False))
        print(json.dumps(receipt,indent=2,allow_nan=False))
    except (ValueError,OSError,TypeError,KeyError,sqlite3.Error) as err:
        print(f"A07 local: {err}",file=sys.stderr);return 2
    return 0

if __name__=="__main__":raise SystemExit(main())

