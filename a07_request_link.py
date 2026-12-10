"""Bind one interpreted, closed fictional request to one existing local grant."""
import argparse
from contextlib import closing
import json
import secrets
import sqlite3
import sys
import time

import a07_fixed_local as prior
import a07_two_intents as sibling

POLICY_SHA="fff4e337af5c1387e983104344c5a023a5f093c8066bad61a78307e0329c9a69"
FIXTURE="fictional-metrics-v1"
RULES=[
    {"purpose":"describe-distribution","condition":"need-totals","intent":sibling.GROUP},
    {"purpose":"check-completeness","condition":"need-coverage","intent":sibling.CHECK},
]

def interpret(fixture,purpose,condition):
    raw=prior.read_small(prior.ROOT/"fictional-request-policy.json")
    if prior.digest(raw)!=POLICY_SHA:
        raise ValueError("pinned request interpretation policy changed")
    if json.loads(raw,object_pairs_hook=prior.selector.unique_object)!={"schema":1,"fixture":FIXTURE,"rules":RULES}:
        raise ValueError("pinned request interpretation schema mismatch")
    if fixture!=FIXTURE:
        raise ValueError("fixture not in the closed fictional scope")
    match=[x for x in RULES if (x["purpose"],x["condition"])==(purpose,condition)]
    if len(match)!=1:
        raise ValueError("unknown, ambiguous or contradictory request; no action selected")
    intent=match[0]["intent"]
    if intent==sibling.GROUP:
        prior.policy(prior.EFFECT)
        prior.fixture()
        base_binding=prior.binding_hash(prior.EFFECT)
        effect=prior.EFFECT
    elif intent==sibling.CHECK:
        sibling.authorize()
        base_binding=sibling.bound()
        effect=sibling.EFFECT
    else:
        raise ValueError("interpreted route is not allowlisted")
    request={"fixture":fixture,"purpose":purpose,"condition":condition}
    decision={"disposition":"unique_fixed_fictional_intent","intent":intent,"effect":effect}
    request_sha=prior.digest(prior.encoded(request))
    binding=prior.digest(prior.encoded({"domain":"A07/closed-fictional-request/v1","normalized_request":request,
        "request_sha256":request_sha,"decision":decision,"request_policy_sha256":POLICY_SHA,
        "underlying_grant_binding_sha256":base_binding,"fixture_sha256":prior.EXPECTED_FIXTURE}))
    return {"request":request,"request_sha256":request_sha,**decision,
            "request_policy_sha256":POLICY_SHA,"underlying_grant_binding_sha256":base_binding,
            "fixture_sha256":prior.EXPECTED_FIXTURE,"binding_sha256":binding}

def ledger(intent,create=False):
    # Fixed Python branches to the two existing ledgers; no dynamic SQL/schema from input.
    if intent==sibling.GROUP:
        return prior.state_db(require_existing=not create),(
            "INSERT INTO caps VALUES(?,?,?,?,?)",
            "SELECT request_id,binding_hash,status,expiry FROM caps WHERE token_hash=?",
            "UPDATE caps SET status=? WHERE request_id=?",
            "INSERT INTO receipts VALUES(?,?,?)")
    if intent==sibling.CHECK:
        return sibling.ledger(create=create),(
            "INSERT INTO grants VALUES(?,?,?,?,?)",
            "SELECT id,binding,status,expiry FROM grants WHERE token_hash=?",
            "UPDATE grants SET status=? WHERE id=?",
            "INSERT INTO validation_receipts VALUES(?,?,?)")
    raise ValueError("unknown local grant destination")

def grant(preview):
    identity,token=secrets.token_hex(16),secrets.token_hex(32)
    db,(insert,_,__,___)=ledger(preview["intent"],create=True)
    with closing(db) as con,con:
        con.execute(insert,(identity,prior.digest(token.encode()),preview["binding_sha256"],"pending",int(time.time())+prior.BOUND_SECONDS))
    return {**preview,"status":"pending_confirmation","request_id":identity,"opaque_token":token}

def change(preview,op,token,confirmed):
    if not prior.TOKEN.fullmatch(token):
        raise ValueError("invalid opaque grant token")
    if op=="confirm" and not confirmed:
        raise ValueError("explicit operator confirmation required")
    intent=preview["intent"]
    db,(_,lookup,update,insert_receipt)=ledger(intent)
    with closing(db) as con,con:
        con.execute("BEGIN IMMEDIATE")
        row=con.execute(lookup,(prior.digest(token.encode()),)).fetchone()
        if not row or row[1]!=preview["binding_sha256"] or row[2]!="pending" or int(time.time())>=row[3]:
            raise ValueError("grant not active for the exact interpretation and destination")
        identity=row[0]
        if op=="revoke":
            con.execute(update,("revoked",identity))
            return {"status":"revoked","request_id":identity,"local_receipt_written":False,"external_effects":0}
        if op!="confirm":raise ValueError("unknown confirmation operation")
        if intent==sibling.GROUP:result=prior.aggregate(prior.fixture())
        elif intent==sibling.CHECK:result=sibling.validated_summary(sibling.authorize())
        else:raise ValueError("unknown fixed result type")
        r={**preview,"status":"completed_local_fictional_operation","request_id":identity,
           "result":result,"external_effects":0,"public_release":False}
        body=prior.encoded(r); checksum=prior.digest(body)
        con.execute(insert_receipt,(identity,checksum,body.decode()))
        con.execute(update,("used",identity))
        return {**r,"receipt_sha256":checksum}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="operation",required=True)
    for op in ("interpret","prepare","confirm","revoke"):
        a=sub.add_parser(op)
        a.add_argument("--fixture",required=True)
        a.add_argument("--purpose",required=True)
        a.add_argument("--condition",required=True)
        if op in ("confirm","revoke"):a.add_argument("--binding-sha256",required=True)
        if op=="confirm":a.add_argument("--operator-confirmed",action="store_true")
    a=p.parse_args()
    try:
        preview=interpret(a.fixture,a.purpose,a.condition)
        if a.operation=="interpret":
            result={**preview,"status":"interpreted_review_only","external_effects":0}
        elif a.operation=="prepare":
            result=grant(preview)
        else:
            if a.binding_sha256!=preview["binding_sha256"]:
                raise ValueError("request or interpretation binding mismatch")
            result=change(preview,a.operation,sys.stdin.readline(70).strip(),getattr(a,"operator_confirmed",False))
        print(json.dumps(result,indent=2,allow_nan=False))
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error) as e:
        p.exit(2,f"A07 closed request refused: {e}\n")
if __name__=="__main__":main()
