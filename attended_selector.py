"""A07 local attended workflow selector; no arbitrary tools or destinations."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import time

from selector import clean_task, permission_gate, unique_object

SCHEMA = "a07-local-metrics-v1"
STORE = ".a07-attended"
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}\.json", re.ASCII)
NAME = re.compile(r"[a-z][a-z0-9-]{0,23}", re.ASCII)
TOKEN = re.compile(r"[a-f0-9]{64}", re.ASCII)
MAX_PLAN_BYTES = 32768
MAX_ROWS = 100
MAX_AMOUNT = 1_000_000
EXPIRE_SECONDS = 600
MAX_GRANTS = 1000
POLICY = "a07-local-metrics-policy-v1"
REGISTRY = {
    "count": {"params": (), "cost": 1, "purpose": "Count nonempty local metric rows."},
    "sum": {"params": (), "cost": 1, "purpose": "Total signed integer amounts without returning row data."},
    "reconcile": {"params": ("expected_total",), "cost": 2, "purpose": "Compare the calculated total with a stated expected total."},
    "range-check": {"params": ("minimum", "maximum"), "cost": 2, "purpose": "Count values outside the operator's inclusive range."},
}
PURPOSES = {
    "measure local metrics": tuple(REGISTRY),
    "count local metric rows": ("count",),
    "total local metric values": ("sum",),
    "reconcile local metric totals": ("count", "sum", "reconcile"),
    "validate local metric range": ("count", "range-check"),
}


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def not_constant(_):
    raise ValueError("Nonstandard JSON values are not allowed.")


def read_plan(basename):
    if type(basename) is not str or not FILE.fullmatch(basename):
        raise ValueError("Specify a local plan JSON basename; no directories or URLs.")
    fd = os.open(basename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Only regular, unlinked plan files are accepted.")
        raw = f.read(MAX_PLAN_BYTES+1)
    if not 0 < len(raw) <= MAX_PLAN_BYTES:
        raise ValueError("Plan size must be 1–32768 bytes.")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=not_constant)
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("Use bounded UTF-8 JSON with unique keys.") from None


def plan_check(plan):
    keys = {"schema", "request", "effects", "max_units", "data", "actions"}
    if type(plan) is not dict or set(plan) != keys or plan["schema"] != SCHEMA:
        raise ValueError("Plan must use the exact local metric schema; no destination fields.")
    task = {k: plan[k] for k in ("request", "effects", "max_units")}
    payload, reason = clean_task({**task, "task_id": "attended", "intent": "auto"})
    if reason:
        raise ValueError(reason)
    wording, _, budget, effects = payload
    if permission_gate(effects, wording)[0] == "denied":
        raise ValueError("Effect or disclosure language denied by the independent permission gate.")
    if wording not in PURPOSES:
        raise ValueError("Purpose is not an exact supported local action; attended review required.")
    allowed = PURPOSES[wording]
    data, steps = plan["data"], plan["actions"]
    if type(data) is not list or not 1 <= len(data) <= MAX_ROWS or any(
        type(x) is not int or not -MAX_AMOUNT <= x <= MAX_AMOUNT for x in data
    ):
        raise ValueError("Supply 1–100 signed integer amounts within the declared bounds.")
    if type(steps) is not list or not 1 <= len(steps) <= 4:
        raise ValueError("A plan needs 1–4 local actions.")
    costs, ids = 0, set()
    for step in steps:
        if type(step) is not dict or set(step) != {"id", "kind", "params"}:
            raise ValueError("Action schema refuses arbitrary tools and destinations.")
        ident, kind, params = step["id"], step["kind"], step["params"]
        if type(ident) is not str or not NAME.fullmatch(ident) or ident in ids:
            raise ValueError("Action IDs must be short unique ASCII identifiers.")
        if type(kind) is not str or kind not in allowed:
            raise ValueError("Action is not allowed for this reviewed purpose.")
        if type(params) is not dict or set(params) != set(REGISTRY[kind]["params"]):
            raise ValueError("Unexpected or missing typed action parameters.")
        if any(type(x) is not int or not -100*MAX_AMOUNT <= x <= 100*MAX_AMOUNT for x in params.values()):
            raise ValueError("Action parameters must be bounded signed integers.")
        if kind == "range-check" and params["minimum"] > params["maximum"]:
            raise ValueError("Minimum cannot exceed maximum.")
        costs += REGISTRY[kind]["cost"]
        ids.add(ident)
    if costs > budget:
        raise ValueError("Plan exceeds declared local work budget.")
    return allowed, costs


def preview(plan):
    allowed, costs = plan_check(plan)
    return {"status": "dry-run", "model": "unavailable_not_called", "plan_sha256": digest(encode(plan)),
            "effect": "local_read", "destination": "operator stdout and private aggregate receipt only",
            "options": [{k: REGISTRY[k]["purpose"]} for k in allowed],
            "actions": [{**x, "units": REGISTRY[x["kind"]]["cost"]} for x in plan["actions"]],
            "units": costs, "input_rows": len(plan["data"]), "execution_authorized": False,
            "external_effects": 0}


def check_binding(plan, action):
    plan_check(plan)
    step = next((x for x in plan["actions"] if x["id"] == action), None)
    if step is None:
        raise ValueError("Selected action is not in the exact current plan.")
    bound = {"policy": POLICY, "scope": "attended_local_pure_aggregate_v1",
             "plan_sha256": digest(encode(plan)), "action": step}
    return step, digest(encode(bound))


@contextmanager
def database(create):
    directory = Path.cwd() / STORE
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    def require(path, dir_):
        st = path.lstat()
        predicate = stat.S_ISDIR if dir_ else stat.S_ISREG
        if not predicate(st.st_mode) or (not dir_ and st.st_nlink != 1):
            raise ValueError("Unexpected linked or unsupported local ledger target.")
    require(directory, True)
    file = directory / "state.sqlite"
    if create:
        fd = os.open(file, os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        os.close(fd)
    require(file, False)
    for side in ("state.sqlite-shm", "state.sqlite-wal", "state.sqlite-journal"):
        candidate = directory / side
        if os.path.lexists(candidate):
            require(candidate, False)
    with closing(sqlite3.connect(file.as_uri()+"?mode=rw", uri=True, timeout=2)) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        if create:
            con.execute("""CREATE TABLE IF NOT EXISTS actions(
                token TEXT PRIMARY KEY, binding TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL, expires INTEGER NOT NULL,
                receipt TEXT, receipt_sha TEXT)""")
        yield con


def prepare(plan, action, now=None):
    step, binding = check_binding(plan, action)
    token = secrets.token_hex(32)
    expires = (int(time.time()) if now is None else now) + EXPIRE_SECONDS
    with database(True) as con, con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT count(*) FROM actions").fetchone()[0] >= MAX_GRANTS:
            raise ValueError("Local ledger limit is reached; use a new approved private workspace.")
        try:
            con.execute("INSERT INTO actions VALUES (?, ?, 'pending', ?, NULL, NULL)",
                        (digest(token), binding, expires))
        except sqlite3.IntegrityError:
            raise ValueError("This exact scoped action already has a recorded grant.") from None
    return {"status": "pending_approval", "action": step, "binding_sha256": binding,
            "expires_epoch": expires, "token": token, "execution_authorized": False}


def compute(step, data):
    kind, params = step["kind"], step["params"]
    if kind == "count":
        return {"row_count": len(data)}
    if kind == "sum":
        return {"total": sum(data)}
    if kind == "reconcile":
        total, expected = sum(data), params["expected_total"]
        return {"total": total, "expected": expected, "difference": total-expected, "matches": total==expected}
    if kind == "range-check":
        count = sum(not params["minimum"] <= x <= params["maximum"] for x in data)
        return {"checked": len(data), "outside_range": count, "all_within_range": count==0}
    raise RuntimeError("No implementation for a non-allowlisted action.")


def act(plan, action, token, operation, confirm=False, now=None):
    step, binding = check_binding(plan, action)
    if type(token) is not str or not TOKEN.fullmatch(token):
        raise ValueError("Missing or invalid opaque approval token.")
    if operation == "approve" and confirm is not True:
        raise ValueError("Explicit human confirmation is required.")
    when = int(time.time()) if now is None else now
    key = digest(token)
    with database(False) as con, con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT binding,status,expires,receipt,receipt_sha FROM actions WHERE token=?",(key,)).fetchone()
        if row is None or not secrets.compare_digest(binding, row[0]):
            raise ValueError("Capability is unknown or does not match the exact plan and selected action.")
        _, status, expiry, receipt, saved_sha = row
        if operation == "run" and status == "used":
            if receipt is None or saved_sha != digest(receipt):
                raise ValueError("Stored receipt integrity check failed.")
            return {**json.loads(receipt), "receipt_sha256": saved_sha, "replayed": True}
        if when >= expiry or status in ("revoked", "used"):
            raise ValueError("Approval is revoked, expired or already used.")
        if operation == "revoke" and status in ("pending", "approved"):
            con.execute("UPDATE actions SET status='revoked' WHERE token=?", (key,))
            return {"status": "revoked", "binding_sha256": binding, "execution_authorized": False}
        if operation == "approve" and status == "pending":
            con.execute("UPDATE actions SET status='approved' WHERE token=?", (key,))
            return {"status": "approved_for_one_use", "binding_sha256": binding, "execution_authorized": True}
        if operation != "run" or status != "approved":
            raise ValueError("This exact action is not approved for execution.")
        result = {"status": "completed_local", "action_id": action, "kind": step["kind"],
                  "binding_sha256": binding, "result": compute(step, plan["data"]), "external_effects": 0}
        raw = encode(result)
        receipt_sha = digest(raw)
        con.execute("UPDATE actions SET status='used',receipt=?,receipt_sha=? WHERE token=?", (raw,receipt_sha,key))
        return {**result,"receipt_sha256":receipt_sha,"replayed":False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    workspace=sub.add_parser("workspace",help="Open attended browser review in an explicit private directory.")
    workspace.add_argument("--workspace",required=True,type=Path)
    workspace.add_argument("--port",type=int,default=0)
    sub.add_parser("recommend", help="Read one local advisory request from stdin; no execution authority.")
    for cmd in ("preview", "prepare", "approve", "revoke", "run"):
        q = sub.add_parser(cmd)
        q.add_argument("--plan", required=True, help="Exact JSON basename in the approved private workspace.")
        if cmd != "preview":
            q.add_argument("--action", required=True)
        if cmd == "approve":
            q.add_argument("--confirm-human", action="store_true")
    a = p.parse_args(argv)
    try:
        if a.command == "workspace":
            from attended_browser import serve
            if a.workspace.is_symlink() or not a.workspace.is_dir():
                raise ValueError("Choose an existing approved private workspace directory.")
            os.chdir(a.workspace)
            serve(a.port)
            return 0
        if a.command == "recommend":
            from local_intent import TEXT_CAP, runtime
            prompt = sys.stdin.read(TEXT_CAP+3).rstrip("\r\n")
            result = runtime(prompt)
            print(json.dumps(result, indent=2, allow_nan=False))
            return 0
        plan = read_plan(a.plan)
        if a.command == "preview":
            result = preview(plan)
        elif a.command == "prepare":
            result = prepare(plan, a.action)
        else:
            # Avoid emitting capability tokens into a command line, process list or result.
            token = sys.stdin.readline(66).rstrip("\r\n")
            result = act(plan, a.action, token, a.command, getattr(a, "confirm_human", False))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"A07: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
