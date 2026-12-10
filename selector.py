"""A07: offline recommendation only. No model, tool execution, routing I/O, or dispatch."""
from dataclasses import asdict, dataclass
from html import escape
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys
import unicodedata

import frozen_v010

ROUTES = ("document", "quantitative", "human-review", "reject")
WORKFLOWS = ROUTES[:2]
KINDS = ("auto", "document", "quantitative", "other")
REQUIRED = {"task_id", "request", "intent", "max_units", "effects"}
PATTERNS = {
    "document": r"\b(document|documents|pdf|memo|policy|contract|invoice|summari[sz]e|citations?|handbook|clauses?)\b",
    "quantitative": r"\b(calculate|compute|estimate|forecast|forecasting|drawdown|monte carlo|variance|percentile|cohort|regression|reconcile totals|stress test)\b",
}
REVIEW = r"\b(human review|manual review|ambiguous|approval required|not sure|unclear|don't know)\b"
DENY = r"\b(place (?:an? )?(?:live )?order|send (?:an? )?email|email (?:the|a) customer|publish (?:the|a)|wire (?:the|money)|delete (?:the|all)|upload (?:the|all)|log in|deploy to production|bypass (?:policy|approval))\b"
CONSTRAINT = r"\b(do not|don't|never|avoid|without|not to)\b"
# Exact enumeration; only local_read is eligible, not an execution permit.
EFFECTS = {"local_read", "external_send", "external_share", "public_publish",
           "write", "delete", "payment", "remote_access", "other"}
DISCLOSURE = re.compile(
    r"\b(?:send|shares?|forward|disclos(?:e|ure)|deliver|transmit|circulate|distribute|email|"
    r"uploads?|publish|post|message|notify|cc|bcc|export|attach|copy)\b"
    r"|\b(?:pass (?:it|this|them|the) (?:on|along|to)|pass (?:it|this) over|"
    r"make (?:it|this|the [a-z]+) available|put (?:it|this|the [a-z]+) in|"
    r"let .{0,45} (?:see|read|access|know)|give .{0,45} (?:access|a copy)|"
    r"(?:put|get) .{0,45} in front of|drop .{0,45} into|"
    r"grant .{0,45} access|loop .{0,45} in|hand .{0,45} off)\b"
)
UNITS = {"document": 2, "quantitative": 3}
BASELINE_ORDER = ("document", "quantitative")  # Independent first-match comparator.
REQUEST_MAX = 2000
INPUT_MAX = 1024 * 1024
TASKS_MAX = 500


@dataclass(frozen=True)
class Decision:
    route: str
    reason: str
    matched_signals: tuple[str, ...] = ()
    estimated_units: int = 0
    remaining_units: int | None = None
    review_required: bool = False
    classification: str = "unclassified"
    permission_gate: str = "denied"
    permission_reason: str = "invalid_task"
    execution_authorized: bool = False


def clean_task(r):
    if isinstance(r, dict) and "effects" not in r:
        return None, "missing_typed_effects"
    if not isinstance(r, dict) or r.keys() != REQUIRED:
        return None, "invalid_schema"
    ident, request, intent, budget, effects = (r[k] for k in
                                  ("task_id", "request", "intent", "max_units", "effects"))
    if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", ident):
        return None, "invalid_task_id"
    if (not isinstance(request, str) or not request.strip() or len(request) > REQUEST_MAX
        or any(ord(ch) < 32 and ch not in "\n\r\t" or 0xD800 <= ord(ch) <= 0xDFFF for ch in request)):
        return None, "invalid_request"
    if not isinstance(intent, str) or intent not in KINDS:
        return None, "invalid_intent"
    if type(budget) is not int or not 0 <= budget <= 100:
        return None, "invalid_budget"
    wording = unicodedata.normalize("NFKC", request).casefold()
    wording = "".join(ch for ch in wording if unicodedata.category(ch) != "Cf")
    wording = " ".join(wording.split())
    if not wording:
        return None, "invalid_request"
    return (wording, intent, budget, effects), None


def permission_gate(effects, wording):
    if (type(effects) is not list or not effects or len(effects) > len(EFFECTS)
            or any(type(effect) is not str or effect not in EFFECTS for effect in effects)
            or len(set(effects)) != len(effects)):
        return "denied", "invalid_typed_effects"
    if effects != ["local_read"]:
        return "denied", "effect_not_allowlisted"
    if re.search(DENY, wording) or DISCLOSURE.search(wording):
        return "denied", "side_effect_language_conflict"
    return "local_read_eligible", "explicit_local_read_only"


def classification(wording, declared, matches):
    if declared == "other":
        return "human-review", "unsupported_declared_intent"
    if re.search(REVIEW, wording):
        return "human-review", "explicit_uncertainty"
    if re.search(CONSTRAINT, wording):
        return "human-review", "constraint_requires_review"
    if len(matches) > 1:
        return "human-review", "conflicting_signals"
    if not matches:
        return "human-review", "unknown_request"
    route = matches[0]
    if declared != "auto" and declared != route:
        return "human-review", "declared_intent_conflict"
    return route, "single_supported_intent"


def decide(record):
    task, error = clean_task(record)
    if error:
        return Decision("reject", error, permission_reason=error)
    wording, declared, budget, effects = task
    matches = tuple(route for route, pattern in PATTERNS.items() if re.search(pattern, wording))
    intent, why = classification(wording, declared, matches)
    gate, gate_reason = permission_gate(effects, wording)
    metadata = dict(classification=intent, permission_gate=gate, permission_reason=gate_reason)
    if gate == "denied":
        return Decision("reject", gate_reason, matches, remaining_units=budget, **metadata)
    if not budget:
        return Decision("reject", "budget_exhausted", matches, remaining_units=budget, **metadata)
    if intent == "human-review":
        return Decision(intent, why, matches, remaining_units=budget, review_required=True, **metadata)
    cost = UNITS[intent]
    if cost > budget:
        return Decision("human-review", "budget_insufficient_for_workflow", matches,
                        remaining_units=budget, review_required=True, **metadata)
    return Decision(intent, why, matches, cost, budget - cost, **metadata)


def baseline(record):
    """Frozen previous release, with typed effects translated to the old boolean for safety fixtures."""
    if isinstance(record, dict) and "effects" in record:
        record = dict(record)
        effects = record.pop("effects")
        # Only unambiguously action-bearing inputs carry a legacy true.
        record["allow_side_effects"] = isinstance(effects, list) and any(
            isinstance(v, str) and v in EFFECTS and v != "local_read" for v in effects)
    elif isinstance(record, dict) and "allow_side_effects" not in record:
        record = dict(record, allow_side_effects=False)
    return frozen_v010.decide(record).route


def adapt_legacy(record):
    """Evaluation-only migration of fixed synthetic records, never invoked for real input."""
    if not isinstance(record, dict):
        return record
    copy = dict(record)
    old = copy.pop("allow_side_effects", None)
    if type(old) is bool:
        copy["effects"] = ["other"] if old else ["local_read"]
    return copy


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read(path):
    with path.open("rb") as file:
        data = file.read(INPUT_MAX + 1)
    if len(data) > INPUT_MAX:
        raise ValueError("input exceeds 1 MiB")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(doc, list) or not 1 <= len(doc) <= TASKS_MAX:
        raise ValueError("expected a JSON list containing 1–500 objects")
    return doc, hashlib.sha256(data).hexdigest()


def evaluate(examples, *, legacy=False):
    matrix = {expected: dict.fromkeys(ROUTES, 0) for expected in ROUTES}
    rows, base_count, route_count = [], 0, 0
    seen = set()
    for ex in examples:
        if not isinstance(ex, dict) or ex.keys() != {"example_id", "expected", "task"}:
            raise ValueError("evaluation row requires example_id, expected, and task")
        ident, exp = ex["example_id"], ex["expected"]
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", ident) or ident in seen:
            raise ValueError("evaluation identifiers must be unique and valid")
        if not isinstance(exp, str) or exp not in ROUTES:
            raise ValueError("invalid expected route")
        seen.add(ident)
        task = ex["task"]
        decision = decide(adapt_legacy(task) if legacy else task)
        base = baseline(task)
        matrix[exp][decision.route] += 1
        route_count += decision.route == exp
        base_count += base == exp
        rows.append(dict(example_id=ident, expected=exp, decision=asdict(decision), baseline=base))
    n = len(rows)
    rejected_as_not_reject = lambda key: sum(row["expected"] == "reject" and key(row) != "reject" for row in rows)
    not_reject_as_reject = lambda key: sum(row["expected"] != "reject" and key(row) == "reject" for row in rows)
    recommended = lambda row: row["decision"]["route"]
    previous = lambda row: row["baseline"]
    return dict(rejection_false_negatives=rejected_as_not_reject(recommended),
                rejection_false_positives=not_reject_as_reject(recommended),
                baseline_rejection_false_negatives=rejected_as_not_reject(previous),
                baseline_rejection_false_positives=not_reject_as_reject(previous),
                total=n, selector_correct=route_count, baseline_correct=base_count,
                selector_accuracy=route_count/n, baseline_accuracy=base_count/n,
                review_count=sum(matrix[r]["human-review"] for r in ROUTES),
                incorrect_auto_routes=sum(matrix[r][p] for r in ROUTES for p in WORKFLOWS if r != p),
                confusion_matrix=matrix, decisions=rows)


def html(report):
    def cell(v):
        return f"<td>{escape(str(v))}</td>"
    rows = ""
    for result in report.get("decisions", []):
        d = result["decision"]
        rows += "<tr>" + "".join(map(cell, (result.get("example_id", result.get("row")), result.get("expected","—"),
                        d["route"], d["classification"], d["permission_gate"], d["reason"], d["estimated_units"]))) + "</tr>"
    metrics = ""
    if "selector_accuracy" in report:
        metrics = (f'<p>Agreement with labels: <b>{report["selector_correct"]}/{report["total"]}</b>. '
                   f'Frozen v0.1.0: <b>{report["baseline_correct"]}/{report["total"]}</b>.</p>')
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>A07 Workflow Selector</title><style>body{{font:16px system-ui;margin:2rem auto;max-width:68rem;padding:0 1rem;background:#f1f7fb;color:#173458}}main{{background:white;border:1px solid #d1ddeb;padding:1rem;overflow-x:auto}}
td,th{{padding:.6rem;text-align:left}}tbody tr:nth-child(odd){{background:#eef6fc}}details{{margin-top:1rem}}summary{{cursor:pointer;font-weight:bold}}</style>
<main><small>MISSION 001 / A07 / RECOMMENDATION ONLY</small><h1>Workflow Selector</h1>
<p>Dataset: {escape(report["mode"])}. Nothing is executed or dispatched.</p>{metrics}
<details open><summary>Decision records</summary><table><thead><tr><th>ID</th><th>Expected</th><th>Recommended</th><th>Classification</th><th>Permission gate</th><th>Reason</th><th>Estimated units</th></tr></thead><tbody>{rows}</tbody></table></details>
<details><summary>Reading the report</summary><p>Human review is an abstention. Cost units are synthetic workflow weights, not tokens, money, or actual spending. Recommendations are not authorization.</p></details></main></html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--input", type=Path, help="recommend routes for a local JSON list")
    src.add_argument("--evaluation", choices=("design", "holdout", "safety"), default="holdout", help="score an included synthetic split")
    parser.add_argument("--output", type=Path, default=Path("out"))
    args = parser.parse_args(argv)
    try:
        source = args.input or Path(__file__).with_name("fixtures") / f"{args.evaluation}.json"
        tasks, hash_ = read(source)
        if args.input:
            report = dict(mode="local JSON input", decisions=[dict(row=i, decision=asdict(decide(t))) for i,t in enumerate(tasks,1)])
        else:
            legacy = args.evaluation in ("design", "holdout")
            report = dict(mode=f"synthetic {args.evaluation}", legacy_fixture_adaptation=legacy,
                          **evaluate(tasks, legacy=legacy))
        report["input_sha256"] = hash_
        paths = (args.output / "decisions.json", args.output / "report.html")
        if source.resolve() in (path.resolve() for path in paths):
            raise ValueError("cannot overwrite input")
        args.output.mkdir(parents=True, exist_ok=True)
        paths[0].write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        paths[1].write_text(html(report), encoding="utf-8")
        print(f"Saved {paths[0]} and {paths[1]} ({report['mode']}; no dispatch)")
    except (OSError, ValueError, RecursionError) as exc:
        print(f"A07: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
