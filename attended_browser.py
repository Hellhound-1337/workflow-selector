"""Loopback-only attended operator UI for the existing four fixed local actions."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import secrets
import time
from urllib.parse import parse_qs

import attended_selector as gate
import advisory_ui
import receipt_review
import attended_model

EXAMPLE='''{
  "schema": "a07-local-metrics-v1",
  "request": "measure local metrics",
  "effects": ["local_read"],
  "max_units": 4,
  "data": [8, -3, 12],
  "actions": [
    {"id": "rows", "kind": "count", "params": {}},
    {"id": "verify", "kind": "reconcile", "params": {"expected_total": 17}}
  ]
}'''
LABELS={'dry-run':'Preview only', 'pending_approval':'Awaiting explicit approval',
        'approved_for_one_use':'Approved for one run', 'revoked':'Revoked',
        'completed_local':'Completed locally'}
PATHS={'draft','preview','prepare','approve','run','revoke','receipt','recommend',receipt_review.ROUTE}|attended_model.PATHS
MAX_REVIEWS=128


def pretty(data):
    return json.dumps(data,indent=2,ensure_ascii=True,allow_nan=False)


def read(raw):
    # The browser form normalizes newlines; bind to this actual captured text.
    captured=raw.replace('\r\n','\n').replace('\r','\n')
    data=captured.encode()
    if not 0<len(data)<=gate.MAX_PLAN_BYTES:
        raise ValueError('Use a typed plan under the local 32 KiB limit.')
    try:
        plan=json.loads(captured,object_pairs_hook=gate.unique_object,parse_constant=gate.not_constant)
    except (json.JSONDecodeError,RecursionError):
        raise ValueError('Enter bounded ordered JSON with unique keys.') from None
    gate.plan_check(plan)
    return captured,plan,sha256(data).hexdigest()


GUIDED={
    'count':('count local metric rows','Count entries',{}),
    'sum':('total local metric values','Calculate a total',{}),
    'reconcile':('reconcile local metric totals','Compare to expected total',{'expected':'expected_total'}),
    'range-check':('validate local metric range','Check inclusive limits',{'minimum':'minimum','maximum':'maximum'}),
}
GUIDED_FORM={'operator','goal','amounts','expected','minimum','maximum'}
INTEGER=re.compile(r'-?(?:0|[1-9][0-9]{0,8})\Z',re.ASCII)


def build_draft(goal,amounts,expected,minimum,maximum):
    """Translate closed operator choices into the existing typed plan only."""
    if goal not in GUIDED:
        raise ValueError('Choose one listed local task; no plan was created.')
    if not 1<=len(amounts)<=1600:
        raise ValueError('Enter up to 100 signed integers, separated by commas or newlines.')
    rows=re.split(r',|\r\n|\n|\r',amounts.strip())
    if len(rows)>gate.MAX_ROWS or any(not INTEGER.fullmatch(x.strip(' \t')) for x in rows):
        raise ValueError('Each amount must be a signed integer; no blank or non-numeric rows.')
    purpose,_,needed=GUIDED[goal]
    supplied={'expected':expected,'minimum':minimum,'maximum':maximum}
    for key,value in supplied.items():
        if key in needed and not INTEGER.fullmatch(value.strip()):
            raise ValueError('Enter the selected task’s required integer parameters.')
        if key not in needed and value.strip():
            raise ValueError('Clear parameters not required for the selected task.')
    plan={'schema':gate.SCHEMA,'request':purpose,'effects':['local_read'],
          'max_units':gate.REGISTRY[goal]['cost'],'data':[int(x) for x in rows],
          'actions':[{'id':'review-metrics','kind':goal,
                      'params':{target:int(supplied[key]) for key,target in needed.items()}}]}
    gate.plan_check(plan)
    return pretty(plan),'review-metrics'


def review_receipt(engine_result,review,plan,step):
    """Add review context without changing the persisted one-use engine receipt."""
    context={
        'canonical_plan_sha256':gate.digest(gate.encode(plan)),
        'browser_plan_text_sha256':review.text_digest,
        'reviewed_action_id':step['id'],
        'reviewed_action_kind':step['kind'],
        'scope':'one selected local aggregate',
        'policy':gate.POLICY,
        'classifier_called':False,
        'external_effects':0,
    }
    # The engine's run/replay receipt SHA identifies the persisted result. This
    # second checksum identifies the displayed review context, not a signature.
    return {**engine_result,'captured_plan_text_sha256':review.text_digest,
            'review_context':context,
            'review_context_sha256':gate.digest(gate.encode(dict(
                engine_receipt_sha256=engine_result['receipt_sha256'],context=context)))}


@dataclass
class Review:
    text_digest: str
    action: str
    expires: int
    status: str = 'dry-run'
    token: str | None = None
    receipt: dict | None = None


class Session:
    def __init__(self):
        self.operator=secrets.token_hex(32)
        self.reviews={}
        self.model_reviews=attended_model.Reviews()

    def operation(self,route,raw,action,handle,confirmation,now=None):
        now=int(time.time()) if now is None else now
        captured,plan,exact=read(raw)
        step,_=gate.check_binding(plan,action)
        if route=='preview':
            for key in [key for key,r in self.reviews.items() if now>=r.expires]:
                del self.reviews[key]
            if len(self.reviews)>=MAX_REVIEWS:
                raise ValueError('Review limit reached. Restart in the same approved workspace after pending approvals expire.')
            handle=secrets.token_hex(32)
            review=Review(exact,action,now+gate.EXPIRE_SECONDS)
            self.reviews[handle]=review
        else:
            review=self.reviews.get(handle)
            if review is None or now>=review.expires:
                raise ValueError('Preview is stale or expired. Review the current plan before requesting approval.')
            if not secrets.compare_digest(exact,review.text_digest) or action!=review.action:
                raise ValueError('Plan text or selected action changed. Preview the current exact draft again.')
            if route=='prepare':
                if review.status!='dry-run':
                    raise ValueError('This reviewed action already has a grant.')
                grant=gate.prepare(plan,action,now=now)
                review.token=grant['token']
                # A preview and a prepared grant have separate phases.
                # Once prepared, the existing ledger deadline is authoritative.
                review.expires=grant['expires_epoch']
                review.status=grant['status']
            elif route=='receipt':
                if review.receipt is None:
                    raise ValueError('No completed receipt exists for this exact review.')
                return captured,handle,review,None,review.receipt
            else:
                permitted={'approve':{'pending_approval'},'run':{'approved_for_one_use','completed_local'},
                           'revoke':{'pending_approval','approved_for_one_use'}}
                if route not in permitted or review.status not in permitted[route]:
                    raise ValueError('This transition is not permitted in the current review state.')
                result=gate.act(plan,action,review.token,route,confirm=confirmation,now=now)
                review.status=result['status']
                if route=='run':
                    review.receipt=review_receipt(result,review,plan,step)
        return captured,handle,review,gate.preview(plan),None


def render(operator,raw=EXAMPLE,action='verify',handle='',review=None,preview=None,error=None,advisory=None,saved_report=None,model_handle="",model_entry=None,model_audit=None):
    e=escape
    status=review.status if review else ''
    state=''
    controls=''
    alert=f'<p role="alert" class="alert" tabindex="-1" autofocus>{e(error)}</p>' if error else ''
    options=''.join(f'<option value="{key}">{e(label)}</option>' for key,(_,label,_) in GUIDED.items())
    if review:
        selected=next(item for item in preview['actions'] if item['id']==action)
        until=datetime.fromtimestamp(review.expires,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        expiry_label='Unprepared preview expires' if status=='dry-run' else 'Prepared grant expires'
        focus=' tabindex="-1" autofocus' if not error else ' tabindex="-1"'
        state=f'''<section id="review"><h2{focus}>{LABELS[status]}</h2>
<p><strong>Selected:</strong> {e(action)} · {e(selected['kind'])} · {selected['units']} unit(s). Parameters: <code>{e(pretty(selected['params']))}</code>.</p>
<p id="review-scope"><strong>Scope:</strong> one selected local aggregate, no external effects. {preview['input_rows']} input rows; full plan budget in use: {preview['units']} units.</p>
<p>Captured text SHA-256 <code>{e(review.text_digest)}</code> · <span id="review-expiry">{expiry_label} {until}</span>.</p>'''
        if review.receipt:
            state+=f'<h3>Aggregate receipt</h3><p>Engine result and browser review have separate checksums. No raw input or capability token is included.</p><pre>{e(pretty(review.receipt))}</pre>'
        button=lambda name,label:f'<button form="plan-form" formaction="/{name}">{label}</button>'
        if status=='dry-run':
            controls=button('prepare','Prepare this exact action')
        elif status=='pending_approval':
            controls='<p><label><input name="confirm" type="checkbox" value="yes" form="plan-form" aria-describedby="review-scope"> I approve only the exact selected local action shown above.</label></p>'+button('approve','Approve one use')+button('revoke','Revoke pending grant')
        elif status=='approved_for_one_use':
            controls=button('run','Run approved action')+button('revoke','Revoke before run')
        elif status=='completed_local':
            controls=button('receipt','Download aggregate receipt')+button('run','Verify prior receipt without rerunning')
        elif status=='revoked':
            state+='<p>No action can run under this revoked grant.</p>'
        if controls:
            state+='<div role="group" aria-label="Actions for this exact review">'+controls+'</div>'
        state+='</section>'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>A07 · Attended workflow review</title><style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}body{{background:#101d2a;color:#ecf2f6;font:1rem/1.55 system-ui;margin:0}}
main{{max-width:1120px;margin:auto;padding:1.1rem}}h1{{font-size:clamp(2rem,6vw,3.5rem);margin:.2em 0;line-height:1.05}}
section{{background:#1c3040;border:1px solid #547487;border-radius:12px;padding:1rem;margin:1rem 0}}
small,strong,a{{color:#95f0d7}}textarea,input,button{{font:inherit}}textarea,input:not([type=checkbox]){{display:block;width:100%;margin:.4em 0;padding:.4em}}
textarea,pre,code{{font-family:ui-monospace,monospace}}pre,code{{white-space:pre-wrap;overflow-wrap:anywhere}}
button{{background:#95f0d7;color:#0e271f;border:0;border-radius:6px;font-weight:bold;padding:.55rem .8rem;margin:.25rem .3rem .25rem 0}}
button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,a:focus-visible,[tabindex]:focus-visible{{outline:3px solid #ffd5a1;outline-offset:3px}}.alert{{background:#4c2931;color:#ffddd7;padding:.65rem}}
</style></head><body><main><small>A07 · DETERMINISTIC PERMISSION DESK</small>
<h1>Attended workflow review</h1><p>Approve a single explicitly local metric operation. The optional experimental classifier has no role in this workbench.</p><nav aria-label="Operator choices"><a href="#advisory">Recommend a workflow</a> · <a href="#guided">Build a local metric review</a> · <a href="#plan-form">Edit an exact plan</a> · <a href="#inspect-saved">Inspect a saved receipt</a> · <a href="#attended-model">Review a saved model route</a></nav>
{alert}{state}{advisory_ui.render(operator,advisory)}{receipt_review.render(operator,saved_report)}{attended_model.render(operator,model_handle,model_entry,model_audit)}<section id="guided"><h2>Build a local review without JSON</h2>
<p>Choose one task and enter fictional signed integers. This creates a preview only: it cannot prepare, approve or run a grant.</p>
<form method="post" action="/draft"><input type="hidden" name="operator" value="{e(operator)}">
<label for="goal">Local task</label> <select id="goal" name="goal" required><option value="">Choose a task</option>{options}</select>
<label for="amounts">Amounts (one per line or comma-separated)</label><textarea id="amounts" name="amounts" rows="3" maxlength="1600" required></textarea>
<label for="expected">Expected total (compare task only)</label><input id="expected" name="expected" maxlength="12" inputmode="numeric">
<label for="minimum">Minimum (range task only)</label><input id="minimum" name="minimum" maxlength="12" inputmode="numeric">
<label for="maximum">Maximum (range task only)</label><input id="maximum" name="maximum" maxlength="12" inputmode="numeric">
<button>Build and preview local draft</button></form></section>
<section><h2>Edit a typed plan</h2><p>Supported actions: count, sum, reconcile and inclusive range-check. Inline signed integer fixtures only. New edits always require a new preview. No arbitrary commands, links, network, connectors, external sends or destinations.</p>
<form id="plan-form" method="post" action="/preview"><input type="hidden" name="operator" value="{e(operator)}">
<input name="handle" type="hidden" value="{e(handle)}">
<label for="action">Exact selected action ID</label><input id="action" name="action" maxlength="24" required value="{e(action)}">
<label for="plan">Typed local metrics JSON</label><textarea id="plan" name="plan" required rows="12" maxlength="32768">
{e(raw)}</textarea>
<button>Preview selected action</button></form></section>
<p>Revoke a pending or approved grant before running. A completed audit receipt can be replayed, not the action. Use one trusted local operator session; restarting ends browser review access.</p>
</main></body></html>'''


class Handler(BaseHTTPRequestHandler):
    timeout=5
    def log_message(self,*_):
        pass

    def reply(self,status,body,name=None):
        raw=body.encode()
        self.send_response(status)
        headers={'Content-Type':'application/json; charset=utf-8' if name else 'text/html; charset=utf-8',
          'Content-Length':str(len(raw)),'Cache-Control':'no-store','Referrer-Policy':'same-origin',
          'X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}
        if name:
            headers['Content-Disposition']=f'attachment; filename="{name}"'
        for k,v in headers.items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.headers.get_all('Host')!=[self.server.host] or self.path!='/':
            self.send_error(404)
            return
        self.reply(200,render(self.server.review.operator))

    def do_POST(self):
        if (self.headers.get_all('Host')!=[self.server.host] or self.headers.get_all('Origin')!=['http://'+self.server.host]
            or self.headers.get('Sec-Fetch-Site')=='cross-site' or self.path[1:] not in PATHS
            or self.headers.get_content_type()!='application/x-www-form-urlencoded'
            or self.headers.get('Transfer-Encoding') or self.headers.get('Content-Encoding')):
            self.send_error(403)
            return
        ses=self.server.review
        val=None
        model_context=None
        try:
            sizes=self.headers.get_all('Content-Length') or []
            if len(sizes)!=1 or not sizes[0].isascii() or not sizes[0].isdigit() or len(sizes[0])>6:
                raise ValueError('Invalid form length.')
            length=int(sizes[0])
            if not 0<length<=3*gate.MAX_PLAN_BYTES+1024:
                raise ValueError('Form exceeds the local submission limit.')
            raw=self.rfile.read(length)
            if len(raw)!=length:
                raise ValueError('Incomplete form.')
            drafting=self.path=='/draft'
            advising=self.path=='/recommend'
            modeling=self.path[1:] in attended_model.PATHS
            if modeling and length>12000:raise ValueError('Use a bounded local model review form.')
            inspecting=self.path=='/'+receipt_review.ROUTE
            if inspecting and length>25000:
                raise ValueError('Saved receipt exceeds the local size limit.')
            if advising and length>25000:
                raise ValueError('Advisory input exceeds the local limit.')
            if drafting and length>8000:
                raise ValueError('Guided input exceeds the local limit.')
            fields=parse_qs(raw.decode('ascii'),strict_parsing=True,max_num_fields=9 if modeling else 6 if drafting else 5,
                            errors='strict',keep_blank_values=True)
            if modeling:
                route=self.path[1:]
                keys=({*advisory_ui.FORM,'attest'} if route==attended_model.DRAFT else
                     {'operator','handle'} if route==attended_model.PACKET else
                     {'operator','handle','reply','reply_sha','provider','configured_model','task','attest','output'})
                if set(fields)!=keys or any(len(v)!=1 for v in fields.values()):
                    raise ValueError('Use each displayed model review field once.')
                args={k:v[0] for k,v in fields.items()}
                if not secrets.compare_digest(ses.operator.encode(),args.pop('operator').encode()):
                    self.send_error(403);return
                if route==attended_model.DRAFT:
                    key,entry=ses.model_reviews.freeze(**args)
                    self.reply(200,render(ses.operator,model_handle=key,model_entry=entry));return
                key=args.pop('handle')
                entry=ses.model_reviews.selected(key)
                model_context=(key,entry)
                if route==attended_model.PACKET:
                    self.reply(200,entry.packet.decode(),'A07-fictional-route-packet.json');return
                out=args.pop('output')
                if out not in ('html','json'):raise ValueError('Choose a view or audit download.')
                audit=ses.model_reviews.inspect(key,raw=args.pop('reply'),**args)
                if out=='json':self.reply(200,attended_model.encode(audit).decode(),'A07-attended-route-audit.json')
                else:self.reply(200,render(ses.operator,model_handle=key,model_entry=entry,model_audit=audit))
                return
            if inspecting:
                if set(fields)!=receipt_review.FORM or any(len(v)!=1 for v in fields.values()):
                    raise ValueError('Use the exact saved-receipt form.')
                args={k:v[0] for k,v in fields.items()}
                if not secrets.compare_digest(ses.operator.encode(),args['operator'].encode()):
                    self.send_error(403);return
                out=receipt_review.inspect(args['saved_receipt'],args['trusted_checksum'])
                self.reply(200,render(ses.operator,saved_report=out));return
            if advising:
                if set(fields)!=advisory_ui.FORM or any(len(v)!=1 for v in fields.values()):
                    raise ValueError('Use the exact local advisory review form.')
                args={k:v[0] for k,v in fields.items()}
                if not secrets.compare_digest(ses.operator.encode(),args.pop('operator').encode()):
                    self.send_error(403)
                    return
                self.reply(200,render(ses.operator,advisory=advisory_ui.recommend(**args)))
                return
            if drafting:
                if set(fields)!=GUIDED_FORM or any(len(v)!=1 for v in fields.values()):
                    raise ValueError('Use the exact guided local review form.')
                params={k:v[0] for k,v in fields.items()}
                if not secrets.compare_digest(ses.operator.encode(),params.pop('operator').encode()):
                    self.send_error(403)
                    return
                plan,action=build_draft(**params)
                text,handle,review,preview,_=ses.operation('preview',plan,action,'',False)
                self.reply(200,render(ses.operator,text,review.action,handle,review,preview))
                return
            mandatory={'operator','handle','action','plan'}
            if set(fields) not in (mandatory,mandatory|{'confirm'}) or any(len(v)!=1 for v in fields.values()):
                raise ValueError('Use the exact local review form.')
            val={k:v[0] for k,v in fields.items()}
            if not secrets.compare_digest(ses.operator.encode(),val['operator'].encode()):
                self.send_error(403)
                return
            text,handle,review,preview,output=ses.operation(self.path[1:],val['plan'],val['action'],val['handle'],
                                                             val.get('confirm')=='yes')
            if output:
                self.reply(200,pretty(output)+'\n','a07-aggregate-receipt.json')
            else:
                self.reply(200,render(ses.operator,text,review.action,handle,review,preview))
        except ValueError as err:
            msg=str(err) if type(err) is ValueError else 'Unreadable local review input.'
            # Preserve a still-valid context only when its exact reviewed value
            # and action are unchanged. Never echo untrusted malformed data.
            if val is not None:
                try:
                    text,plan,fingerprint=read(val['plan'])
                    prior=ses.reviews.get(val['handle'])
                    if (prior and int(time.time())<prior.expires and val['action']==prior.action and
                        secrets.compare_digest(fingerprint,prior.text_digest)):
                        self.reply(422,render(ses.operator,text,prior.action,val['handle'],prior,gate.preview(plan),msg))
                        return
                except ValueError:
                    pass
            if model_context:
                self.reply(422,render(ses.operator,error=msg,model_handle=model_context[0],model_entry=model_context[1]))
                return
            self.reply(422,render(ses.operator,error=msg))
        except OSError:
            return


def serve(port):
    with HTTPServer(('127.0.0.1',port),Handler) as app:
        app.host=f'127.0.0.1:{app.server_port}'
        app.review=Session()
        print('http://'+app.host,flush=True)
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            pass
