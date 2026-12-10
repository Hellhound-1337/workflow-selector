"""Review only completed receipt integrity; no ledger, grant, dispatch, or action calls."""
from html import escape
import json,re,secrets

# Imported constants, canonical encoding and duplicate-key checker only.
from attended_selector import POLICY, REGISTRY, encode, digest, unique_object, not_constant

ROUTE='inspect-receipt'
FORM={'operator','saved_receipt','trusted_checksum'}
MAX_RAW=8192
SHA=re.compile(r'[0-9a-f]{64}\Z',re.ASCII)
ACTION=re.compile(r'[a-z][a-z0-9-]{0,23}\Z',re.ASCII)
CORE={'status','action_id','kind','binding_sha256','result','external_effects'}
CONTEXT={'canonical_plan_sha256','browser_plan_text_sha256','reviewed_action_id',
         'reviewed_action_kind','scope','policy','classifier_called','external_effects'}
FIELDS={
 'count':{'row_count':int},'sum':{'total':int},
 'reconcile':{'total':int,'expected':int,'difference':int,'matches':bool},
 'range-check':{'checked':int,'outside_range':int,'all_within_range':bool},
}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def inspect(raw,trusted=''):
    need(0<len(raw.encode())<=MAX_RAW,'Choose one saved receipt under 8 KiB.')
    try:obj=json.loads(raw,object_pairs_hook=unique_object,parse_constant=not_constant)
    except (ValueError,RecursionError):raise ValueError('Use a complete receipt with unique JSON keys.') from None
    need(type(obj) is dict and set(obj)==CORE|{'receipt_sha256','replayed','captured_plan_text_sha256',
                                             'review_context','review_context_sha256'},
         'Use the downloaded aggregate browser receipt, not a plan or grant.')
    need(obj['status']=='completed_local' and type(obj['external_effects']) is int and obj['external_effects']==0
         and type(obj['replayed']) is bool and isinstance(obj['action_id'],str) and ACTION.fullmatch(obj['action_id'])
         and isinstance(obj['kind'],str) and obj['kind'] in REGISTRY,
         'The receipt does not describe the expected completed local scope.')
    q=obj['review_context']
    need(type(q) is dict and set(q)==CONTEXT and q['scope']=='one selected local aggregate' and q['policy']==POLICY
         and q['classifier_called'] is False and type(q['external_effects']) is int and q['external_effects']==0
         and q['reviewed_action_id']==obj['action_id'] and q['reviewed_action_kind']==obj['kind']
         and q['browser_plan_text_sha256']==obj['captured_plan_text_sha256'],
         'The review context does not match the declared local action.')
    need(all(isinstance(x,str) and SHA.fullmatch(x) for x in
            (obj['binding_sha256'],obj['receipt_sha256'],obj['review_context_sha256'],q['canonical_plan_sha256'],q['browser_plan_text_sha256'])),
         'One or more receipt checksums are malformed.')
    shape=FIELDS[obj['kind']];result=obj['result']
    need(type(result) is dict and set(result)==set(shape)
         and all(type(result[k]) is v and (v is bool or abs(result[k])<=10**12) for k,v in shape.items()),
         'Expected the allowlisted bounded aggregate result, not raw data or proof of execution.')
    if obj['kind']=='reconcile':
        need(result['difference']==result['total']-result['expected'] and result['matches']==(result['difference']==0),
             'The reconciliation fields disagree.')
    if obj['kind']=='range-check':
        need(0<=result['outside_range']<=result['checked']<=100 and result['all_within_range']==(result['outside_range']==0),
             'The range-count fields disagree.')
    if obj['kind']=='count':need(1<=result['row_count']<=100,'The row count is outside the stated fixture scope.')
    core={k:obj[k] for k in CORE}
    need(secrets.compare_digest(digest(encode(core)),obj['receipt_sha256']),'Engine receipt checksum did not match.')
    review=digest(encode({'engine_receipt_sha256':obj['receipt_sha256'],'context':q}))
    need(secrets.compare_digest(review,obj['review_context_sha256']),'Review context checksum did not match.')
    if trusted:
        need(SHA.fullmatch(trusted),'Use an independently retained lowercase SHA-256 or leave it blank.')
        need(secrets.compare_digest(trusted,review),'The independently supplied review checksum did not match.')
    return {'kind':obj['kind'],'result':result,'receipt_sha256':obj['receipt_sha256'],'review_context_sha256':review,
            'trusted_comparison':bool(trusted)}


def render(operator,report=None):
    e=lambda s:escape(str(s),quote=True)
    result=''
    if report:
        title='Matches the supplied review checksum' if report['trusted_comparison'] else 'Internally consistent receipt only'
        fields=''.join(f'<dt>{e(k.replace("_"," ").capitalize())}</dt><dd>{e(v)}</dd>' for k,v in report['result'].items())
        result=f'''<section id="saved-receipt-result"><h2 tabindex="-1" autofocus>{title}</h2>
<p>Review only. No action ran, no capability was used, and current permission was not checked.</p>
<p>Recorded local aggregate: <strong>{e(report["kind"])}</strong>.</p><dl>{fields}</dl>
<p>Engine result checksum: <code>{report["receipt_sha256"]}</code>.</p>
<p>Review context checksum: <code>{report["review_context_sha256"]}</code>.</p>
<p>The checksum is not a signature, cannot identify the author, and cannot authorize or prove execution. Trust a comparison value only if you retained it separately.</p></section>'''
    return result+f'''<section id="inspect-saved"><h2>Inspect a saved aggregate receipt</h2>
<p>Paste the A07 JSON receipt only, not a request, typed plan, token or data. This works after a restart without reading or writing a grant ledger.</p>
<form method="post" action="/{ROUTE}"><input type="hidden" name="operator" value="{e(operator)}">
<label for="saved-receipt">Previously downloaded aggregate receipt JSON</label>
<textarea id="saved-receipt" name="saved_receipt" rows="4" maxlength="{MAX_RAW}" required></textarea>
<label for="trust-checksum">Trusted review checksum (optional, separately saved)</label>
<input id="trust-checksum" name="trusted_checksum" maxlength="64" autocomplete="off">
<button>Check receipt without running anything</button></form></section>'''
