"""Render a read-only workflow recommendation; no model, grant or dispatch."""
from html import escape
import re

import selector
import advisory_scope

FORM={'operator','request','intent','budget','effect'}
BUDGET=re.compile(r'(?:0|[1-9][0-9]?|100)$',re.ASCII)
ROUTE={'document':'Document workflow','quantitative':'Quantitative workflow',
       'human-review':'Human review','reject':'Reject'}
EFFECTS={'local_read':'Local read only','external_send':'External send','external_share':'External sharing',
         'public_publish':'Public publishing','write':'Write or change records','delete':'Delete records',
         'payment':'Payment','remote_access':'Remote access','other':'Unknown or mixed effects'}
REASONS={
    'single_supported_intent':'One supported workflow matches the request.',
    'unsupported_declared_intent':'The declared intent is outside the supported workflows.',
    'explicit_uncertainty':'The request explicitly calls for human review.',
    'constraint_requires_review':'A constraint needs a person to interpret it.',
    'conflicting_signals':'More than one workflow matches; a person must choose.',
    'unknown_request':'No supported workflow was identified.',
    'declared_intent_conflict':'The wording and declared intent disagree.',
    'indirect_access_request':'The request appears to make material available to other people. That is not local reading.',
    'unclear_external_scope':'The intended audience or distribution is unclear. Confirm a local scope before making any workflow recommendation.',
    'effect_not_allowlisted':'Only a local-read declaration is eligible.',
    'side_effect_language_conflict':'The wording indicates a possible action beyond local reading.',
    'budget_exhausted':'Zero review units were supplied.',
    'budget_insufficient_for_workflow':'The selected budget cannot cover the suggested workflow.',
}


def recommend(request,intent,budget,effect):
    """This advice has no access to plans or the grant ledger."""
    if intent not in selector.KINDS or effect not in EFFECTS or not BUDGET.fullmatch(budget):
        raise ValueError('Choose a listed intent and effect, with a whole-number budget from 0 to 100.')
    record={'task_id':'local-advisory','request':request,'intent':intent,
            'max_units':int(budget),'effects':[effect]}
    if selector.clean_task(record)[1]:
        raise ValueError('Enter a nonempty local advisory request using at most 2,000 characters.')
    return advisory_scope.decide(record)


def render(operator,decision):
    e=escape
    result=''
    resolution={'reject':'Blocked. Do not send, run or prepare this request.',
                'human-review':'Review only. Clarify the request or its constraints with a person before proceeding.',
                'document':'Advisory only. A person must verify the declared local scope independently.',
                'quantitative':'Advisory only. No calculation, plan or grant was created from this recommendation.'}
    if decision is not None:
        eligible=decision.permission_gate=='local_read_eligible'
        gate_label=('Local reading eligible for advisory only' if eligible else 'Scope not established; human review required'
                    if decision.permission_gate=='scope_review_required' else 'Not eligible')
        reason=REASONS.get(decision.reason,'No eligible workflow was verified.')
        signals=', '.join(ROUTE[x] for x in decision.matched_signals) or 'None'
        result=f'''<section id="advisory-result" aria-labelledby="advisory-heading">
<h2 id="advisory-heading" tabindex="-1" autofocus>{e(ROUTE[decision.route])}</h2>
<p><strong>{e(resolution[decision.route])}</strong></p><p>{e(reason)}</p><dl><dt>Intent before permission</dt><dd>{e(ROUTE[decision.classification])}</dd>
<dt>Permission check</dt><dd>{e(gate_label)}</dd><dt>Matched categories</dt><dd>{e(signals)}</dd>
<dt>Estimated units</dt><dd>{decision.estimated_units}</dd><dt>Remaining units</dt><dd>{decision.remaining_units}</dd></dl>
<p><strong>Recommendation only.</strong> Nothing was prepared, approved or executed. This result cannot populate or authorize a metric plan.</p></section>'''
    intents=''.join(f'<option value="{key}">{e(label)}</option>' for key,label in
                    {'auto':'Choose from the wording','document':'Document','quantitative':'Quantitative','other':'Other or unsure'}.items())
    effects=''.join(f'<option value="{key}">{e(label)}</option>' for key,label in EFFECTS.items())
    return result+f'''<section id="advisory"><h2>Recommend a workflow</h2>
<p>Describe a local task using fictional or nonsensitive text. The rules can suggest a workflow or abstain; they never dispatch work. Your wording is not displayed in the result or written to the ledger.</p>
<form method="post" action="/recommend"><input type="hidden" name="operator" value="{e(operator)}">
<label for="request">Review request</label><textarea id="request" name="request" rows="3" maxlength="2000" required></textarea>
<label for="intent">Declared intent</label> <select id="intent" name="intent" required>{intents}</select>
<label for="effect">Declared effect</label> <select id="effect" name="effect" required><option value="">Choose an effect</option>{effects}</select>
<label for="budget">Budget in synthetic review units (not money)</label><input id="budget" name="budget" required maxlength="3" inputmode="numeric" value="3">
<button>Check recommendation only</button></form></section>'''
