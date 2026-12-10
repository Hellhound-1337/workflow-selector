"""Conservative disclosure-scope review for the advisory desk only."""
from dataclasses import replace
import re

import selector

# Distinguish a change in who receives material from text that merely names a
# recipient, committee, vendor, or the subject of a policy. Bounds are small and
# intentionally not a semantic authorization or complete language classifier.
OFFER_ACCESS = re.compile(
    r'\bmake (?:the|this|that|a|an|our|those)\b[^.!?;,]{1,72}\bavailable (?:to|for)\b')
RECIPIENT_EXPECTATION = re.compile(
    r'\b(?:team|committee|board|panel|group|staff|colleagues|members|partners?|vendors?|clients?|customers?|reviewers?|recipients?)\b'
    r'(?:\s+(?:members?|outside|later|also|there))?\s+'
    r'(?:should|must|ought to|needs? to|will need to|will need)\s+'
    r'(?:have|get|receive|read|see|review|access)\s+'
    r'(?:(?:the|a|this|those|our)\s+)?(?:(?:short|long|latest|final|full|current|revised|updated|fictional)\s+){0,2}(?:it|this|them|memo|report|summary|draft|notes|results|brief|material|documents?)\b')
UNCLEAR_EXTERNAL = re.compile(
    r'\b(?:make|prepare|get|keep|have|leave)\b[^.!?;,]{0,50}\bready for '
    r'(?:outside|external|third-party|customer|client|vendor|board|committee)\s+(?:review|circulation|distribution|access)\b')


def decide(record):
    """Always narrow base advice. Never change typed action eligibility or issue a grant."""
    prior=selector.decide(record)
    if prior.route=='reject':
        return prior
    task,err=selector.clean_task(record)
    if err:
        return prior
    text,_,budget,_=task
    if OFFER_ACCESS.search(text):
        return replace(prior,route='reject',reason='indirect_access_request',estimated_units=0,
                       remaining_units=budget,review_required=False,permission_gate='denied',
                       permission_reason='advisory_indirect_disclosure',execution_authorized=False)
    if RECIPIENT_EXPECTATION.search(text) or UNCLEAR_EXTERNAL.search(text):
        return replace(prior,route='human-review',reason='unclear_external_scope',estimated_units=0,
                       remaining_units=budget,review_required=True,permission_gate='scope_review_required',
                       permission_reason='advisory_external_scope_unresolved',execution_authorized=False)
    return prior
