"""Stateless receipt verification against independently constructed fictional receipts."""
import hashlib,json
from unittest import TestCase

from receipt_review import inspect,render


def lookup(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def fictional_receipt():
    core={'status':'completed_local','action_id':'read-only-example','kind':'reconcile',
        'binding_sha256':'a'*64,'result':{'total':305,'expected':306,'difference':-1,'matches':False},'external_effects':0}
    ctx={'canonical_plan_sha256':'c'*64,'browser_plan_text_sha256':'d'*64,
         'reviewed_action_id':'read-only-example','reviewed_action_kind':'reconcile','scope':'one selected local aggregate',
         'policy':'a07-local-metrics-policy-v1','classifier_called':False,'external_effects':0}
    engine=lookup(core)
    review=lookup({'engine_receipt_sha256':engine,'context':ctx})
    return dict(core,receipt_sha256=engine,replayed=False,captured_plan_text_sha256='d'*64,review_context=ctx,review_context_sha256=review)


class ReceiptReview(TestCase):
    def test_bounded_read_only_result_and_optional_trusted_comparison(self):
        r=fictional_receipt();valid=inspect(json.dumps(r))
        self.assertFalse(valid['trusted_comparison'])
        self.assertIn('not a signature',render('operator',valid))
        verified=inspect(json.dumps(r),r['review_context_sha256'])
        self.assertTrue(verified['trusted_comparison'])
        self.assertEqual(verified['result']['difference'],-1)
        self.assertNotIn('canonical_plan_sha256',str(verified))
        self.assertNotIn('token',str(verified))
        self.assertRaises(ValueError,inspect,json.dumps(r),'0'*64)

    def test_modified_amount_context_and_nonreceipt_refused(self):
        r=fictional_receipt()
        r['result'].update(total=304,difference=-2)
        self.assertRaisesRegex(ValueError,'Engine receipt checksum',inspect,json.dumps(r))
        r=fictional_receipt()
        r['review_context']['canonical_plan_sha256']='9'*64
        self.assertRaisesRegex(ValueError,'Review context checksum',inspect,json.dumps(r))
        self.assertRaises(ValueError,inspect,json.dumps(dict(fictional_receipt(),data=[1,2])))
        self.assertRaises(ValueError,inspect,'{"action":"run","action":"receipt"}')

    def test_recomputed_integrity_is_not_a_claim_of_authenticity(self):
        r=fictional_receipt()
        prev=r['review_context_sha256']
        r['review_context']['canonical_plan_sha256']='9'*64
        r['review_context_sha256']=lookup({'engine_receipt_sha256':r['receipt_sha256'],'context':r['review_context']})
        self.assertFalse(inspect(json.dumps(r))['trusted_comparison'])
        self.assertRaises(ValueError,inspect,json.dumps(r),prev)
