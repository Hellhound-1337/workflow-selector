import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from attended_browser import EXAMPLE, Session, render


class BrowserAuthority(unittest.TestCase):
    def setUp(self):
        self.orig=os.getcwd()
        self.temp=TemporaryDirectory()
        os.chdir(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(os.chdir,self.orig)
        self.s=Session()

    def operation(self,route,action='verify',raw=EXAMPLE,handle='',confirm=False,at=25):
        return self.s.operation(route,raw,action,handle,confirm,at)

    def prepare(self,action='verify'):
        handle=self.operation('preview',action)[1]
        self.operation('prepare',action,handle=handle)
        return handle

    def test_local_preview_produces_no_grant_and_requires_exact_form(self):
        _,handle,review,report,_=self.operation('preview')
        self.assertEqual(review.status,'dry-run')
        self.assertFalse(report['execution_authorized'])
        self.assertFalse(Path('.a07-attended').exists())
        for raw, action in ((EXAMPLE+' ','verify'),(EXAMPLE,'rows')):
            with self.assertRaisesRegex(ValueError,'changed'):
                self.operation('prepare',action,raw,handle)
        with self.assertRaisesRegex(ValueError,'stale'):
            self.operation('prepare',handle=handle,at=625)
        self.assertFalse(Path('.a07-attended').exists())

    def test_scope_separation_explicit_approval_and_stored_replay(self):
        handle=self.prepare()
        with self.assertRaisesRegex(ValueError,'confirmation'):
            self.operation('approve',handle=handle)
        with self.assertRaisesRegex(ValueError,'transition'):
            self.operation('run',handle=handle)
        self.assertEqual(self.operation('approve',handle=handle,confirm=True)[2].status,'approved_for_one_use')
        with self.assertRaisesRegex(ValueError,'changed'):
            self.operation('run',handle=handle,raw=EXAMPLE.replace('17','18'))
        completion=self.operation('run',handle=handle)[2].receipt
        self.assertEqual(completion['result'],{'total':17,'expected':17,'difference':0,'matches':True})
        self.assertFalse(completion['replayed'])
        self.assertEqual(completion['external_effects'],0)
        self.assertNotIn(self.s.reviews[handle].token,json.dumps(completion))
        self.assertEqual(self.operation('receipt',handle=handle)[4],completion)
        replay=self.operation('run',handle=handle)[2].receipt
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['receipt_sha256'],completion['receipt_sha256'])

    def test_revocation_no_release_and_no_indirect_destination(self):
        handle=self.prepare('rows')
        self.operation('approve','rows',handle=handle,confirm=True)
        self.assertEqual(self.operation('revoke','rows',handle=handle)[2].status,'revoked')
        with self.assertRaisesRegex(ValueError,'transition'):
            self.operation('run','rows',handle=handle)
        for bad in (
            EXAMPLE.replace('measure local metrics','compute local values and transmit to another app'),
            EXAMPLE.replace('"effects": ["local_read"]','"effects": ["local_read", "external_send"]'),
            EXAMPLE.replace('"schema":','"destination":"other", "schema":'),
        ):
            with self.assertRaises(ValueError):
                self.operation('preview',raw=bad)

    def test_html_cannot_contain_raw_capability(self):
        _,handle,review,report,_=self.operation('preview')
        self.operation('prepare',handle=handle)
        html=render('sample csrf',EXAMPLE,'verify',handle,review,report)
        self.assertNotIn(review.token,html)
        self.assertIn('I approve only the exact selected local action',html)

    def test_downloaded_review_context_reconciles_independently(self):
        import hashlib
        handle=self.prepare()
        self.operation('approve',handle=handle,confirm=True)
        result=self.operation('run',handle=handle)[2].receipt
        encode=lambda d:json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
        digest=lambda b:hashlib.sha256(b).hexdigest()
        context=result['review_context']
        self.assertEqual(context['canonical_plan_sha256'],digest(encode(json.loads(EXAMPLE))))
        self.assertEqual(context['browser_plan_text_sha256'],digest(EXAMPLE.encode()))
        self.assertIs(context['classifier_called'],False)
        self.assertEqual(context['external_effects'],0)
        self.assertNotIn('data',context)
        self.assertEqual(result['review_context_sha256'],
                         digest(encode({'engine_receipt_sha256':result['receipt_sha256'],'context':context})))
        replay=self.operation('run',handle=handle)[2].receipt
        self.assertTrue(replay['replayed'])
        self.assertEqual(result['review_context_sha256'],replay['review_context_sha256'])

    def test_review_actions_reference_exact_editor_without_hiding_consent(self):
        _,handle,review,preview,_=self.operation('preview')
        self.operation('prepare',handle=handle)
        pending=render('operator',EXAMPLE,'verify',handle,review,preview)
        self.assertLess(pending.index('value="yes" form="plan-form"'),pending.index('<textarea'))
        self.assertIn('form="plan-form" formaction="/approve"',pending)
        self.assertIn('aria-describedby="review-scope"',pending)
        self.assertNotIn('type="checkbox" checked',pending)
        self.operation('revoke',handle=handle)
        revoked=render('operator',EXAMPLE,'verify',handle,review,preview)
        self.assertIn('No action can run under this revoked grant.',revoked)
        self.assertNotIn('formaction="/run"',revoked)
