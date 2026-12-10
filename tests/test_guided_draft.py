"""Test actual documented loopback launch; only fictional local aggregates."""
from contextlib import closing
from html import unescape
import http.client
import json
from pathlib import Path
import re
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlencode

from attended_browser import build_draft


class GuidedDraft(unittest.TestCase):
    def test_pure_typed_drafts_and_unknown(self):
        for goal,supplied,expect in (
            ('count',('', '', ''),{}),
            ('sum',('', '', ''),{}),
            ('reconcile',('22','',''),{'expected_total':22}),
            ('range-check',('','-3','15'),{'minimum':-3,'maximum':15}),
        ):
            raw,action=build_draft(goal,'12, 5\n-2',*supplied)
            plan=json.loads(raw)
            self.assertEqual(plan['data'],[12,5,-2])
            self.assertEqual(plan['actions'],[{'id':action,'kind':goal,'params':expect}])
            self.assertEqual(plan['effects'],['local_read'])
        for goal,values,expected,lo,hi in (
            ('fictional-unknown','1','','',''),
            ('sum','1,,2','','',''),
            ('sum','-1000001','','',''),
            ('sum','2','4','',''),
            ('range-check','1','','5','3'),
            ('reconcile','2','','',''),
        ):
            with self.assertRaises(ValueError):
                build_draft(goal,values,expected,lo,hi)

    def test_documented_entry_draft_never_grants_and_checks_separate_consent(self):
        app=Path(__file__).resolve().parents[1]/'attended_selector.py'
        with TemporaryDirectory() as root, subprocess.Popen(
            [sys.executable,'-B',str(app),'workspace','--workspace',root,'--port','0'],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE) as process:
            try:
                self.assertTrue(select.select([process.stdout],[],[],6)[0])
                origin=process.stdout.readline().decode().strip()
                port=int(re.fullmatch(r'http://127\.0\.0\.1:(\d+)',origin)[1])
                def call(route,values=None):
                    with closing(http.client.HTTPConnection('127.0.0.1',port,timeout=4)) as c:
                        if values is None:c.request('GET',route)
                        else:c.request('POST',route,urlencode(values),{'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'})
                        r=c.getresponse()
                        return r.status,r.read().decode()
                def item(page,name):
                    return re.search(r'name="'+name+r'"[^>]*value="([^"]*)"',page)[1]
                code,home=call('/')
                self.assertEqual(code,200)
                operator=item(home,'operator')
                args={'operator':operator,'goal':'range-check','amounts':'-3,15\n16','expected':'','minimum':'-3','maximum':'15'}
                self.assertEqual(call('/draft',dict(args,goal='fictional-unknown'))[0],422)
                self.assertFalse((Path(root)/'.a07-attended').exists())
                status,page=call('/draft',args)
                self.assertEqual(status,200)
                self.assertIn('Preview only',page)
                self.assertIn('3 input rows',page)
                self.assertFalse((Path(root)/'.a07-attended').exists())
                plan=unescape(re.search(r'<textarea id="plan"[^>]*>\n(.*?)</textarea>',page,re.S)[1])
                granted={'operator':operator,'handle':item(page,'handle'),'action':item(page,'action'),'plan':plan}
                self.assertEqual(call('/run',granted)[0],422)
                self.assertEqual(call('/prepare',dict(granted,plan=plan+' '))[0],422)
                self.assertEqual(call('/prepare',granted)[0],200)
                self.assertEqual(call('/approve',granted)[0],422)
                self.assertEqual(call('/approve',dict(granted,confirm='yes'))[0],200)
                self.assertEqual(call('/run',granted)[0],200)
                code,content=call('/receipt',granted)
                self.assertEqual(code,200)
                receipt=json.loads(content)
                self.assertEqual(receipt['result'],{'checked':3,'outside_range':1,'all_within_range':False})
                self.assertEqual(receipt['external_effects'],0)
                self.assertNotIn('data',receipt['review_context'])
                self.assertFalse(receipt['review_context']['classifier_called'])
            finally:
                process.terminate()
                process.communicate(timeout=5)
