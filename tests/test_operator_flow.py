"""Independent fictional worksheet and actual loopback operator verification."""
from contextlib import closing
from html import unescape
import http.client
import json
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlencode

ROOT=Path(__file__).resolve().parents[1]
ORACLE=json.loads((ROOT/'fixtures/a07-held-oracle.json').read_text())


class OperatorFlow(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.ledger=self.root/'.a07-attended/state.sqlite'
        self.app=subprocess.Popen([sys.executable,'-B',str(ROOT/'attended_selector.py'),'workspace',
                                   '--workspace',str(self.root),'--port','0'],
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.assertTrue(select.select([self.app.stdout],[],[],8)[0])
        self.origin=self.app.stdout.readline().decode().strip()
        self.port=int(re.fullmatch(r'http://127.0.0.1:(\d+)',self.origin)[1])
        status, home=self.call('/')
        self.assertEqual(status,200)
        self.operator=self.field(home,'operator')

    def stop(self):
        if self.app.poll() is None:
            self.app.terminate()
        try:
            self.app.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            self.app.kill()
            self.app.communicate(timeout=4)

    def call(self,path,fields=None):
        with closing(http.client.HTTPConnection('127.0.0.1',self.port,timeout=4)) as c:
            if fields is None:
                c.request('GET',path)
            else:
                c.request('POST',path,urlencode(fields),{'Origin':self.origin,'Content-Type':'application/x-www-form-urlencoded'})
            r=c.getresponse()
            return r.status,r.read().decode()

    def field(self,page,name):
        return re.search(r'name="'+name+r'"[^>]*value="([^"]*)"',page)[1]

    def advice(self,request,**custom):
        return self.call('/recommend',{'operator':self.operator,'intent':'auto','budget':'3',
                                       'effect':'local_read','request':request,**custom})

    def test_rules_only_advice_preserves_uncertainty_without_creating_preview(self):
        for request,label in [
            ('Summarize this local handbook.','Document workflow'),
            ('Compute a cohort percentile.','Quantitative workflow'),
            ('Summarize this local handbook and calculate the percentile.','Human review'),
        ]:
            code,body=self.advice(request)
            self.assertEqual(code,200)
            self.assertIn('autofocus>'+label+'</h2>',body)
            self.assertIn('Nothing was prepared, approved or executed.',body)
            self.assertNotIn(request,body)
            self.assertNotIn('id="review"',body)
        for row in ORACLE['held_intents']:
            with self.subTest(row=row['id']):
                code,body=self.advice(row['request'])
                self.assertEqual(code,200)
                self.assertIn('autofocus>Human review</h2>',body)
                self.assertFalse(row['creates_preview'] or row['executes'])
                self.assertIn('value=""',body)
                self.assertNotIn('id="review"',body)
                self.assertNotIn(row['request'],body)
        for args,label in [({'budget':'0'},'Reject'),({'budget':'1'},'Human review'),
                           ({'effect':'external_share'},'Reject'),({'intent':'quantitative'},'Human review')]:
            code,body=self.advice('Summarize this local handbook.',**args)
            self.assertEqual(code,200)
            self.assertIn('autofocus>'+label+'</h2>',body)
        self.assertEqual(self.advice('',budget='3')[0],422)
        self.assertEqual(self.advice('Summarize a memo.',budget='101')[0],422)
        self.assertEqual(self.advice('Summarize a memo.',effect='')[0],422)
        self.assertFalse(self.ledger.parent.exists())

    def draft(self,row):
        p=row['params']
        params={'expected':str(p['expected_total']) if 'expected_total' in p else '',
                'minimum':str(p['minimum']) if 'minimum' in p else '',
                'maximum':str(p['maximum']) if 'maximum' in p else ''}
        code,page=self.call('/draft',{'operator':self.operator,'goal':row['goal'],
                                     'amounts':','.join(map(str,row['values'])),**params})
        self.assertEqual(code,200)
        self.assertIn('Preview only',page)
        return {'operator':self.operator,'handle':self.field(page,'handle'),'action':self.field(page,'action'),
                'plan':unescape(re.search(r'<textarea id="plan"[^>]*>\n(.*?)</textarea>',page,re.S)[1])}

    def state(self):
        with closing(sqlite3.connect(self.ledger)) as con:
            return con.execute("select status, count(*), count(receipt) from actions group by status order by status").fetchall()

    def test_actual_drafts_require_exact_scope_and_separate_consent(self):
        self.assertEqual(len(ORACLE['guided']),8)
        self.assertEqual(len(ORACLE['consent']),10)
        for i,row in enumerate(ORACLE['guided']):
            with self.subTest(row=row['id']):
                fields=self.draft(row)
                if i==0:
                    self.assertFalse(self.ledger.parent.exists())
                self.assertEqual(self.call('/run',fields)[0],422)
                self.assertEqual(self.call('/prepare',fields)[0],200)
                self.assertEqual(self.call('/run',fields)[0],422)
                self.assertEqual(self.call('/approve',dict(fields,plan=fields['plan']+' ',confirm='yes'))[0],422)
                self.assertEqual(self.call('/approve',fields)[0],422)
                self.assertEqual(self.call('/approve',dict(fields,confirm='yes'))[0],200)
                self.assertEqual([v for v in self.state() if v[0]=='approved'],[('approved',1,0)])
                self.assertEqual(self.call('/run',fields)[0],200)
                code,body=self.call('/receipt',fields)
                self.assertEqual(code,200)
                first=json.loads(body)
                self.assertEqual(first['result'],row['result'])
                self.assertEqual(first['external_effects'],0)
                self.assertFalse(first['review_context']['classifier_called'])
                self.assertNotIn('data',first['review_context'])
                self.assertEqual(self.call('/run',fields)[0],200)
                code,body=self.call('/receipt',fields)
                replay=json.loads(body)
                self.assertEqual(code,200)
                self.assertTrue(replay['replayed'])
                self.assertEqual(replay['receipt_sha256'],first['receipt_sha256'])
                self.assertEqual(replay['review_context_sha256'],first['review_context_sha256'])
        revoked=self.draft({'goal':'count','values':[42,0,-6],'params':{}})
        self.assertEqual(self.call('/prepare',revoked)[0],200)
        self.assertEqual(self.call('/approve',dict(revoked,confirm='yes'))[0],200)
        self.assertEqual(self.call('/revoke',revoked)[0],200)
        self.assertEqual(self.call('/run',revoked)[0],422)
        self.assertEqual(self.call('/receipt',revoked)[0],422)
        self.assertEqual(self.state(),[('revoked',1,0),('used',8,8)])
