import json
import os
from pathlib import Path
import tempfile
import unittest

import attended_browser as browser
import attended_selector as gate


class EffectiveExpiry(unittest.TestCase):
    def test_persisted_deadline_is_the_only_cutoff_after_explicit_preparation(self):
        plan={"schema":"a07-local-metrics-v1","request":"measure local metrics","effects":["local_read"],
              "max_units":4,"data":[21,-4,8],"actions":[{"id":"fresh-total","kind":"sum","params":{}}]}
        raw=json.dumps(plan)
        with tempfile.TemporaryDirectory() as tmp:
            old=Path.cwd()
            os.chdir(tmp)
            try:
                state=browser.Session()
                preview_at=100
                _,h,r,_,_=state.operation("preview",raw,"fresh-total","",False,now=preview_at)
                preview_expiry=r.expires
                self.assertEqual(list(Path(".").iterdir()),[],"dry-run must not create any grant")
                _,_,r,_,_=state.operation("prepare",raw,"fresh-total",h,False,now=preview_expiry-1)
                with gate.database(False) as con:
                    persisted=con.execute("SELECT expires FROM actions").fetchone()[0]
                self.assertEqual(r.expires,persisted)
                for route in ("approve","run"):
                    with self.assertRaises(ValueError):
                        state.operation(route,raw,"fresh-total",h,False,now=preview_expiry+1)
                with self.assertRaisesRegex(ValueError,"Plan text or selected action changed"):
                    state.operation("approve",raw+" ","fresh-total",h,True,now=preview_expiry+1)
                _,_,r,_,_=state.operation("approve",raw,"fresh-total",h,True,now=preview_expiry+1)
                self.assertEqual(r.expires,persisted)
                with self.assertRaises(ValueError):
                    state.operation("run",raw,"fresh-total",h,False,now=persisted)
                with gate.database(False) as con:
                    self.assertEqual(con.execute("SELECT status,receipt FROM actions").fetchone(),("approved",None))
                _,_,r,_,_=state.operation("run",raw,"fresh-total",h,False,now=persisted-1)
                self.assertEqual(r.receipt["result"],{"total":25})
                self.assertEqual(r.receipt["external_effects"],0)
            finally:
                os.chdir(old)
