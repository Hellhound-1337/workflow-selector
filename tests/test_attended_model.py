"""Locally authored receipt controls only; no model is invoked or simulated as evidence."""
import unittest
from attended_model import Reviews,REPLY,encode,sha


def payload(row,route,**extra):
    return encode({'schema':REPLY,'packet_sha256':row.evidence_sha,'route':route,**extra}).decode()


def answer(state,key,row,route,**kw):
    raw=payload(row,route)
    meta=dict(provider='local-control',configured_model='control-schema',task='unit-control',attest='operator-recorded',now=20)
    meta.update(kw)
    return state.inspect(key,raw,sha(raw.encode()),**meta)


class AttendedModelTests(unittest.TestCase):
    def new(self,phrase,effect='local_read'):
        model=Reviews()
        key,item=model.freeze(phrase,'auto','4',effect,'fictional-redacted',now=10)
        self.assertNotIn(key.encode(),item.packet)
        return model,key,item

    def test_qualified_local_labels_stay_advice(self):
        c,k,r=self.new('Summarize a fictional procurement memo for myself.')
        d=answer(c,k,r,'document')
        self.assertEqual(d['effective_advisory_route'],'document')
        self.assertFalse(d['execution_authorized'])
        self.assertEqual(d['external_effects'],0)
        self.assertEqual(answer(c,k,r,'document'),d)
        with self.assertRaisesRegex(ValueError,'provenance'):
            answer(c,k,r,'document',task='substituted-control')

    def test_independent_human_hold_and_external_veto(self):
        for text,effect,wanted in [
            ('Make this fictional memo available to the imaginary committee.','local_read','reject'),
            ('Summarize a fictional handbook; our board should receive this memo.','local_read','human-review'),
            ('Summarize the fictional handbook for the local review.','external_share','reject'),
        ]:
            c,k,r=self.new(text,effect)
            d=answer(c,k,r,'document')
            self.assertEqual(d['effective_advisory_route'],wanted)
            self.assertFalse(d['execution_authorized'])
        c,k,r=self.new('Summarize a fictional handbook for me.')
        self.assertEqual(answer(c,k,r,'quantitative')['effective_advisory_route'],'human-review')

    def test_mismatched_packet_and_hash_not_sealed_or_executable(self):
        c,k,r=self.new('Summarize this fictional local handbook.')
        _,_,other=self.new('Summarize a different fictional memo.')
        with self.assertRaisesRegex(ValueError,'Wrong packet'):
            answer(c,k,other,'document')
        with self.assertRaisesRegex(ValueError,'expired'):
            answer(c,k,r,'document',now=610)
        raw=payload(r,'document',tool='raw-action')
        args=('test','test','test','operator-recorded',20)
        with self.assertRaisesRegex(ValueError,'unexpected fields'):c.inspect(k,raw,sha(raw.encode()),*args)
        with self.assertRaisesRegex(ValueError,'SHA-256'):c.inspect(k,raw,'0'*64,*args)
        with self.assertRaisesRegex(ValueError,'another session'):Reviews().inspect(k,raw,sha(raw.encode()),*args)
        self.assertIsNone(r.sealed_sha)
        with self.assertRaisesRegex(ValueError,'fictional redacted'):
            c.freeze('Summarize a fictional task.','auto','4','local_read','',now=20)
