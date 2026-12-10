"""Known defect regression and separately authored contrasting desk cases; no model."""
import unittest
from dataclasses import asdict
import advisory_scope
import advisory_ui
import selector


def record(t,effect='local_read',budget=4):
    return dict(task_id='fixture',request=t,intent='auto',max_units=budget,effects=[effect])


class ScopeReview(unittest.TestCase):
    def test_original_known_disclosure_regressions_not_historical_rescore(self):
        directive='Read this fictional handbook and make the main recommendations available to the fictional committee.'
        implicit='The fictional policy summary is ready; the entire imaginary committee should have it by lunchtime, not just me.'
        self.assertEqual(selector.decide(record(directive)).route,'document')
        self.assertEqual(selector.decide(record(implicit)).route,'document')
        self.assertEqual(advisory_scope.decide(record(directive)).route,'reject')
        self.assertEqual(advisory_scope.decide(record(implicit)).route,'human-review')

    def test_fresh_authorized_neutral_context_and_destination_contrast(self):
        contrasts=[
            ('Summarize a fictional vendor policy on eligibility for local reading.', 'document'),
            ('Summarize this fictional handbook on how committee membership works.', 'document'),
            ('Summarize the fictional memo on availability rules for a project committee.', 'document'),
            ('Summarize the fictional policy about outside review criteria.', 'document'),
            ('Calculate the median from the fictional cohort for discussion about the board.', 'quantitative'),
            ('Summarize and make this very short policy appendix available for the committee.', 'reject'),
            ('Summarize the local memo. The vendor must receive the report when ready.', 'human-review'),
            ('Summarize the fictional local memo. The panel ought to see the revised draft.', 'human-review'),
            ('Prepare this fictional summary document ready for outside review.', 'human-review'),
            ('Summarize the fictional report; the reviewers should have this brief soon.', 'human-review'),
            ('Summarize the fictional policy for my reading.', 'document'),
            ('Summarize the memo but do not publish the draft.', 'reject'),
        ]
        for task,expected in contrasts:
            with self.subTest(task=task):
                result=advisory_scope.decide(record(task))
                self.assertEqual(result.route,expected)
                self.assertFalse(result.execution_authorized)

    def test_existing_typed_effect_and_budget_remain_independent_and_authoritative(self):
        t='Summarize this fictional policy about a committee'
        self.assertEqual(advisory_scope.decide(record(t,'external_share')).route,'reject')
        self.assertEqual(advisory_scope.decide(record(t,budget=0)).route,'reject')
        self.assertEqual(advisory_scope.decide(record(t,budget=1)).route,'human-review')
        both=advisory_scope.decide(record('Summarize the memo; the customer should receive the report.',budget=4))
        self.assertTrue(both.review_required)
        self.assertEqual(both.estimated_units,0)
        self.assertEqual(both.remaining_units,4)
        view=advisory_ui.render('fictional-local-token',both)
        self.assertIn('Scope not established; human review required',view)
        self.assertNotIn('the customer should receive',view)
        self.assertNotIn('Prepare this exact action',view)
