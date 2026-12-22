# Workflow Selector

A recommendation is not authority to act. Review an AI recommendation while independent controls enforce scope, budget and consent.

## Run locally

Use Python 3.12 and the standard library. Run from this directory. Create the local state directory first with mkdir .demo-state. 

    python3.12 -B attended_selector.py workspace --workspace .demo-state --port 0

Open the printed loopback URL and stop with Ctrl+C.

## Demonstration

Run mkdir .demo-state before starting. Preview the fictional workflow and see the independent budget veto; an advisory cannot authorize execution.

## An advisory cannot carry its own permission

The workflow handles the recommendation as evidence to review, not authority. A typed action is checked against the allowed policy and budget, then bound to its preview before the operator confirms. Execution, revocation and receipt replay have separate paths. That split means a well-phrased but out-of-policy recommendation cannot make itself executable. A single model-selected action with model-selected authorization would fail the same safeguard if the model misunderstood both.

On the small recorded held set, advice alone scored 4/5 while the independent decision rule and combined path scored 5/5. The budget veto explains the difference; replay returned the prior receipt and a revoked action did not run. This is not live provider evaluation. Next testing should vary the budget, consent timing and preview fields independently, checking whether any change improperly reuses an approval.

**Reproduce:** In the Python 3.12 checkout create a new empty state folder with `mkdir .demo-state`, then `python3.12 -B attended_selector.py workspace --workspace .demo-state --port 0`. Use the fictional reconciliation and inspect the preview and budget denial before approval. Replay an authorized local receipt, and stop with Ctrl+C. No live model, trading, or external action is involved.

## Checkout map

- [attended_selector.py](attended_selector.py)

## Case study

[Portfolio case index](https://opposite-pudding-f4d.notion.site/Will-Patel-Projects-Life-Selected-Cases-43d98b9d1809817ba545c5c5d28013b0)

## Sources and redistribution

Portfolio demonstration. Copyright remains with the author; no public reuse license has been granted. See source notices for third-party data.
