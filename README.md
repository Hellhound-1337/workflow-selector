# Workflow Selector

The recommendation looks reasonable. It also costs more than the approved budget. Which instruction wins?

## Try the local example

From the repository root, use Python 3.12 and its standard library. Start with a fresh state directory.

```sh
mkdir -m 700 .demo-state
python3.12 -B attended_selector.py workspace --workspace .demo-state --port 0
```

Open the local URL printed in the terminal. Preview the fictional reconciliation. Check the budget denial before confirming anything. Replay a permitted action to find its original receipt. The recommendation comes from a recording and the actions stay local. Stop the server with Ctrl+C.

## What the comparison shows

The recorded adviser got four of five held cases right. The independent rule and the combined path each got five. The difference came from one budget veto. Scope and budget are checked before the operator approves a specific preview. Revoking that approval prevents execution. These five cases do not establish live provider accuracy.

## Command-line check

```sh
python3.12 -B attended_selector.py workspace --help
```

Check that the workspace path is required. The budget decision itself is visible in the interactive example.

[Entry point](attended_selector.py) · [Private case study](https://app.notion.com/p/43298b9d180981e781bbd0cc60107b72)

## Sources and redistribution

Private review snapshot; no public distribution license is granted here.
