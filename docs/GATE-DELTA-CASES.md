# Targeted gate acceptance cases

The owner decision requires each change below to follow a passing explicit full run on the base.
The targeted run executes first. The comparison full run uses the same candidate and judged
diff. Both runs reevaluate tier obligations and ratchet decisions.

| Case | Required fixture effect |
|---|---|
| `coverage-loss-on-untouched-code` | An edit to the suite makes an untouched production function exceed the coverage-adjusted complexity threshold. |
| `new-clone-with-untouched-peer` | A new file clones an untouched file. Both locations appear in the finding. |
| `last-caller-deletion` | Removing the last production caller leaves an untouched function uncalled. |
| `new-cycle-through-untouched-nodes` | One changed source closes a cycle containing untouched dependencies. |
| `runtime-data-reads` | An ignored runtime file changes under an empty Git path union. Both the suite and the command that read it fail. |
| `ratchet-expiry` | An unchanged character finding outlives its baseline exception. |
| `policy-change` | The gate measures with the current effective policy. |
| `tool-change` | The tool lock changes independently of the policy. |
| `gate-change` | The gate program changes independently of the policy and tools. |
| `newly-resolved-import` | A new provider makes an untouched import resolve and closes a cycle. |
| `deletion-of-a-rules-last-match` | Removing the only match for an inventory rule makes the rule unused. |
| `dependency-sensitive-lint` | Changing what an Emacs dependency defines causes compilation to fail for an untouched caller. |

The acceptance suite also checks fresh measurement on an empty diff, changed-file selection,
unavailable scope references, Git error diagnostics, ledger scope, and the module graph and
tree against commit `db07ec9`. It captures the Makefile and workflow arguments through a stub
to verify the tracked full-verification entry points.

```sh
python3 -I -m unittest discover -s tests -p test_affected_scope.py -k GateDeltaTests
```

The native pytest archive fixtures also compare the selected and full decisions.
They exercise bounded body changes, data-file readers, removed sole witnesses,
and widening when a trusted input or the suite infrastructure changes.

```sh
python3 -I -m unittest discover -s tests -p test_pytest_impact.py
```
