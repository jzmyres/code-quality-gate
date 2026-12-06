# Targeted gate acceptance cases

The owner decision requires each change below to follow a passing explicit full run on the base.
The targeted run executes first. The comparison full run uses the same candidate and judged
diff. Both runs reevaluate tier obligations and ratchet decisions.

The preflight answer is what `check --preflight --diff-base` gives for the case's candidate under
the case's policy with a module graph check before the suite, as consuming repositories have.
`Caught:` the preflight exits 1, and the named check reports one finding that shows every quoted
term after the check. `Not caught:` the preflight passes for the stated reason, while both the
changed-scope run and the full run reject the candidate, as the comparison tests require. When a
preflight widens a check (`preflight.widened`) or leaves it out (`preflight.not_covered`) is
described under [`check`](../README.md#check) in the README; a row may mention it, but the answer
is only caught or not caught.

| Case | Required fixture effect | Preflight answer |
|---|---|---|
| `coverage-loss-on-untouched-code` | An edit to the suite makes an untouched production function exceed the coverage-adjusted complexity threshold. | Not caught: the preflight runs only the changed `tests/test_cases.py`, which passes, and does not run `crap`, which requires suite evidence. |
| `new-clone-with-untouched-peer` | A new file clones an untouched file. Both locations appear in the finding. | Caught: `clones` reports the clone `c2b2c51d3926a135` at `a.py:1-10; b.py:1-10`. |
| `last-caller-deletion` | Removing the last production caller leaves an untouched function uncalled. | Caught: `shape` reports `UNCALLED pkg/a.py:helper`. |
| `new-cycle-through-untouched-nodes` | One changed source closes a cycle containing untouched dependencies. | Caught: `graph` reports the cycle with `component [pkg/a.py, pkg/b.py, pkg/c.py]`. |
| `runtime-data-reads` | An ignored runtime file changes under an empty Git path union. Both the suite and the command that read it fail. | Not caught: no test imports the ignored file `state.txt`, so the preflight runs no test, and it does not run `lint`, the command that reads the file. |
| `ratchet-expiry` | An unchanged character finding outlives its baseline exception. | Caught: `chars` reports the character finding `pkg/b.py:U+001B` with `expired: true`. |
| `policy-change` | The gate measures with the current effective policy. | Not caught: the new rule is on `lint`, which the preflight does not run, and the checks it runs pass under the changed policy. |
| `tool-change` | The tool lock changes independently of the policy. | Not caught: the changed lock pins `ruff` for `lint`, which the preflight does not run, and the checks it runs pass. |
| `gate-change` | The gate program changes independently of the policy and tools. | Not caught: the preflight judges the consumer's diff under its pinned gate, so the changed gate source in `gate/` does not run. The new gate is judged by its own full check and by the consumer's full gate after the pin bump. |
| `newly-resolved-import` | A new provider makes an untouched import resolve and closes a cycle. | Caught: `graph` reports the cycle with `component [pkg/b.py, pkg/new_provider.py]`. |
| `deletion-of-a-rules-last-match` | Removing the only match for an inventory rule makes the rule unused. | Caught: `inventory` reports `rule[5] (pattern 'last.txt'): matches no file`. |
| `dependency-sensitive-lint` | Changing what an Emacs dependency defines causes compilation to fail for an untouched caller. | Caught: `lint` reports the `byte-compile` failure of the untouched caller at `src/lint-sample.el:12` about `fixture-variable`. |

The acceptance suite also checks fresh measurement on an empty diff, changed-file selection,
unavailable scope references, Git error diagnostics, and ledger scope. It captures the
Makefile and workflow arguments through a stub to verify the tracked full-verification
entry points.

```sh
python3 -I -m unittest discover -s tests -p test_affected_scope.py -k GateDeltaTests
```
