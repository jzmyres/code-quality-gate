# Targeted gate acceptance cases

The owner decision requires each change below to follow a passing explicit full run on the base.
The targeted run executes first. The comparison full run uses the same candidate and judged
diff. Both runs reevaluate tier obligations and ratchet decisions.

| Case | Required fixture effect | Preflight answer |
|---|---|---|
| `coverage-loss-on-untouched-code` | An edit to the suite makes an untouched production function exceed the coverage-adjusted complexity threshold. | Names `python_crap` in `not_covered` because it requires whole-suite evidence. |
| `new-clone-with-untouched-peer` | A new file clones an untouched file. Both locations appear in the finding. | Rejects on the clone finding from the whole clone check. |
| `last-caller-deletion` | Removing the last production caller leaves an untouched function uncalled. | Rejects on the uncalled function from the whole shape check. |
| `new-cycle-through-untouched-nodes` | One changed source closes a cycle containing untouched dependencies. | Rejects on the cycle from the whole module-graph check. |
| `runtime-data-reads` | An ignored runtime file changes under an empty Git path union (both the suite and command fail), or under a nonempty diff for a pytest suite with `--test-map`. | Caught for empty Git path unions (widens, rejects on the suite, and names the command in `not_covered`) and for nonempty diffs with `--test-map` across direct `open` reads, collection/import and wider-than-function fixture reads (`suite_inputs`), lexical and in-repo resolved symlinks, and unhashable audit events (`subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `os.fork`, `sqlite3.connect`, in-repo `os.listdir`/`os.scandir`, opened directories). When any omitted test has no recorded inputs (including unittest and bundled-runner suites), preflight names the suite in `not_covered` with reason `per-test inputs not recorded`. |
| `runtime-existence-or-stat-check` | An untouched test checks file existence or metadata without opening the file (for example `Path.exists()` or `os.stat()`), and that path changes under a nonempty diff. | Not caught: Python emits no `open` audit event for `stat`-only checks, so the recorder cannot observe them. |
| `runtime-cross-test-write` | A selected test writes a file during the preflight run that another, unselected test reads. | Not caught: preflight compares recorded input hashes before any test runs, so a file written during execution by a selected test is not observable before selection. |
| `runtime-non-repo-frame-read` | An untouched test relies on a read with no repository frame on the call stack (for example, a fixture defined in an installed pytest plugin reading a repository file), and that file changes under a nonempty diff. | Not caught: the recorder counts only repository-initiated events (`_is_repo_initiated` in `quality_gate/pytest_map.py`), so opens with no repository frame on the stack are ignored and cannot be observed. |
| `runtime-native-read-without-python-open` | An untouched test reads a repository file through native code without a Python-level `open` audit event (for example, an extension module opening or memory-mapping a file directly, other than `sqlite3.connect`), and that file changes under a nonempty diff. | Not caught: native I/O that bypasses Python's `open` emits no audit event for the recorder to observe (`sqlite3.connect` is the handled exception). |
| `ratchet-expiry` | An unchanged character finding outlives its baseline exception. | Widens for the expired entry outside the affected files and rejects on the character finding. |
| `policy-change` | The gate measures with the current effective policy. | Widens on `quality-gate.toml` and names the command in `not_covered`. |
| `tool-change` | The lock changes in the gate checkout, outside the consumer repository. | The gate repository's own full check judges its tool lock. A consumer adopts the new gate by changing its pinned commit, which requires whole-tree measurement. |
| `gate-change` | The gate program changes in the gate checkout, outside the consumer repository. | The gate repository's own full check judges its source changes. A consumer adopts the new gate by changing its pinned commit, which requires whole-tree measurement. |
| `newly-resolved-import` | A new provider makes an untouched import resolve and closes a cycle. | Rejects on the cycle from the whole module-graph check. |
| `deletion-of-a-rules-last-match` | Removing the only match for an inventory rule makes the rule unused. | Rejects in inventory and names the unused rule. |
| `dependency-sensitive-lint` | Changing what an Emacs dependency defines causes compilation to fail for an untouched caller. | Rejects on the untouched caller from the whole lint check. |

Consumer preflight measures the consumer diff under a fixed gate. The two gate-repository changes above
remain targeted acceptance cases, outside the preflight aggregate.

The acceptance suite also checks fresh measurement on an empty diff, changed-file selection,
unavailable scope references, Git error diagnostics, and ledger scope. It captures the
Makefile and workflow arguments through a stub to verify the tracked full-verification
entry points.

```sh
python3 -I -m unittest discover -s tests -p test_affected_scope.py -k GateDeltaTests
python3 -I -m unittest discover -s tests -p test_preflight.py -k PreflightDeltaTests
```
