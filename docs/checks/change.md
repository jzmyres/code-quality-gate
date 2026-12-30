# change

Standard profile: required; threshold 0; judges test files; judges files the inventory does not decide are code.
Rules: `change/findings` (repository-wide); `change/intermediate` (repository-wide).

Run `python3 -I qg.py check --only change --diff-base REV` to judge one item even when
its base has findings. The working tree includes staged, unstaged and untracked inputs.
The gate uses the running readers and candidate settings on both trees, including the candidate's Ruff configuration when running lint on the base.
When a valid base policy or any static check's policy or configuration input (such as `ruff.toml`, `api_shape.error_root`, or `untyped-interior.sources`) differs from the candidate, `change` also compares the affected checks under the base policy and routes refusals through the same comparison; an unparseable base policy file fails `change`.
Dropping or replacing the adapter of a configured static check present in the base policy also fails `change`.
For every `(check, rule)`, `change` compares `sum(max(0, value - threshold))` in the single unit declared by the rule's catalog entry (`occurrences`, `excess`, `edges`, or `nodes`).
Delegated diagnostic rules (`lint/ruff`, `lint/shellcheck`, and `types/mypy`) are compared per diagnostic code (`<rule>:<code>`).
During `change`, Ruff ignores noqa comments, mypy runs with tokenized type ignores blanked and `# mypy:` lines neutralized, ShellCheck runs with `# shellcheck` directives blanked, and Emacs Lisp byte compilation disables warning suppressions in memory. Neutralizing all `# mypy:` lines and `# shellcheck` directives drops per-file stricter options during comparison as well as weakening ones, while each `# mypy:` line and non-disable ShellCheck directive still emits a verbatim `<file>:<line>:<text>` diagnostic code so any new or changed option fails comparison. Python skip calls and decorators resolving to a `unittest` or `pytest` import or `self.skipTest` are compared by normalized expression within their enclosing definition with multiplicity, with the line number only in the message; ERT skip forms keep their actual form name (`ert-skip` or `ert-skip-unless`). A tool that cannot run there or stops early with an incomplete run is a refusal, never zero and never an improvement.
A rise in any rule's amount (including flat unmerged `verification/suppression` and `verification/suppression-blanket` site counts) or a rise in unmeasured dynamic sites fails.
Rules with no declared unit or findings missing a catalog rule, value, threshold, or required diagnostic code are gate errors.
A candidate reader without a usable verdict (including a missing comparison result on either side) fails unless the same reader failed for the same complete cause with equal refusal extent (the same unmeasured subjects) at the base; `# mypy:` file options and non-disable ShellCheck directives are reported as per-line diagnostic codes (`<file>:<line>:<text>`), so any new or changed directive fails comparison. A reader missing a driver or tool is never treated as zero, even when the check also has findings.
An excused failure leaves that check unmeasured: it is listed under `unmeasured_on_both`, left out of `rules`, and regressions in that check (such as new type errors when `types` fails identically on both trees) are unchecked.
Every selected static reader is measured on both trees, including clean candidate readers, so rules improved to zero are reported.
Every rule is enforced alike with no advisory class, option, tolerance, or label.

Checks that run suites are outside the static comparison and listed in `not_compared`.
For `verification`, its static subset (`config-ignore`, `suppression`, `suppression-blanket`, `# pragma: no cover`, and static test skips) is compared without running a suite, while its suite rules remain listed under `verification (suite rules)` in `not_compared`.
Rules that compare against the base (`shape/complexity`, `shape/RC`, and `module_depth/move`) are compared with both trees judged against the same pinned base.
[Function debt](shape.md) may never increase, even if total excess falls. For example,
reducing one function from CC 9 to 8 while another grows from CC 6 to 7 fails.
When production decisions rise, the comparison requires evidence from
[fails_first](fails_first.md) on the same base. Running only the static comparison,
omitting replay from a profile or lacking a runner for changed tests leaves growth
unproven. A suite passing on the candidate supplies no evidence about the base.
Only removed decisions can earn credit for reduced debt. The summary reports the
remaining reduction as `moved by splitting`.
Users who previously referenced `shape/CPF` or `shape/GSPLIT` in a baseline or configuration should remove them; `shape/complexity` (here) and decision-counting `shape/RC` replace both rules.
The reader counts decisions inside functions and recognized embedded programs. Moving the operands
of `any([...])` into a helper that returns the list can make those decisions disappear from the
total and earn false credit. Moving a module-level conditional into a function can raise the total
because the reader starts counting it there.

Inventory and hygiene participate. An explicit selection of `change` still measures whole production and test inputs.

The printed summary states `"N rules better, M worse"` along with the descriptive totals and `not_compared`, followed by every worse rule with `before -> after` and unit, and then at most five of the most improved rules.
JSON records every measured rule's `check`, `rule`, `unit`, `before`, `after`, and `config` (`"candidate"` or `"base"` when policy or configuration changed) in `measurement.rules`.
When policy or configuration changed, both configurations' evidence is kept in `measurement.rules`, `findings`, and the better/worse counts.
There is no single combined total and no list of new, removed, or moved problems.

Production lines count physical lines including blanks and comments in inventoried code
outside test classes. The decision total sums CC minus one per production function using
the refactor readers, including embedded programs. Both totals are descriptive.

Delete unnecessary code first. Inline a helper or move it back beside its caller.
Merge related implementations.

## Intermediate references

`change/intermediate` checks production literals starting on added lines.
The exact string must equal a repository-relative path, Git blob identity or SHA-256 of
an intermediate version in the range. The path or content must be absent at both endpoints.
Delete obsolete entries, inline the information beside its reader, or merge the steps.

Suite-dependent measurement includes verification, whose reader requires coverage and
test-discovery records. Both trees use their own inventories. A full run reuses its candidate results. An empty branch
history requires an explicit revision before comparison.

## Choosing a commit

An explicit `--diff-base REV` wins. Otherwise use the merge base with the remote's
HEAD, then its main or master, in that order. Prefer origin when there are several
remotes. With no remote use local main or master. Missing history requires an explicit
commit. Preflight still requires a caller-supplied revision.

## Pushes to main

On a push to main, CI runs without `--diff-base`. The default base is then HEAD.
Only working-tree edits are judged, so the merged change escapes comparison. Judge
the change before merging with `make -k check DIFF_BASE=origin/main`, or have CI
pass the previous main commit as `DIFF_BASE` on the push.
