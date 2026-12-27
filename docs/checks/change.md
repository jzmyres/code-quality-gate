# change

Standard profile: required; threshold 0; judges test files; judges files the inventory does not decide are code.
Rules: `change/findings` (repository-wide); `change/intermediate` (repository-wide).

Run `python3 -I qg.py check --only change --diff-base REV` to judge one item even when
its base has findings. The working tree includes staged, unstaged and untracked inputs.
The gate uses the running readers and candidate settings on both trees. Each static check compares its finding count and
the number of unmeasured sites. An increase in either fails. Moving a site to another
file or line preserves its count. A candidate reader without a usable verdict fails
unless the same reader failed for the same reason at the base. The result lists these
readers as unmeasured on both. A measured zero with no gaps skips the base reader.
The report names checks
that run suites or depend on their evidence, including verification. They are outside the
static comparison. Inventory and hygiene participate. An explicit selection of `change`
still measures whole production and test inputs.

Production lines count physical lines including blanks and comments in inventoried code
outside test classes. Complexity sums production function cyclomatic complexity using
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
