# verification

Standard profile: required; threshold 0.

## Policy

* `verification.requires`, when present, names an earlier test-producing
  check: a check whose parsed evidence includes `tests` (`python_tests`,
  `elisp_tests`, or `command` with `tests_pattern`). Without it the adapter
  uses every earlier check with that evidence. A reference to a check that
  produces no tests is a configuration error naming its id and adapter;
  for a command it also identifies the missing `tests_pattern`.
* A policy must list every `python_crap` check before every `verification`
  check: loading one that does not is a configuration error naming both
  checks, because verification counts the exclusions of every CRAP check.
  Checks run in policy order, so a full run and an `--only` selection run
  every prerequisite before the check that needs it.

The `verification` adapter measures verification loss. For each earlier
test-producing check it records `tests:CHECK:executed` (direction `min`,
value `ran - skipped`) and `tests:CHECK:skipped` (direction `max`). Both findings
carry the original `ran` and `skipped` counts in `measurement`. For each file
a `python_crap` check measured it records `exclusions:FILE:no-cover`:
the number of distinct lines CRAP's coverage excluded in that check's measured
functions, one subject per file even when several CRAP checks measure it. The
count is read from the `excluded_lines` the checks reported, not from matching
text and not from verification's file selection, so a file CRAP measures but
verification's classes do not select is counted. The policy lists every
`python_crap` check before every `verification` check; loading a policy that
does not is a configuration error naming both checks, because verification
counts the exclusions of every CRAP check. Checks run in policy order, so a
full run and `--only verification` run every `python_crap` check before
verification. A `python_crap` check that ran without a measurement leaves the exclusion count
unmeasured: the check is an error naming that check, never 0. With no
`python_crap` check there are no `no-cover` subjects. It also records
`exclusions:FILE:noqa` (inline `# noqa` comments) and
`exclusions:FILE:file-suppression` (file-wide lint suppression
directives) for each selected Python file; all three exclusion subjects are
`max`. File-wide directives include Ruff's `# ruff: noqa`,
with or without codes, `# ruff: file-ignore[...]`, Flake8's `# flake8: noqa`
forms, and isort's `# isort: skip_file` (also recognized by Ruff). Each directive
contributes one to the file-wide count, separate from the inline count. The lint
directives are recognized in comment tokens using their directive syntax;
matching text inside a string does not count. The file-wide finding's location
includes the first directive and its line. Exclusion locations are numbered at
each `\n` after universal-newline decoding, as Git and the tokenizer number
them, so other Unicode line separators do not shift a later line.

Command producers supply their parsed ran and skipped counts through the same
normalized count fields as the test adapters. A missing or unmatched summary
leaves verification's counts unmeasured, never zero.

Test counts do not depend on Python files being selected: an empty selection
scans no suppressions, while no valid producer result means no measured
counts and makes the check unsupported.

These verification `max` metrics have threshold 0, so a missing baseline entry
accepts only 0; a `min` metric without an entry is unmeasured and fails until an
entry exists. A file-wide suppression needs its own baseline entry, and the
entry resolves when the count returns to 0. Replacing
inline `noqa` comments with a file-wide directive therefore still fails unless
the file-wide subject is covered.
