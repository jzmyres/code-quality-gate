# verification

Standard profile: required; threshold 0.

The requirement applies to languages with a suppression reader.

## Policy

* `verification.requires`, when present, names an earlier test-producing
  check: a check whose parsed evidence includes `tests` (`tests`, or `command` with `tests_pattern`). Without it the adapter
  uses every earlier check with that evidence. A reference to a check that
  produces no tests is a configuration error naming its id and adapter;
  for a command it also identifies the missing `tests_pattern`.
* List every `crap` check that supplies `excluded_lines` before every
  `verification` check. A configuration error names both checks if the order
  is wrong. Full runs and `--only verification` run those prerequisites first.

The `verification` adapter measures verification loss. For each earlier
test-producing check it records `tests:CHECK:executed` (direction `min`,
value `ran - skipped`) and `tests:CHECK:skipped` (direction `max`). Both findings
carry the original `ran` and `skipped` counts in `measurement`. A missing or
unmatched summary leaves the counts unmeasured and makes verification
unsupported, regardless of the source file selection.

For each file measured by a `crap` check that supplies `excluded_lines`,
verification records `exclusions:FILE:no-cover`. It counts distinct lines
across those checks, including files outside verification's file selection.
Python CRAP currently supplies this evidence. If an expected measurement is
missing, verification reports an error naming the CRAP check.

Verification uses the language's reader for each selected source file to count
line and file-wide lint suppressions. Python supplies a reader. Emacs Lisp and
Bash have no suppression reader. For each detected language without one,
verification reports `<language>: suppressions not measured (no suppressions
reader)` once. All exclusion metrics have direction `max`.

Python records `exclusions:FILE:noqa` for inline `# noqa` comments and
`exclusions:FILE:file-suppression` for file-wide directives. File-wide directives include Ruff's `# ruff: noqa`,
with or without codes, `# ruff: file-ignore[...]`, Flake8's `# flake8: noqa`
forms, and isort's `# isort: skip_file` (also recognized by Ruff). Each directive
contributes one to the file-wide count, separate from the inline count. The lint
directives are recognized in comment tokens using their directive syntax;
matching text inside a string does not count. The file-wide finding's location
includes the first directive and its line. Exclusion locations are numbered at
each `\n` after universal-newline decoding, as Git and the tokenizer number
them, so other Unicode line separators do not shift a later line.

These verification `max` metrics have threshold 0, so a missing baseline entry
accepts only 0; a `min` metric without an entry is unmeasured and fails until an
entry exists. A file-wide suppression needs its own baseline entry, and the
entry resolves when the count returns to 0. Replacing
inline `noqa` comments with a file-wide directive therefore still fails unless
the file-wide subject is covered.
