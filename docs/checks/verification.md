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
test-producing check it records `tests:CHECK:skipped`, the skipped count, with
the original `ran` and `skipped` counts in `measurement`. A missing or
unmatched summary leaves the counts unmeasured and makes verification
unsupported, regardless of the source file selection.

Every test file the suite defines must have run. For each native suite check,
verification takes the suite's test files from its runner: the files of the
check's `test_classes` in the runner's language. Python falls back to the files
the runner discovers when it declares no classes. ERT without `test_classes`
reports `CHECK: not measured (no declared test classes)` with the verification
prefix and adds a `measurement.missing_readers` row with `language: "lisp"`,
`driver: "declared test classes"` and an empty `paths` list. A file is
satisfied when:

* an executed test, neither skipped nor not run, was defined in it;
* a file defining an executed test reaches it through module graph dependency edges, as
  support and helper files are; or
* the suite's own declaration names it: the runner in a Python `run` command or
  the ERT `suite` file.

Every other test file is a finding `tests:CHECK:not-run:FILE` with value 1.
Threshold 0 enforces it without accepting a baseline entry. A test that ran from a file
outside the suite's test files is not a finding, so generated tests are
allowed. Each runner records the repository-relative file that defines a test:
unittest the file of its test case class, pytest the file of its item, and ERT
`ert-test-file-name`. When an executed test of a suite has no defining file, or
the check records no per-test results (a `command` check), the suite is not
measured. The runner then prints `CHECK: not measured (no test source)` with
the verification prefix and adds a row to `measurement.missing_readers`. The
row has the suite's `language`, `driver: "test source"` and the suite's test
files.

A passing test check whose recorded sources name no suite file (its declared test
classes match no file in the runner's language) is not measured either: the runner
prints `CHECK: not measured (no suite file)` with the verification prefix and adds a
row with `driver: "suite file"` and no files. A missing input is not a value, so the
not-run rule never reports such a suite as passing.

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

Every verification metric has direction `max` and threshold 0, so a missing
baseline entry accepts only 0. An entry for a subject verification does not
measure, such as a former `tests:CHECK:executed` floor, is listed in
`unmeasured_baseline_entries` and does not fail the check.
A file-wide suppression needs its own baseline entry, and the
entry resolves when the count returns to 0. Replacing
inline `noqa` comments with a file-wide directive therefore still fails unless
the file-wide subject is covered.
