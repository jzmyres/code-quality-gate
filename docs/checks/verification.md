# verification

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `verification/noqa` (python, lisp, bash); `verification/file-suppression` (python, lisp, bash); `verification/suppression` (python, lisp, bash); `verification/suppression-blanket` (python, lisp, bash); `verification/no-cover` (python, lisp, bash); `verification/config-ignore` (python, lisp, bash); `verification/not-run` (python, lisp, bash); `verification/skipped` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

The requirement applies to languages with a suppression reader.

## Policy

* `verification` judges every earlier test-producing check: a check whose parsed
  evidence includes `tests` (a configured `tests` suite). A `verification.requires`
  key is refused as an unknown key.
* List every `crap` check that supplies `excluded_lines` and every `tests` check
  before every `verification` check. A configuration error names both checks if
  the order is wrong. Full runs and `--only verification` run those prerequisites
  first.

The `verification` adapter measures verification loss. In the first stage and in
`check --preflight` it consumes the suite run the preflight already selects and judges only the
changed files and selected test files; the second stage joins the remaining tests' evidence.
For each earlier
test-producing check it records `tests:CHECK:skipped`, the skipped count, with
the original `ran` and `skipped` counts in `measurement`. A missing or
unmatched summary leaves the counts unmeasured and makes verification
unsupported, regardless of the source file selection.

Every test file the suite defines must have run. For each native suite check,
verification takes the suite's test files: the files of convention test classes
in the runner's language, plus test-flagged files named by the suite's own
declaration: the Python `run` command or the ERT `suite` file. A file is
satisfied when any passing measured suite accounts for it:

* an executed test, neither skipped nor not run, was defined in it;
* a file defining an executed test or a suite declaration reaches it through module
  graph dependency edges, as support and helper files are; or
* a suite's own declaration names it: the runner in a Python `run` command or
  the ERT `suite` file.

Every other test file is a finding `tests:CHECK:not-run:FILE` with value 1.
Threshold 0 enforces it. In `check --preflight`, a suite that runs a selection
sets aside every other file among its suite files because it does not reach the
change. A file that a passing suite sets aside is not a not-run finding for any
suite, even when the selecting suite is not measured. A file that no suite would
run in a full check is still a finding in a full check and in a preflight whose
selection includes it. A test that ran from a file
outside the suite's test files is not a finding, so generated tests are
allowed. Each runner records the repository-relative file that defines a test:
unittest the file of its test case class, pytest the file of its item, and ERT
`ert-test-file-name`. When a suite records per-test results whose executed tests
do not all name their defining file, the suite is not measured. The runner then
prints `CHECK: not measured (no test source)` with
the verification prefix and adds a row to `measurement.missing_readers`. The
row has the suite's `language`, `driver: "test source"` and the suite's test
files. A runner that records no per-test results, such as an opaque doctest
command (`python -m doctest -v tests/shell-tests.txt`), is measured instead: the
test-flagged files its declared command names count as run, and every other
unrun suite file remains a not-run finding.

A passing test check whose suite files name no test-flagged file in the runner's
language or its declaration is not measured either: the runner
prints `CHECK: not measured (no suite file)` with the verification prefix and adds a
row with `driver: "suite file"` and no files. A missing input is not a value, so the
not-run rule never reports such a suite as passing.

For each file measured by a `crap` check that supplies `excluded_lines`,
verification records `exclusions:FILE:no-cover`. It counts distinct lines
across those checks, including files outside verification's file selection.
Python CRAP currently supplies this evidence. If an expected measurement is
missing, verification reports an error naming the CRAP check.

Verification uses the language's reader for each selected source file to count
line and file-wide lint suppressions. Python, Emacs Lisp and Bash supply one. A policy that selects
code in a language without one is refused when it loads.
All exclusion metrics have direction `max`. Every language uses the same subjects:
`exclusions:FILE:noqa` for inline directives, `exclusions:FILE:file-suppression` for file-wide
directives, `exclusions:FILE:suppression` for all unmerged suppression sites (inline and
file-wide), and `exclusions:FILE:suppression-blanket` for blanket suppression sites (emitted when
nonzero):

| Language | Inline (`noqa`) | File-wide (`file-suppression`) |
| --- | --- | --- |
| Python | `# noqa` and `# type: ignore` comments (no code list is blanket) | `# ruff: noqa`, `# flake8: noqa`, `# ruff: file-ignore[...]`, `# isort: skip_file`, and `# mypy:` file directives (anything other than `disable-error-code=...` alone is blanket) |
| Bash | a `# shellcheck` directive with `disable=` or `extended-analysis=false` after the first command (`all` and `extended-analysis=false` are blanket; finite ranges are selective) | the same directive before the first command |
| Emacs Lisp | `with-suppressed-warnings`, `with-no-warnings` (blanket), and `checkdoc-order:` and `checkdoc-params:` comments | `no-byte-compile` (blanket), `byte-compile-warnings` (`nil` or `()` is blanket), `byte-compile-error-on-warn`, `byte-compile-docstring-max-column` and every other `checkdoc-` variable |

Each directive site counts as 1 without merging same-line forms.
When `change` runs `verification`'s static subset without a suite, it reports unmerged
`verification/suppression` and `verification/suppression-blanket` counts, Python
`# pragma: no cover` comments under `verification/no-cover`, and potential skip references under `verification/skipped`.
Python includes aliases and qualified expressions even when a name is shadowed.
Emacs Lisp reads explicit skip forms. Comparison tracks each expression by file
and line, so removing an unrelated attribute cannot offset an added skip.
The lint directives are recognized in comment tokens using their directive syntax;
matching text inside a string does not count. The file-wide finding's location
includes the first directive and its line. Exclusion locations are numbered at
each `\n` after universal-newline decoding, as Git and the tokenizer number
them, so other Unicode line separators do not shift a later line.

For each Ruff configuration file named by a lint check in the loaded policy, verification
also records `exclusions:FILE:config-ignore:FRAGMENT` with value 1 for each consumer
ignore entry in `ignore`, `extend-ignore`, `per-file-ignores`, or
`extend-per-file-ignores`, in the `lint` table or at Ruff's top level. The fragment is
`<key>:<code>` for a global list entry and `<key>:<pattern>:<code>` for a per-file entry.
An absent config contributes no findings.
A justified exemption belongs in the tool's configuration file (for example `per-file-ignores`),
where changes are compared openly, whereas a file comment is a suppression whose hidden findings are
counted. Today, `verification/config-ignore` still counts every `per-file-ignores` entry and the
standard profile refuses floor-rule exemptions (and runs the floor pass with
`lint.per-file-ignores={}`), so moving an existing file-wide `# ruff: noqa` into `per-file-ignores`
is currently rejected.

Every verification metric has threshold 0. Inline and file-wide directives are measured separately.
