# elisp_tests

Standard profile: required; no threshold.

## Emacs Lisp tests

    [checks.legacy-tests]
    adapter = "elisp_tests"
    tier = 1
    enforcement = "enforced"
    suite = "tests/config-tests.el"       # required repository-relative file
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    budget_seconds = 900                  # optional; the default
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

Emacs Lisp checks run the `emacs` found on PATH, and only when the selection contains Emacs Lisp files.
All Emacs Lisp checks require Emacs 30.1 or later. An older Emacs makes the check `unsupported`,
naming the version found and the minimum, before any suite or source file is loaded.
Truncated version-probe output or output over 128 characters before whitespace is stripped also
makes the check `unsupported`, naming the command and a bounded output excerpt. Failed version
probes use the same excerpt bound. Test and lint reports must give an `emacs_version` exactly equal
to the version accepted by that check's probe. A mismatch is `unsupported`, naming the expected
version and a bounded excerpt of the reported value before it can be used in output or `tool`.
Every lint batch is checked against the probed version, including the first batch.
The suite must be a regular file, and every `load_path`
entry must be a directory in the repository. Unknown keys and invalid configuration are errors. The
adapter instruments the files of every class listing the check with Edebug, preserving each file's
`load-file-name` context; a class may be empty. The suite itself must not be instrumented. A temporary,
renamed copy of the gate's child helper does the measuring, so the original helper may be among the
measured files without replacing the active measuring code.

The suite must load its tests and call `ert-run-tests-batch-and-exit` exactly once, as a suite ending
in `suite-guard-run` does. Each child loads the suite and the helper intercepts that call. The gate
automatically runs as many Emacs children as there are selected tests, up to the same host worker
limit as the Python test runner, with a minimum of one. Each child uses ERT to compute the suite's
full ordered selection and runs the tests whose zero-based positions modulo the worker count equal
its index. The children run concurrently within one wall-clock budget.
Tests assigned to different children must be independent. A cgroup read error makes the check
report an error naming the file.

For test-cost confirmation, the adapter runs the requested test alone in one fresh Emacs process
using the suite's command, environment, Edebug instrumentation, and per-test CPU timing. The adapter
stages the test name and restricts the suite's selector to that test. A name outside the suite's
selection fails the child and appears in the error. Policy has no setting for this selection.

Expected ERT results count as passed, unexpected results as failed, and skipped tests are counted
separately. A passing check requires exit statuses of zero, valid results, at least one executed
test (`selected - skipped`), and a completed result or skip for every selected test. Unexpected
results fail the check.
The adapter reads the selected tests, native outcomes, expectedness, and durations from the
children's ERT statistics, along with the worker PID and start and end Unix timestamps. It reports `unsupported` and names the child and the difference if the
ordered selections or instrumented definitions disagree, a position is missing or duplicated, or
a child's result count differs from its assigned share. The gate writes one `result.json` with the
results in the suite's original selection order, summed test totals, and coverage computed by
summing visits at each Edebug stop point. Each unexpected result yields a finding whose subject is
the ERT symbol name. In JSON, the finding's `measurement` contains `failure` (the failure text or
null) and `outcome` (the native ERT outcome) from the first failing record for that subject in
run order. An expected failure and an unexpected pass have distinct native outcomes.

`elisp_tests` applies the `python_tests` temporary-directory rule to each child. The gate creates a
check directory in the run's scratch root with the same short prefix. Each child gets its
own `TMPDIR` inside it and a separate staged result path. Every path left under a child's `TMPDIR`
after it exits fails the check and names the child with the same path summary,
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...`, counting and listing
the entries left directly in the directory as `python_tests` does: ten sorted entries at most, then
`and N more`, with a count for an entry holding more than one path. A child that failed for another
reason reports both reasons. The directory is removed afterwards, with every directory given the
owner's read, write and search bits first; a listing or removal that still fails is a decision error
naming the directory and the operating-system error.

A failed test names the test and its printed ERT condition. Zero executed tests, a missing or repeated
batch call, errors instrumenting a file or loading the suite, and an expired budget fail the check.
A timeout reports `execution = "budget"`. A child that exits nonzero or writes an error document
fails the check. A missing Emacs command, a child terminated by a signal, or an invalid or absent
measurement after a zero exit is `unsupported`. Child errors identify the child and the input.
Invalid-result messages state what was expected and found.

The check reports `tool` (`{"name": "Emacs", "version": "30.1"}`), its executed and skipped counts
for verification, and `definitions` in JSON; the human report includes the Emacs version. Each
definition entry, including generated lambda symbols, gives its repository-relative file, character
position, total stop points and reached stop points. This evidence is retained for a later check that
requires it.
