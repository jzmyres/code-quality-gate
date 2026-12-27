# tests

Standard profile: required; no threshold; skips test files; skips files the inventory does not decide are code.
Rules: `tests/failure` (python, lisp, bash); `tests/unasserted` (python, lisp, bash); `tests/leak` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

The standard profile requires a test check for every detected language whose code a
declared native suite traces.
Each test check names exactly one runner
in a sub-table, either `[checks.<id>.python]` or `[checks.<id>.lisp]`. Runner settings and any
reasons for numeric settings go inside that sub-table.

A test check is evidence for its runner's language and for every language whose `crap` check
requires it, because the suite is traced through that code. A Bash repository therefore names
its suite command under `[checks.<id>.python]`. The Bash `crap` check automatically uses that
suite and the ledger records `tests/bash` as measured by that check.

Fails-first discovers base tests for the same check id using the candidate's runner and
suite settings, regardless of the adapter declared on the base. A missing suite file,
load directory, or test discovery root gives that check an empty base suite.

The `tests` adapter uses `quality_gate/test_results.py` to run a whole suite, a selection of
files or one named test. Each language supplies its command, translates native reports into
test records and coverage evidence, and identifies what the runner cannot measure. The shared
runner owns the budget, sampling, temporary directory, counts, findings and verdict.

A suite fails if it executes no tests, skips every test, leaves a selected test unfinished,
or supplies missing or malformed test evidence. An aggregate count cannot override these
failures. A timeout or signal fails the suite. When the suite ends at its time budget or by a signal,
as a process memory bound can end it, its reason and its `running_tests` array name every test still
running and how long it had run. A split suite ends by the signal that ended one of its workers. A runner that does not report which test is running is named as such, and no test name
is guessed. A command that cannot start gives an execution
error. A command that fails before it names a test gives its last error output and the process
memory bound it ran under in its reason. The report retains native outcomes and ERT expectedness
and conditions.
A passing test must execute an assertion. Python workers observe instructions at
`assert` statements, entry to assertion functions whose file the inventory does not
list and whose own name starts with `assert` in any case, and context checks that run on exit, such as
pytest's exception and warning checks. The ERT child reads the `should` forms recorded in the test's
result. Both include assertions reached through helpers. A passing test with
zero evidence fails with a `test executed no assertion` finding naming that
test. When per-test assertion measurement is unavailable, the result names the
language and the driver `test assertions`, and the runner reports that reader gap
like any other: it prints `check: tests: python: not measured (no test assertions
reader)` and records the row in `measurement.missing_readers` with empty `paths`.
An assertion implemented in C and called directly is not observed.
Each Python unittest case compares `sys.argv`, `sys.path` and `os.environ` before and after it
runs. `sys.argv` and `sys.path` are compared as lists and `os.environ` as a mapping. A case that
leaves any of them changed fails with a `tests/leak` finding naming the changed variable and entries.
The runner never reads the environment: it starts from the one the gate gave the suite and follows
the `os.putenv` and `os.unsetenv` audit events of Python's own changes.
The comparison lives in the shared unittest result used by the shards and the timed runner.
A suite without this measurement, such as an ERT, pytest or opaque Python suite, reports
`no test leaks reader` and records that reader gap, never passing the leak rule silently. A case that
also fails, errors or unexpectedly succeeds keeps that outcome, and its failure text names the leak.
The suite's temporary directory is owned by the gate's runner. After a passing run, every entry
left in it is a `tests/leak` finding naming the entry and the test run, with bound zero. A run that
failed reports its failure only, and its leftovers are removed with the directory.

The parent gate samples the Python or ERT suite's process tree every 100 ms, using Linux
`/proc` to read PSS and RSS. Workers report their PID and wall-clock test boundaries.
Run peaks include the suite subprocess and its descendants. Each worker and test peak uses
the RSS of that worker and its descendants. When the kernel refuses `/proc/PID/smaps_rollup`,
the process counts at the resident size from `/proc/PID/status` as an upper bound on its PSS,
and the report names the upper bound. Per-test memory is null with a reason when the worker has
no sample during the test or when the process tree cannot be sampled. Test durations are
recorded independently of memory. Opaque Python commands still get run-level peaks.

## Python tests

    [checks.tests]
    adapter = "tests"

    [checks.tests.python]
    run = ["{python}", "code-quality-gate/quality_gate/test_shards.py", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"
    skipped_pattern = "skipped=(\\d+)"  # optional; one capture group
    budget_seconds = 900                  # optional; this is the default
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

The `run` value above uses the shared unittest runner from a gate submodule at
`code-quality-gate/`. Pass `-s DIR` (`--start-directory DIR`) to select the discovery directory
and optionally `-p GLOB` (`--pattern GLOB`) to change unittest's default `test*.py` pattern.
For a standalone run, supply `--repository-files PATH` pointing to a UTF-8 JSON array of
repository-relative file names from the inventory. For a full run, pass `-j N` (`--workers N`) with
a positive worker limit. Use `--only ID` to run every occurrence of one exact discovered ID.
The worker limit is optional for a selected run.
`--environment JSON` gives the runner the exact environment its own process started with, as an object
of strings. With it, `-j 1` and `--only` run in-process. Without it, every case runs in a worker that
starts with an explicit environment: `PATH`, `TMPDIR`, `LC_CTYPE`, `PYTHONDONTWRITEBYTECODE` and
`OMP_NUM_THREADS=1`. Use `--files PATH...` with at least one path to load,
instead of discovering, each given repository-relative file that discovery would load: one under
the start directory whose base name matches the pattern, or a package `__init__.py` whose package
discovery visits. The standard unittest loader follows discovery, so each selected file contributes
exactly the tests unittest loads from it, including tests a package initializer holds, an imported
test class and its own `load_tests` additions. Any other given file contributes no test. The adapter supplies `--only` and `--files`
itself, after the command's own arguments, so a `run` value that passes either, or the pytest
plugin's `--qg-files`, is refused.
The gate adapter supplies `--repository-files`, `--workers`, `--result-report` and `--environment`
for the command above.
By default, the gate counts the logical CPUs in the process's affinity mask. With
`check --cpu-unit physical`, it counts the distinct physical cores represented in that mask.
The effective cgroup v2 CPU quota caps either count, with a minimum of one worker. The gate walks
from the process's cgroup through the cgroup root, taking the smallest rounded-up
`quota / period` from each `cpu.max`. A missing `cpu.max` or a quota of `max` sets no limit at
that level. With no finite quota or no cgroup v2 entry, the gate uses the count from the affinity
mask. A cgroup read error, including an unreadable or unparsable `cpu.max` at any level,
makes the check report an error naming the file. If the process's cgroup directory is missing, the
error names the directory.

The runner uses standard unittest discovery in every worker and keeps discovered instances from
`load_tests`. A suite with a single module block runs in the runner's own process. Workers claim
whole module blocks in order, largest first by test count, as they
finish. Each block runs in discovery order, keeping tests that share module fixtures together.
Tests running in different workers need to be independent. The runner reports failures and errors
with tracebacks and prints the usual unittest counts. Empty discovery prints `NO TESTS RAN` and exits 5.
The runner refuses suites that override `run` or `__call__`. Each worker uses the gate's coverage
prefix. If a worker crashes or leaves test records missing, the runner lists the unrecorded tests
and shows the last 50 lines of that worker's output.

Pass `--result-report PATH` to write one UTF-8 JSON object after a completed run,
including a run with test failures. `ids` lists the unittest discovery IDs in order.
Each `records` entry contains the zero-based discovery position, ID, outcome, case events,
duration in seconds, and the blocking fixture's ID (null for an invoked case).
Case and fixture events are triples of unittest ID, outcome, and detail text.
The separate `fixtures` array holds setup and teardown events. A fixture-blocked or
fixture-skipped case has a null duration. An invoked case, including a skip, measures
elapsed time between unittest's start and stop callbacks, excluding shared fixtures. The row
continues with the worker PID and the start and end Unix timestamps, and ends with the case's CPU
seconds and the repository-relative file that defines its test case class. Fixture-blocked and
fixture-skipped rows have null timestamps and CPU seconds. The file is null when the inventory does
not list the file that defines the class. A twelfth field carries assertion
evidence (zero or one), or null when measurement is unavailable.
Duplicate IDs have distinct discovery positions. With `--only`, `ids` still lists all discovered
IDs and `records` contains only the selected occurrences. The runner exits nonzero and names
the path if it cannot produce the requested report.

The Python runner runs the consumer's own test command once from the repository root. The token `{python}`
expands in place to a prefix that starts the current interpreter under coverage: `-I`, the gate's
`covrun.py`, a fresh data directory, the source root, the pinned coverage install, that install's
version and payload digest from the effective tool lock, the gate-owned coverage configuration path,
and the registry directory. The adapter writes and every child uses one
gate-owned coverage configuration (`sigterm = true`, `source` the repository root, `exclude_lines`
exactly `#[ \t]*pragma:[ \t]*no cover`) for collection, combination and analysis. Coverage matches that expression against the whole source text, so the
pattern's whitespace never crosses a line break; because the match is not limited to Python
comment tokens, a string containing the comment form is excluded too. Repository roots containing
spaces or non-ASCII letters are supported.
Before coverage runs, a pure rule refuses roots containing a comma, `$`, any `str.splitlines()`
separator (including LF, CR, vertical tab, U+0085, U+2028 and U+2029), or leading or trailing
whitespace, naming the root and offending character. These characters let coverage's list parser
or the analysis parser split, substitute or strip the root. A persistent test checks the rule against
the pinned coverage parser and the analysis parser; building the settings text needs no coverage import.
Repository `.coveragerc`, `setup.cfg`, `tox.ini` and
`pyproject.toml` configuration is ignored. The test command starts with an explicit environment of
`PATH`, `TMPDIR`, `LC_CTYPE`, `PYTHONDONTWRITEBYTECODE` and `OMP_NUM_THREADS=1`, plus `BASH_ENV`
when the suite traces Bash,
so no `COVERAGE_*` variable of the caller reaches it. The prefix runs `coverage run --data-file=DATA_DIR/.coverage.ID
--source=ROOT --rcfile=GATE_CONFIG` on the rest of the arguments, so
`run` can name a script or `-m MODULE`; each invocation gets its own data file. In `coverage run`, `-m` is a flag
and option parsing stops at the first positional argument, the program. `covrun.py` refuses a command
unless it is an optional `-m` followed by a program name that does not start with `-`, naming the
offending element and the expected form, so no coverage option such as `--timid` can reach coverage's
own parser, while `-m unittest --timid` passes `--timid` to unittest. `covrun.py` verifies
the install against that version and payload digest with the same encoding `tools.py` uses, loading
the shared verifier by path, so it starts no extra interpreter and adds no gate package or gate
repository path to the measured program's imports. Two tests hold that invariant: one runs the
runner with a measured script that reports every `quality_gate` module in its `sys.modules`, and
one parses `covrun.py` for a `quality_gate` import. The version and payload
digest come from the gate's own tool lock, so the parent and the coverage runner agree on the
pinned coverage version.

Coverage is line-only and configures `core = sysmon`. The `coverage` setting is an unknown key and
is refused. The tool lock pins coverage's Linux x86_64 platform wheels once per supported interpreter:
`coverage_cp312` and `coverage_cp313`. The gate uses the pin named for the running interpreter,
`coverage_cp{major}{minor}`; on any other interpreter the check is `unsupported` and names the
running version and the pinned names.

When `run` starts with `{python}` immediately followed by this gate installation's
`test_shards.py` script, the adapter appends `--result-report` with a path in the check's fresh
data directory and `--workers` with the host worker limit. A policy `run` for the shard runner
that includes `-j` or `--workers` is a usage error because the adapter supplies the worker count.
The adapter supplies test selection through `--only`. A policy `run` may not use this option.
The check validates the report even when the command exits zero.
Failing occurrences and fixture errors produce findings, with subtest failures
attributed to their parent case. In JSON, each finding's `measurement` contains `failure`
(the failure text or null) and `outcome` (the native outcome) from the first failing record
for that subject in run order. A missing or invalid report fails the check and
the reason names the report and any identifiable occurrence. The configured
summary patterns still supply aggregate counts for verification and other consumers.
The gate also collects per-case timing for `python -m unittest` and pytest. For test-cost
confirmation, the existing pytest entry point passes the selected node ID to the recorder's
`--qg-only` option. Pytest deselects the other nodes and keeps the suite's configured `-n` and
`--dist`. The recorder marks deselected nodes `not run`. The reader requires one executed row
for the requested node ID and reports an error for an unknown ID or unexpected evidence.
Custom Python suites use their configured summary patterns.
Pytest rows that ran carry the item's repository-relative defining file and one-based line.
When the inventory does not list a test's defining file, the row uses line 1 of the item's
collecting test file. Findings for failed or errored items use those locations. A pytest row that
ran without a valid `path` and `line` makes the report invalid; a `not run` row carries neither.

Pytest's base temporary directory is `pytest-basetemp` in the check's data directory, and a `--basetemp` given before the first `--` in `run` is kept unchanged.

Coverage includes local pytest-xdist workers. The controller runs under `covrun.py` and sends the
file of its pinned `coverage` package to each worker in xdist's `workerinput`. At configure time a
worker, recognised by `config.workerinput`, puts that package's install directory first on
`sys.path`, imports `coverage` and starts one session with the gate-owned configuration. At
`pytest_sessionfinish` it stops and saves the session as `.coverage.WORKER_ID` in the data
directory, where the strict combination picks it up. A worker refuses with `pytest.UsageError`
when the imported `coverage` is not the pinned package, naming the expected and actual files, and
when a coverage session is already active, naming that session's dataset. The controller refuses
`--tx` values other than `popen` or `N*popen`, and any `--px`, naming the option and its values,
because a remote or proxied worker cannot write into the local data directory. Each pytest row
carries its `xdist_worker` ID, or null in the controller; a row naming a worker that saved no
dataset fails the check, naming the worker and the data directory.

### Preflight selection

In `check --preflight` the gate passes the adapter the changed paths and every module that
transitively imports one through the `module_graph` edges. The shared selection rule intersects
them with the test-flagged files of the suite's runner language among the reached files. It hands
the resulting paths to the runner and reports them in `preflight.selected`. Unresolved graph rows
do not widen the selection; the result reports the incomplete graph and its unresolved row count. A
changed code file that no test file reaches, or a changed suite entry point, makes the suite run
whole with a reason naming it.
The shared unittest runner and `unittest` receive `--files` and load each selected file that their
discovery would load: a file under the command's `-s` start directory whose base name matches its
`-p` pattern and whose stem is a Python identifier, the module name discovery requires, so
`test_api.extra.py` is not one, or a package `__init__.py` whose package discovery visits. Standard
unittest discovery loads each selected module or package initializer exactly as a full discovery
would, including test classes it imports and what its own `load_tests` adds, and every other
selected file contributes nothing.
The suite runs whole with the reason in `preflight.widened` when the command is not discovery with
`-s`, for example because it names targets; a `unittest` discover command has a positional
argument, which discover reads as its start, pattern or top directory (`-k NAME` and flags such as
`-v` are not positional); or a package `__init__.py` at the start directory or between it and a
selected file defines `load_tests`, since only the package can say what it loads. That check reads
each such `__init__.py` once, statically.
Pytest receives `--qg-files`: it collects exactly as the command
does, including the paths it names, and the gate's pytest plugin keeps only the items whose
collecting file is in the selection. A selected file that defines no test contributes none. The run is listed as `{id, files}` in
`preflight.selected`, and the test count is the check result's own. An empty selection, or a run
whose runner exits with its no-tests status 5 having discovered no test, passes with the reason
`no test file imports the change: no test ran`, for unittest, the shared runner and pytest alike,
and the zero-tests failure line is not printed. The same rule decides whether a
preflight selection and `--only` can be carried: the shared unittest runner, `unittest` and pytest
commands carry them. Any other command, such as an opaque script or a sharder that is not the shared
runner, makes the suite run whole with the reason `the suite command COMMAND (KIND) cannot select
files` in `preflight.widened`.

For Emacs Lisp the selection is by file. The configured suite entry point loads the whole suite
in its own order, and only then are tests chosen: the ERT tests defined in a reached test file run,
and no others. A changed suite entry point makes the suite run whole. When the reached test files
defining tests are none, no test runs and the check passes with the same
`no test file imports the change: no test ran` reason as Python. When no Lisp test file is reached
but instrumented Lisp code is, as when only a Python test launches it, the suite loads and runs no
test, so CRAP scores that code as unexecuted. The suite result carries the
same test-selection, source, coverage and outcome evidence as a Python selected run, so the
suite-evidence checks judge the selected run for both languages.

### Python policy

* The Python runner requires a one-group `tests_pattern`; `skipped_pattern` is
  optional, has one group, and is only valid with `tests_pattern`. Both are
  searched with `re.MULTILINE` over combined stdout and stderr.
* The `{python}` token expands to the gate's `covrun.py` under the current
  interpreter with a fresh data directory, the source root, the pinned coverage
  install, the gate-owned coverage configuration path and the registry
  directory.
* The standalone `{workers}` token expands to the gate's worker count (for
  example, `"-n", "{workers}"`). Embedding `{workers}` inside a longer
  argument is a usage error.

## Emacs Lisp tests

    [checks.lisp-suite]
    adapter = "tests"

    [checks.lisp-suite.lisp]
    suite = "tests/config-tests.el"       # required repository-relative file
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    budget_seconds = 900                  # optional; the default
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

Emacs Lisp checks run the `emacs` found on PATH, and only when the repository uses Emacs Lisp.
All Emacs Lisp checks require Emacs 30.1 or later. An older Emacs makes the check `unsupported`,
naming the version found and the minimum, before any suite or source file is loaded.
Truncated version-probe output or output over 128 characters before whitespace is stripped also
makes the check `unsupported`, naming the command and a bounded output excerpt. Failed version
probes use the same excerpt bound. Test and lint reports must give an `emacs_version` exactly equal
to the version accepted by that check's probe. CRAP runs no probe of its own: it reports the
suite that did not pass. A mismatch fails the suite and makes lint `unsupported`. The diagnostic
names the expected version and a bounded excerpt of the reported value before it can be used in
output or `tool`.
Every lint batch is checked against the probed version, including the first batch.
The suite must be a regular file, and every `load_path`
entry must be a directory in the repository. Unknown keys and invalid configuration are errors. The
adapter instruments the production Emacs Lisp files the check selects with Edebug, preserving each file's
`load-file-name` context; a class may be empty. The suite itself must not be instrumented. The gate's
child helper does the measuring and takes its shard and the test to run alone as arguments. It keeps its
own functions, variables and features apart from those of the code it measures, so another copy of the
helper may be among the measured files or the suite's libraries without replacing the active measuring
code.

The suite must load its tests and call `ert-run-tests-batch-and-exit` exactly once, as a suite ending
in `suite-guard-run` does. Each child loads the suite and the helper intercepts that call. The gate
automatically runs as many Emacs children as there are selected tests, up to the same host worker
limit as the Python test runner, with a minimum of one. Each child uses ERT to compute the suite's
full ordered selection and runs the tests whose zero-based positions modulo the worker count equal
its index. The children run concurrently within one wall-clock budget.
Tests assigned to different children must be independent. A cgroup read error makes the check
report an error naming the file.

In a preflight the suite entry point loads the whole suite in its own order before the tests defined
in the reached test files are chosen. Each child filters the suite's ordered ERT selection to the
tests whose defining file is in `preflight.selected`, and runs only those. Instrumented production
files and Edebug visit counts cover that selected run. Selection by test file is the only choice;
individual tests cannot be chosen. A suite whose entry point loads every test file still selects only
the test files that reach the changed path; because the entry point itself reaches the change through
those loads, any ERT test defined directly in it runs too.

For test-cost confirmation, the adapter runs the requested test alone in one fresh Emacs process
using the suite's command, environment, Edebug instrumentation, and per-test CPU timing. The adapter
passes the test name and restricts the suite's selector to that test. A name outside the suite's
selection fails the child and appears in the error. Policy has no setting for this selection.

Expected ERT results count as passed, unexpected results as failed, and skipped tests are counted
separately. A passing check requires exit statuses of zero, valid results, at least one executed
test (`selected - skipped`), and a completed result or skip for every selected test. Unexpected
results fail the check.
The adapter reads the selected tests, native outcomes, expectedness, and durations from the
children's ERT statistics, along with the worker PID and start and end Unix timestamps. Each
result row also carries the number of `should` forms ERT recorded for that test, including
forms executed by helpers. The adapter fails the check and names the child and the difference if the
ordered selections or instrumented definitions disagree, a position is missing or duplicated, or
a child's result count differs from its assigned share. The gate writes one `result.json` with the
results in the suite's original selection order, summed test totals, and coverage computed by
summing visits at each Edebug stop point. Each unexpected result yields a finding whose subject is
the ERT symbol name. In JSON, the finding's `measurement` contains `failure` (the failure text or
null) and `outcome` (the native ERT outcome) from the first failing record for that subject in
run order. An expected failure and an unexpected pass have distinct native outcomes.

The Lisp runner applies the [temporary-directory rule](profile.md) to each child. The gate creates a
check directory in the run's scratch root with the same short prefix. Each child gets its
own empty `TMPDIR` inside it and a separate staged result path. After a passing check, every entry
left under a child's `TMPDIR` is a `tests/leak` finding naming the entry and the child test run,
with bound zero. The summary names the child and entries with the same path summary,
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...`, counting and listing
the entries left directly in the directory as the Python runner does: ten sorted entries at most, then
`and N more`, with a count for an entry holding more than one path. A check that failed reports its
failure only; its leftovers are removed with the directory. The directory is removed afterwards,
with every directory given the owner's read, write and search bits first; a listing or removal that
still fails is a decision error naming the directory and the operating-system error.

A failed test names the test and its printed ERT condition. Zero executed tests, a missing or repeated
batch call, errors instrumenting a file or loading the suite, and an expired budget fail the check.
A timeout reports `execution = "budget"`. A child that exits nonzero, writes an error document,
terminates by a signal, or leaves an invalid or absent measurement fails the check. A missing Emacs
command or an invalid version probe is `unsupported`. Child errors identify the child and the
input. Invalid-result messages state what was expected and found.

The check reports `tool` (`{"name": "Emacs", "version": "30.1"}`), its executed and skipped counts
for verification, and `definitions` in JSON; the human report includes the Emacs version. Each
definition entry, including generated lambda symbols, gives its repository-relative file, character
position, total stop points and reached stop points. This evidence is retained for a later check that
requires it.
