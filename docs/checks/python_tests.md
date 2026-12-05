# python_tests

## Python tests

    [checks.tests]
    adapter = "python_tests"
    tier = 1
    enforcement = "enforced"
    run = ["{python}", "code-quality-gate/quality_gate/test_shards.py", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"
    skipped_pattern = "skipped=(\\d+)"  # optional; one capture group
    budget_seconds = 900                  # optional; this is the default
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

The `run` value above uses the shared unittest runner from a gate submodule at
`code-quality-gate/`. Pass `-s DIR` (`--start-directory DIR`) to select the discovery directory
and optionally `-p GLOB` (`--pattern GLOB`) to change unittest's default `test*.py` pattern.
For a standalone full run, pass `-j N` (`--workers N`) with a positive worker limit. Use `-j 1` to run
in-process. Use `--only ID` to run every occurrence of one exact discovered ID in-process. The
worker limit is optional for a selected run.
The gate adapter supplies `--workers` and `--result-report` for the command above.
The gate sets the worker limit to the smaller of the process's CPU affinity size and its effective
cgroup v2 CPU quota, with a minimum of one worker. It walks from the process's cgroup through
the cgroup root, taking the smallest rounded-up `quota / period` from each `cpu.max`.
A missing `cpu.max` or a quota of
`max` sets no limit at that level. With no finite quota or no cgroup v2 entry, the gate uses the
affinity size. A cgroup read error, including an unreadable or unparsable `cpu.max` at any level,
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
ends with the worker PID and the start and end Unix timestamps. Fixture-blocked and
fixture-skipped rows have null timestamps.
Duplicate IDs have distinct discovery positions. With `--only`, `ids` still lists all discovered
IDs and `records` contains only the selected occurrences. The runner exits nonzero and names
the path if it cannot produce the requested report.

`python_tests` runs the consumer's own test command once from the repository root. The token `{python}`
expands in place to a prefix that starts the current interpreter under coverage: `-I`, the gate's
`covrun.py`, a fresh data directory, the source root, the pinned coverage install, that install's
version and payload digest from the effective tool lock, the gate-owned coverage configuration path,
and the registry directory. The adapter writes and every child uses one
gate-owned coverage configuration (`branch` from the policy, `sigterm = true`, `source` the
repository root, `exclude_lines` exactly `#[ \t]*pragma:[ \t]*no cover`) for collection,
combination and analysis. Coverage matches that expression against the whole source text, so the
pattern's whitespace never crosses a line break; because the match is not limited to Python
comment tokens, a string containing the comment form is excluded too. Repository roots containing
spaces or non-ASCII letters are supported.
Before coverage runs, a pure rule refuses roots containing a comma, `$`, any `str.splitlines()`
separator (including LF, CR, vertical tab, U+0085, U+2028 and U+2029), or leading or trailing
whitespace, naming the root and offending character. These characters let coverage's list parser
or the analysis parser split, substitute or strip the root. A persistent test checks the rule against
the pinned coverage parser and the analysis parser; building the settings text needs no coverage import.
Repository `.coveragerc`, `setup.cfg`, `tox.ini` and
`pyproject.toml` configuration is ignored, and every `COVERAGE_*` environment variable other than
`COVERAGE_CORE` is removed before the test command and by `covrun.py`. The prefix runs `coverage run --data-file=DATA_DIR/.coverage.ID
--source=ROOT --rcfile=GATE_CONFIG` with `COVERAGE_CORE=sysmon` on the rest of the arguments, so
`run` can name a script or `-m MODULE`; each invocation gets its own data file. `covrun.py` verifies
the install against that version and payload digest with the same encoding `tools.py` uses, loading
the shared verifier by path, so it starts no extra interpreter and adds no gate package or gate
repository path to the measured program's imports. Two tests hold that invariant: one runs the
runner with a measured script that reports every `quality_gate` module in its `sys.modules`, and
one parses `covrun.py` for a `quality_gate` import. With `--policy-from`, the version and payload
digest are the authorized effective lock's, so the parent and the coverage runner agree on an
authorized coverage upgrade.

`coverage = "line"` is the default. With `coverage = "branch"`, the suite also measures arcs.
Both modes request the sysmon core and let coverage choose the tracer for the interpreter and
requested mode. The result always reports `measurement.coverage_mode` from policy and lists the
actual tracers in `measurement.coverage_cores`. If the registry cannot be read, the cores are null
and `measurement.coverage_cores_reason` names the affected path and the cause. A missing dataset
is reported by path. A branch dataset without arcs fails and names the interpreter and coverage core.

For pytest-xdist, the gate's pytest plugin starts the pinned coverage wheel directly inside each
local worker using the gate-owned configuration in the run's data directory and registers the
worker's dataset at startup. A worker that has already imported a different `coverage` package,
already has an active `Coverage` session, or stops/replaces the gate's session before session
finish is refused, and the refusal (including expected and actual paths) is reported in the check
reason. The gate does not export `COVERAGE_PROCESS_CONFIG` through `patch = subprocess`, because
that variable would trigger any coverage startup `.pth` hook installed in the test interpreter's
environment for unrelated child Python processes and would import a non-pinned coverage package in
workers. Unittest and custom test commands continue to use the gate's Python prefix for measured
child processes. Coverage combination verifies that every xdist worker that executed tests has a
registered, completed dataset and refuses unregistered datasets by filename, naming the registry
directory and likely cause. Non-local `--tx` values, interpreter overrides and `--px` fail with
the option and value in the check reason.

For pytest-xdist, the gate supplies `--basetemp` when pytest has no configured value. Xdist's
controller initializes this scratch directory even when tests never request `tmp_path`. The
gate places it beside the run's coverage data in the evidence directory, which the gate removes
after the run. The suite's separate `TMPDIR` still checks for files left by tests.

When `run` starts with `{python}` immediately followed by this gate installation's
`test_shards.py` script, the adapter appends `--result-report` with a path in the check's fresh
data directory and `--workers` with the host worker limit. A policy `run` for the shard runner
that includes `-j` or `--workers` is a usage error because the adapter supplies the worker count.
The adapter supplies test selection through `--only`. A policy `run` may not use this option.
The check validates the report even when the command exits zero.
Failing occurrences and fixture errors produce findings, with subtest failures
attributed to their parent case. A missing or invalid report fails the check and
the reason names the report and any identifiable occurrence. The configured
summary patterns still supply aggregate counts for verification and other consumers.
The gate also collects per-case timing for `python -m unittest` and pytest, and runs a single
pytest node ID alone through `--_qg-pytest-run` with `--only` for test-cost confirmation. Custom
Python and command suites use their configured summary patterns.
Pytest records carry each item's repository-relative defining file and one-based line. File-level
items use the first line. When a test's defining file lies outside the repository, the record uses
line 1 of the item's collecting test file. Findings for failed or errored items use those
locations. When an xdist worker stops without reporting results, the gate retains the collected
node IDs and their repository-relative collecting paths from collection finish and reports findings
at line 1 of each unreported item's collecting test file. A missing test file path invalidates the
pytest report.

In an affected preflight the bundled runner and unittest select discovered cases by
their defining files, while pytest selects discovered node IDs from those files and adds
node IDs selected by an explicit function map (`--test-map PATH`) or by a missing,
changed, or incomplete (`null`) recorded runtime input. Only the pytest plugin records
runtime inputs, so unittest and bundled-runner suites are reported in `not_covered`
with reason `per-test inputs not recorded` whenever preflight omits any of their tests.
Discovered tests in files with unresolved or
refused imports are always selected. The runners report the omitted count
as `tests_unowned`. Preflight takes counts and failures from the selected native
records. Discovery uses the runner's configured patterns. When none of the configured
suite's cases owns the change, the outcome is `not_applicable` with reason `no affected tests`.
A change that static ownership cannot place, such as a data file, implicit suite configuration,
an explicit pytest `-p` plugin module, or a unittest `load_tests` hook, or a changed,
missing, or incomplete (`null`) suite-level runtime input,
widens the suite to its full selection and reports the reason. A widened preflight also runs the
configured suite in full. When a scoped pytest suite has any omitted test without recorded runtime
inputs (map absent, a map recorded before runtime-input recording, or a test absent from
`inputs`), preflight reports the suite in `not_covered` with reason `per-test inputs not recorded`.
Preflight also reports opaque suite commands, custom output-pattern
predicates that native counts cannot establish, and checks that need whole-suite
evidence in `not_covered`. An empty Git path union widens the preflight because an ignored runtime
input can change a test outcome. With a nonempty diff, ignored runtime inputs are checked through
`--test-map` recorded `inputs` and `suite_inputs` (or reported in `not_covered` with
`per-test inputs not recorded`), subject to the known runtime-input limits below.

Python and Emacs Lisp translate unittest and ERT records into the same per-test record type.
`quality_gate/test_results.py` owns outcome classes, counts, verdicts, findings and report fields
for both suite adapters. A suite with zero executed tests fails, including when every selected
test is skipped. The report retains native outcomes and ERT expectedness and conditions.
The gate's module contracts give each suite runner its own dependency boundary. Both depend on
core for shared test evidence. The adapter registry supplies the shared judge's gate result and
finding operations.

The parent gate samples the Python or ERT suite's process tree every 100 ms, using Linux
`/proc` to read PSS and RSS. Workers report their PID and wall-clock test boundaries.
Run peaks include the suite subprocess and its descendants. Each worker and test peak uses
the RSS of that worker and its descendants. Per-test memory is null with a reason when the
worker has no sample during the test or when memory inputs are unreadable. Test durations
are recorded independently of memory. Opaque Python commands still get run-level peaks.

## Policy

* `python_tests` requires a one-group `tests_pattern`; `skipped_pattern` is
  optional, has one group, and is only valid with `tests_pattern`. Both are
  searched with `re.MULTILINE` over combined stdout and stderr.
* The `{python}` token expands to the gate's `covrun.py` under the current
  interpreter with a fresh data directory, the source root, the pinned coverage
  install, the gate-owned coverage configuration path and the registry
  directory.


## Pytest test maps

`check --full --test-map PATH` enables the gate's pytest function recorder for a
successful local full run from a clean checkout. `--test-map` cannot share a
destination path with `--map`. The recorder claims a free `sys.monitoring` tool ID
distinct from coverage's and observes `PY_START` and `PY_RESUME`. Each callback
disables its event site. At every pytest setup, the plugin activates that node ID
and restarts events, so a shared function or suspended generator resumed by a later
test is measured for each test that enters or resumes it. Recording ends with the
test protocol, after teardown. Static import ownership covers Python module
imports, and a gap in static ownership widens the suite.

The recorder also installs one `sys.addaudithook` listener per process for
repository-initiated audit events. File opens (`open`) inside a test's own
window (from `pytest_runtest_setup` until `pytest_runtest_protocol` finishes,
excluding wider-than-function fixture setup) are recorded under that node's
`inputs` entry. Opens outside any test window—during collection/import of test
modules, session start, and setup of any fixture whose scope is wider than
`function` (observed via `pytest_fixture_setup`)—are recorded once per map
under `suite_inputs`. Both tracked and gitignored files are recorded alike.
For symlinks, the recorder stores the repository-relative lexical path as opened
and, when inside the repository, its resolved target; an in-repo symlink pointing
outside the repository is recorded by its link path (hashing the target content).
Each recorded file is hashed with SHA-256 at record time (when the test or
session finishes, with recording paused); an opened path that is missing or
unreadable at record time is stored as `null`.

Events the hook can observe but cannot turn into a file digest—child processes
(`subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`,
`os.fork`), `sqlite3.connect`, directory listings (`os.listdir`, `os.scandir`)
of a path inside the repository, and opened directories—mark that test's entry
in `inputs` as `null` ("inputs not fully recorded"), or mark `suite_inputs` as
`null` when triggered in a suite-level window. During preflight, a `null`
`suite_inputs` or any changed or missing suite-level input widens the suite so
every test runs; a `null` per-test `inputs` entry or any missing (`null` at
record time or absent during preflight) or changed per-test input selects that
test even when the tracked diff alone would not select it.

In practice, any wider-than-function fixture—or any code run while test modules
load—that starts a child process, calls `sqlite3.connect`, or lists a directory
inside the repository makes `suite_inputs` `null`, so every preflight of that
map runs the whole suite (still sound, but with no selection benefit; for
example, a session-scoped fixture that runs `git`). A suite avoids whole-suite
widening by moving that work into a function-scoped fixture or the test itself,
so only the tests that use it are always selected.

Known runtime-input limits not caught by this mechanism:

* Existence or `stat`-only checks with no `open` (for example `Path.exists()` or
  `os.stat()`): Python does not emit an `open` audit event for `stat` calls, so
  the recorder cannot observe them.
* One test writing a file that another, unselected test reads: preflight
  compares recorded input digests before any test runs, so a file rewritten
  during the preflight run by a selected test does not select an unselected
  consumer.
* Reads with no repository frame on the call stack (for example, a fixture
  defined in an installed pytest plugin that reads a repository file): the
  recorder counts only repository-initiated events (`_is_repo_initiated` in
  `quality_gate/pytest_map.py`), so opens with no repository frame on the stack
  are ignored and cannot be observed.
* Reads done by native code without a Python-level `open` audit event (for
  example, an extension module opening or memory-mapping a file itself): native
  I/O that does not go through Python's `open` emits no audit event for the
  recorder to observe (`sqlite3.connect` is the handled exception).

The controller merges the reports from local xdist workers and rejects duplicate
test IDs. Every recorded pytest suite must pass; if an advisory pytest suite fails,
the gate refuses to publish a partial map and names that check and its outcome.
See [pytest test maps](../SCHEMA.md#pytest-test-maps) for the artifact schema.
