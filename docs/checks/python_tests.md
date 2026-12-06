# python_tests

Standard profile: required; no threshold.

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
worker limit is optional for a selected run. Use `--files PATH...` with at least one path to load,
instead of discovering, each given repository-relative file that discovery would load: one under
the start directory whose base name matches the pattern. The standard unittest loader loads it by
module name, relative to the discovery top-level directory, so it contributes exactly the tests
unittest loads from that module, including an imported test class and its own `load_tests`
additions. Any other given file contributes no test. The adapter supplies `--only` and `--files`
itself, after the command's own arguments, so a `run` value that passes either, or the pytest
plugin's `--qg-files`, is refused.
The gate adapter supplies `--workers` and `--result-report` for the command above.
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
gate-owned coverage configuration (`branch` from the check's `coverage` key, `sigterm = true`, `source` the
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
--source=ROOT --rcfile=GATE_CONFIG` with `COVERAGE_CORE` set from that configuration's mode on the rest of the arguments, so
`run` can name a script or `-m MODULE`; each invocation gets its own data file. In `coverage run`, `-m` is a flag
and option parsing stops at the first positional argument, the program. `covrun.py` refuses a command
unless it is an optional `-m` followed by a program name that does not start with `-`, naming the
offending element and the expected form, so no coverage option such as `--timid` can reach coverage's
own parser, while `-m unittest --timid` passes `--timid` to unittest. `covrun.py` verifies
the install against that version and payload digest with the same encoding `tools.py` uses, loading
the shared verifier by path, so it starts no extra interpreter and adds no gate package or gate
repository path to the measured program's imports. Two tests hold that invariant: one runs the
runner with a measured script that reports every `quality_gate` module in its `sys.modules`, and
one parses `covrun.py` for a `quality_gate` import. With `--policy-from`, the version and payload
digest are the authorized effective lock's, so the parent and the coverage runner agree on an
authorized coverage upgrade.

`coverage = "line" | "branch"` chooses the mode; it defaults to `"line"`, and any other value is a
configuration error naming the key, the value and the two allowed values. The mode chooses the
tracer and nothing is read back from coverage: line mode sets `COVERAGE_CORE=sysmon`, branch mode
sets `COVERAGE_CORE=ctrace`. Python 3.12's `sys.monitoring` cannot measure branches, so branch
mode needs coverage's C tracer, which coverage refuses to start without; the pure-Python tracer is
never used. The tool lock therefore pins coverage's Linux x86_64 platform wheels, which contain the
C tracer, once per supported interpreter: `coverage_cp312` and `coverage_cp313`. The gate uses the
pin named for the running interpreter, `coverage_cp{major}{minor}`; on any other interpreter the
check is `unsupported` and names the running version and the pinned names. The measurement carries
`coverage_mode`.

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
Custom Python and command suites use their configured summary patterns.
Pytest rows that ran carry the item's repository-relative defining file and one-based line.
When a test's defining file lies outside the repository, the row uses line 1 of the item's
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

## Preflight selection

In `check --preflight` the gate passes the adapter the changed paths and every module that
transitively imports one through the `module_graph` edges. The adapter intersects them with the
files the check selects, whatever their names, and hands those files to its runner.
The shared unittest runner and `unittest` receive `--files` and load each selected file that their
discovery would load: the file under the command's `-s` start directory whose base name matches its
`-p` pattern and whose stem is a Python identifier, the module name discovery requires, so
`test_api.extra.py` is not one. Each is loaded by module name with the standard
`unittest.TestLoader.loadTestsFromNames`. The name is the file's path relative to the discovery
top-level directory, the command's `-t` or else its `-s`. A module therefore contributes exactly
what unittest loads from it, including test classes it imports and what its own `load_tests` adds,
and every other selected file contributes nothing.
Loading by name cannot follow discovery in three cases, so the suite runs whole with the reason in
`preflight.widened`: the command is not discovery with `-s`, for example because it names targets;
a `unittest` discover command has a positional argument, which discover reads as its start, pattern
or top directory (`-k NAME` and flags such as `-v` are not positional); and a package `__init__.py`
at the start directory or between it and a selected file defines `load_tests`, which discovery runs
and loading by name does not. That check reads each such `__init__.py` once, statically.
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

The proof boundary is static ownership. A test that reaches changed code without a static import,
for example through a subprocess or a data file, is not selected. The full gate is the final check.

## Policy

* `python_tests` requires a one-group `tests_pattern`; `skipped_pattern` is
  optional, has one group, and is only valid with `tests_pattern`. Both are
  searched with `re.MULTILINE` over combined stdout and stderr.
* The `{python}` token expands to the gate's `covrun.py` under the current
  interpreter with a fresh data directory, the source root, the pinned coverage
  install, the gate-owned coverage configuration path and the registry
  directory.
* The standalone `{workers}` token expands to the gate's worker count (for
  example, `"-n", "{workers}"`). Embedding `{workers}` inside a longer
  argument is a usage error.
