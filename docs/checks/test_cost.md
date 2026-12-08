# test_cost

Standard profile: optional; no threshold; judges test files; skips `code = false` files.

## Per-test CPU budgets

The unittest runner, gate-owned pytest plugin, and supported ERT build report `cpu_seconds`
for each invoked case. That counter includes user and system CPU time in the test process and in
children reaped during the test. `duration_seconds` records elapsed wall time for diagnosis.
Pytest includes the setup and teardown work done in that node's protocol. Unittest charges
per-case setup, teardown and cleanup when they run inside the case. ERT needs
`current-cpu-time` and a waited-child CPU counter.

Declare a `test_cost` check after the suite checks it consumes.

```toml
[checks.test-cost]
adapter = "test_cost"
tier = 1
enforcement = "enforced"
max_test_cost_medians = 2.0
reasons.max_test_cost_medians = "allow up to twice the check median CPU time"
max_changed_test_cost_medians = 1.0
reasons.max_changed_test_cost_medians = "hold changed tests to the check median CPU time"
baseline = "quality-gate-test-cost.toml"
```

The check divides each test's CPU seconds by the median CPU seconds of all tests measured
by the check in the same run, across suites. The example allows up to twice the check median
for unchanged tests and up to the median for changed tests. The check uses all earlier checks
producing test evidence unless `requires` names one. With a judged diff base, test-cost and
fails-first share the classification of new, assertion-altered and setup-changed native test IDs.
If the changed-test ceiling is unset, changed tests use the general ceiling.
Without a diff base, the general ceiling applies and the report gives the reason the changed-test
ceiling was not measured.

Unchanged tests are judged on their CPU cost in the suite run. Changed tests within their
applicable limit pass on that evidence. Test-cost re-runs changed tests outside the limit one at a
time in sorted `SUITE:TEST_ID` order. Both unittest entry points and pytest re-run the selected ID
in a fresh process with the suite command, environment and coverage instrumentation. The pytest
recorder selects the node by ID while keeping the suite's configured xdist options. ERT uses the
same suite command, environment and Edebug instrumentation as its full run, with the adapter staging
the selected test name. Each re-run uses a temporary evidence directory, which is removed after
reading the result. The suite's original evidence is preserved. The re-run's CPU seconds divided by
the original check median determine whether the violation is confirmed.

A re-run that fails or yields unusable evidence leaves test-cost `not measured`, with the suite,
test ID and outcome in the reason. A candidate from an adapter without single-test execution
also leaves the check `not measured` and names the adapter. Once the
test-cost budget has elapsed, remaining candidates are reported as `not measured`.

An over-budget test needs a baseline entry keyed by `SUITE:TEST_ID` with a bound.
`--prune test-cost` removes resolved entries and keeps surviving bounds unchanged because CPU
measurements can vary between runs on the same tree. Advisory mode reports over-budget tests
without enforcing their ceilings. A zero median leaves the check `not measured` with a reason
naming the check. A suite with no measured tests reports `not measured` with a reason naming the
suite. Skipped and deselected cases do not satisfy an existing bound.

To migrate from `test-cost/3`, rename `max_new_test_cost_medians` and its reason to
`max_changed_test_cost_medians`. Re-record any baseline in check medians with
`metric_version = "test-cost/4"`. See the [test cost schema](#test-cost).

Each check writes `test-resources.json` in its temporary evidence directory. Check JSON includes
the run peaks, live process counts at the peaks, worker RSS peaks, and the ten slowest and ten
highest-memory tests. Both passing and failing console summaries show peak total PSS and its
process count, followed by the top three tests in each ranking. A check that does not pass, and
whose result names no failing test with its condition, also prints its run's output tail to stderr
after those lines: a header `check: output tail (last N of M bytes):`, where N is the tail's size and
M the run's total output size, then each tail line as `check: | LINE`. An empty tail prints
`check: output tail: empty`.
See the [result schema](../SCHEMA.md#result-check---json).

Every `tests` check with a Python runner runs its command with `TMPDIR` set to a fresh directory with a short
`qg-t-` prefix inside the gate run's scratch root. After the command exits, the gate lists every
path left under that directory, relative to it and sorted. A path list holds one path for each entry
left directly in the directory, plus one for each file and each directory inside a left directory at
any depth, so a left directory counts itself and everything under it. Any path left fails the check,
naming the entries left directly in the directory, each with its path count, and the total:
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...` lists at most ten
entries, sorted, then `and N more`; an entry with one path is named without a count, and `entry`
and `path` are singular when their count is 1. A command that failed for another reason reports
both reasons. The gate removes the directory whether the suite passed or failed, restoring the
owner's read, write and search bits on every directory before removing its contents. A listing or
removal that still fails is a decision error naming the directory and the operating-system error;
it is never ignored. No policy key enables or disables this rule.

A test launcher that starts the consumer's Python programs as subprocesses uses the same prefix.
Set `{python-prefix}` as a separate argument in the configured `run` list to pass the prefix
as a JSON array of strings. For example:

    run = ["{python}", "tests/launch.py", "{python-prefix}"]

The launcher can use that argument as follows:

    prefix = json.loads(sys.argv[1])
    subprocess.run([*prefix, "path/to/program.py"], check=True)

The bundled shard runner receives its worker prefix through `--python-prefix`.

Pass the environment through to the child. The child then writes its own coverage dataset, which the
adapter combines with the test process's data. The adapter creates the one gate-owned coverage
configuration before the test command starts, and every child consumes it instead of rewriting it.
Combination and CRAP analysis never read that file: they use the same canonical configuration held in
memory, so a test that edits it cannot change which lines are excluded from the measurement. After the
test command the gate opens the file without following symlinks or blocking, requires a regular file,
and compares it with the canonical text. A non-regular file or difference
fails the tests check as a configuration error naming the file.
Each coverage invocation registers itself under `registry/` in the data directory before it runs,
naming the dataset it will write and the program it runs (the script path or `-m MODULE`, not its
arguments). Combination requires every registered dataset to exist and load. Complete means saved: a
program that ends with an uncaught exception or is stopped by SIGTERM still counts when coverage wrote
its dataset. The gate-owned configuration sets `sigterm = true`, so SIGTERM saves the dataset; coverage
then re-delivers SIGTERM, leaving the child's exit status unchanged. A child stopped before coverage
saves (for example SIGKILL or `os._exit`) or a corrupt dataset makes the tests evidence `unsupported`
rather than a pass.

`tests_pattern` is required and must contain exactly one capture group: the number of tests that ran.
`skipped_pattern` is optional and also has exactly one capture group: the number of skipped tests (for
example `skipped=(\d+)` for unittest). Both patterns are searched with `re.MULTILINE` over the
combined stdout and stderr. Executed tests are `ran - skipped`; the outcome is `fail` when the command
exits non-zero, times out (`execution = "budget"`) or executes no tests, with
`no test executed: N ran, N skipped`. An optional capture that did not participate counts as 0; a
negative or non-numeric count is invalid. It is `unsupported` when `tests_pattern` does not match,
matches more than once (`ambiguous test summary`), `skipped_pattern` matches more than once
(`ambiguous skipped summary`), a captured count is not a non-negative integer, or coverage is not
installed. On `pass` the adapter combines the registered coverage datasets and keeps the combined data
as the evidence for checks that require it. The core keeps one run directory for all check evidence
and removes it when the run ends, including when a check fails or the run limit stops the run. A run
directory that cannot be removed is an error (exit 2). The `worklist` command runs its checks through
the same loop, so it uses the same run directory and run limit. Pattern matching runs in an
interruptible child with its own budget.

A completed run records the parsed run and skipped counts for verification, which reports them in
its `tests:ID:skipped` finding. It does not reconstruct individual test
outcomes. A failing run has `outcome = "fail"`; its reason is `command exited N`, extended with the
zero-test detail when no test executed. Unittest's own failure details, when the command printed any,
are in `diagnostics.output_tail`.

## Test cost

`test_cost` consumes the existing result of every earlier check producing `tests` evidence.
Set optional `requires` to limit it to one earlier suite check. The denominator is the pooled
median CPU time of all measured tests in the original run. For a repeated native ID within a
suite, its highest measured CPU time counts once. Both ceilings must be finite and nonnegative.
`max_changed_test_cost_medians` is optional and must be at most `max_test_cost_medians`.
This maximum-direction ratchet reports violations in advisory mode and enforces the applicable
ceiling and any valid baseline bounds in enforced mode.

Use `metric_version = "test-cost/4"` and set reasoned baseline bounds in check medians.
The historical comparison reports a metric version change and skips comparing bounds across
versions. An entry's `subject` is `SUITE:TEST_ID`, where `SUITE` is the producing check ID
and `TEST_ID` is its native case ID. Skipped, uninvoked and unmeasured cases preserve their entries.

`measurement.median_cpu_seconds` is the check median, or null when there are no CPU measurements.
`measurement.suites` lists each suite, its status, reason, `measured_tests` count and known
`unmeasured_tests` IDs. `measurement.changed_test_scope` gives the judged base or the reason
it could not be measured. It is null when neither a diff base nor a changed-test ceiling is set.
`measurement.max_changed_test_cost_medians` gives the configured ceiling or null.

`measurement.slowest_tests` contains up to ten rows ranked by `cost_medians`.
`measurement.changed_tests` lists every measured changed test in subject order. Test rows carry
the suite check ID, runner `language` (or null for a command check), native ID, subject,
`cost_medians`, `cpu_seconds`, `wall_seconds`, and a `reading` of
`in-run` or `alone`. Findings carry the selected reading in their `measurement`.
Changed-test rows also carry `in_run_cost_medians`, `in_run_cpu_seconds`, and `confirmed`.
`alone_cost_medians` appears when a re-run produces usable evidence. `confirmed` is true
when the alone cost violates the applicable limit. An unmeasured re-run has an `alone` object
with `status = "not measured"` and a reason.

`measurement.confirmation` gives four counts. `candidates` counts changed tests over their
in-run limit. `rerun` counts tests re-run alone. `confirmed` counts re-runs that confirmed a
violation. `not_measured` counts candidates for which the alone cost could not be judged.
