# test_cost

Standard profile: optional; threshold 153; `max_changed_test_cost_medians` at most 38; judges test files; skips files the inventory does not decide are code.
Rules: `test_cost/test-cost` (repository-wide); `test_cost/leftover` (repository-wide); `test_cost/split` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Each confirmation runs in a private temporary directory. Each entry left after a passing confirmation produces a blocking finding naming the test, regardless of its CPU cost.

## Per-test CPU budgets

The unittest runner, gate-owned pytest plugin, and supported ERT build report `cpu_seconds`
for each invoked case. That counter includes user and system CPU time in the test process and in
children reaped during the test. `duration_seconds` records elapsed wall time for diagnosis.
Pytest includes the setup and teardown work done in that node's protocol. Unittest charges
per-case setup, teardown and cleanup when they run inside the case. ERT needs
`current-cpu-time` and a waited-child CPU counter.

Declare a `test_cost` check after the suite checks it consumes. Its two ceilings belong to the
gate: 153 check medians for unchanged tests and 38 for changed tests. Neither ceiling is a policy
key; setting either ceiling key is refused as an unknown key. In the first stage and in
`check --preflight`, test-cost reads the selected suite run and judges only the changed files and
selected tests; a changed test over its cost ends the first stage, and the second stage joins the
remaining tests and keeps a confirmation rerun's reading.

```toml
[checks.test-cost]
adapter = "test_cost"
```

The check divides each test's CPU seconds by the median CPU seconds of all tests measured
by the check in the same run, across suites. The check uses all earlier checks
producing test evidence unless `requires` names one. With a judged diff base, test-cost and
fails-first share the classification of new, assertion-altered and setup-changed native test IDs.
Without a diff base, the general ceiling applies and the report gives the reason the changed-test
ceiling was not measured.

Every test starts from its CPU cost in the suite run. A test whose in-run reading does not exceed
the ceiling that applies to it passes on that evidence. Whether a test changed selects its ceiling
and nothing else: a test over its applicable ceiling, changed or not, is re-run alone one at a time
in sorted `SUITE:TEST_ID` order, and the alone reading is the one judged. Both unittest entry
points and pytest re-run the selected ID in a fresh process with the suite command, environment
and coverage instrumentation. The pytest recorder selects the node by ID while keeping the suite's
configured xdist options. ERT uses the same suite command, environment and Edebug instrumentation
as its full run, with the adapter staging the selected test name. Each re-run uses a temporary
evidence directory, which is removed after reading the result. The suite's original evidence is
preserved. The re-run's CPU seconds divided by the original check median determine whether the
violation is confirmed.

A re-run that fails or yields unusable evidence leaves test-cost `not measured`, with the suite,
test ID and outcome in the reason. A candidate from an adapter without single-test execution
also leaves the check `not measured` and names the adapter. Once the
test-cost budget has elapsed, remaining candidates are reported as `not measured`.

A zero median leaves the
check `not measured` with a reason naming the check. A suite with no measured tests reports
`not measured` with a reason naming the suite.

Each check writes `test-resources.json` in its temporary evidence directory. Check JSON includes
the run peaks, live process counts at the peaks, worker RSS peaks, and the ten slowest and ten
highest-memory tests. Both passing and failing console summaries show peak total PSS and its
process count, marking a resident-size upper bound when a process's share is unreadable, then
one `tests/<rule>: TEST` line per finding and the top three tests in each
ranking. A check that does not pass, and
whose result names no failing test with its condition, also prints its run's output tail to stderr
after those lines: a header `check: output tail (last N of M bytes):`, where N is the tail's size and
M the run's total output size, then each tail line as `check: | LINE`. An empty tail prints
`check: output tail: empty`.
See the [result schema](../SCHEMA.md#result-check---json).

The [temporary-directory rule](profile.md#standard-profile) covers Python and Lisp suites,
fails-first replays and test-cost confirmations. Each entry left directly in the run's `TMPDIR`
after a passing run produces a blocking finding naming the entry and the run. Native suites report
`tests/leak`; the other checks report `tests/leak`, `fails_first/leftover` or `test_cost/leftover`.

The summary counts each top-level entry and all the files and directories below it. For example,
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...` lists up to ten
entries in sorted order, followed by `and N more`. The limit applies only to the summary.
A failed run reports only its failure. In either case the gate restores the owner's read, write
and search bits on directories and removes the tree. A listing or removal error names the
directory and the operating-system error and stops the decision.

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
directory that cannot be removed is an error (exit 2). A `check` run runs its checks through
the same loop, so it uses the same run directory and run limit. Pattern matching runs in an
interruptible child with its own budget.

A completed run records the parsed run and skipped counts for verification, which reports them in
its `tests:ID:skipped` finding. It does not reconstruct individual test
outcomes. A failing run has `outcome = "fail"`; its reason is `command exited N`, extended with the
zero-test detail when no test executed, and with the last error output and process memory bound
when the command failed before naming a test. Unittest's own failure details, when the command
printed any, are in `diagnostics.output_tail`.

## Test cost

`test_cost` consumes the existing result of every earlier check producing `tests` evidence.
Set optional `requires` to limit it to one earlier suite check. The denominator is the pooled
median CPU time of all measured tests in the original run. For a repeated native ID within a
suite, its highest measured CPU time counts once. The check reports violations of the applicable
ceiling.
The parts of a split test also answer to the changed-test ceiling together.
A test absent from the base is a part of a base test when it holds a
complete Python statement or ERT form that this base test alone held and no longer holds. Formatting
changes, documentation and comments do not establish a move. The original test counts as a part
while it retains some of its work. A missing part leaves the split unmeasured and names the test
without a CPU reading. When the parts' in-run costs add up to more than the ceiling, each part is
re-run alone. When their sum still exceeds the ceiling, `test_cost/split` names the base test and its
parts. The rule uses this run's median and requires isolated readings for every part, including
when a test belongs to several groups.
A finding's subject is `SUITE:TEST_ID`, where `SUITE` is the producing check ID and `TEST_ID` is its
native case ID.

`measurement.median_cpu_seconds` is the check median, or null when there are no CPU measurements.
`measurement.suites` lists each suite, its status, reason, `measured_tests` count and known
`unmeasured_tests` IDs. `measurement.changed_test_scope` gives the judged base or the reason
it could not be measured. `measurement.max_changed_test_cost_medians` gives the fixed
changed-test ceiling.

`measurement.slowest_tests` contains up to ten rows ranked by `cost_medians`.
`measurement.changed_tests` lists every measured changed test in subject order. Test rows carry
the suite check ID, runner `language` (or null when the suite has none), native ID, subject,
`cost_medians`, `cpu_seconds`, `wall_seconds`, and a `reading` of
`in-run` or `alone`. Findings carry the selected reading in their `measurement`.
Changed-test rows carry `in_run_cost_medians`, `in_run_cpu_seconds`, and `confirmed`. Every test
whose in-run reading exceeds its applicable ceiling, changed or not, carries both readings: its
in-run reading in `in_run_cost_medians` and `in_run_cpu_seconds`, and when the alone run produces
usable evidence `alone_cost_medians` with `reading` `alone`. `confirmed` is true when the alone
cost violates the applicable limit and false otherwise. An unmeasured re-run has an `alone` object
with `status = "not measured"` and a reason.

`measurement.confirmation` gives four counts. `candidates` counts tests, changed or not, over
their applicable in-run limit, and the parts of a split test over it together. `rerun` counts tests
re-run alone. `confirmed` counts re-runs that confirmed a violation. `not_measured` counts candidates
for which the alone cost could not be judged.


Changed-test discovery uses the [shared comparison](change.md). A missing commit
requires an explicit `--diff-base REV`.
