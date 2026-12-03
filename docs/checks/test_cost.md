# test_cost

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
max_new_test_cost_medians = 1.0
reasons.max_new_test_cost_medians = "hold new tests to the check median CPU time"
baseline = "quality-gate-test-cost.toml"
```

The check divides each test's CPU seconds by the median CPU seconds of all tests measured
by the check in the same run, across suites. The example allows up to twice the check median
for existing tests and up to the median for new tests. The check uses all
earlier checks producing test evidence unless `requires` names one. With a judged diff base,
the optional new-test ceiling applies to native test IDs absent from base collection. Without
a diff base, the general ceiling applies and the report gives the reason the new-test ceiling
was not measured.

An over-budget test needs a baseline entry keyed by `SUITE:TEST_ID` with a bound.
`--prune test-cost` removes resolved entries and keeps surviving bounds unchanged because CPU
measurements can vary between runs on the same tree. Advisory mode reports over-budget tests
without enforcing their ceilings.
Enforced mode judges the measured cost in check medians against the applicable ceiling and any
accepted bound. Findings and the ten highest-cost tests in check JSON include
`cost_medians`, `cpu_seconds` and wall time. The check reports `median_cpu_seconds` once in its
measurement. A zero median leaves the check `not measured` with a reason naming the check.
A suite with no measured tests reports `not measured` with a reason naming the suite.
Skipped and deselected cases do not satisfy an existing bound.

To migrate, replace `max_test_cpu_seconds` and `max_new_test_cpu_seconds` with
`max_test_cost_medians` and `max_new_test_cost_medians` using values in check medians.
Re-record any baseline in the same unit with `metric_version = "test-cost/3"`.
The editor will replace the keys at its next gate pin bump.
See the [test cost schema](#test-cost).

Each check writes `test-resources.json` in its temporary evidence directory. Check JSON includes
the run peaks, live process counts at the peaks, worker RSS peaks, and the ten slowest and ten
highest-memory tests. Both passing and failing console summaries show peak total PSS and its
process count, followed by the top three tests in each ranking.
See the [result schema](../SCHEMA.md#result-check---json).

Every `python_tests` check runs its command with `TMPDIR` set to a fresh directory with a short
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

A completed run records the parsed run and skipped counts for verification, which reports them as
its `tests:ID:executed` and `tests:ID:skipped` findings. It does not reconstruct individual test
outcomes. A failing run has `outcome = "fail"`; its reason is `command exited N`, extended with the
zero-test detail when no test executed. Unittest's own failure details, when the command printed any,
are in `diagnostics.output_tail`.

## Test cost

`test_cost` consumes the existing result of every earlier check producing `tests` evidence.
Set optional `requires` to limit it to one earlier suite check. Each test's cost is its CPU
seconds divided by the median CPU seconds of all tests measured by the check in the same run,
across suites. Set `max_test_cost_medians = 2.0` to allow twice the check median and optionally
`max_new_test_cost_medians = 1.0` to allow up to the check median for new tests. Both values
must be finite and nonnegative, and the new-test ceiling must be at most the required general
ceiling. `baseline` is an optional path. This is a maximum-direction ratchet in the detail
layer. `enforcement = "advisory"` reports violations,
and `enforcement = "enforced"` requires each measured case to satisfy its limit or valid bound.

Use `metric_version = "test-cost/3"` and set each reasoned baseline bound in check medians.
To migrate, replace `max_test_cpu_seconds` with `max_test_cost_medians` and
`max_new_test_cpu_seconds` with `max_new_test_cost_medians`, set the values in check medians,
and re-record any baseline. The historical comparison reports the metric version change and
skips comparing the bounds across versions. An entry's `subject` is
`SUITE:TEST_ID`, where `SUITE` is the producing check ID and `TEST_ID` is its native case ID.
For a repeated case within a suite, its highest measured CPU time counts once in the check
median and is used to calculate its cost. Pruning removes resolved entries and keeps surviving bounds
unchanged because CPU measurements can vary between runs on the same tree. Skipped,
uninvoked and unmeasured cases preserve their entries.

The optional new-test ceiling uses native IDs collected on the judged diff base
(`--diff-base`). A changed implementation of an existing test keeps the general
ceiling. With no diff base the general ceiling still applies. The check runs no additional tests.

`measurement.median_cpu_seconds` is the check median, or null when there are no CPU measurements.
A zero median leaves the check `not measured` with a reason naming the check.
`measurement.suites` lists each suite, its `status` (`measured` or `not measured`), reason,
`measured_tests` count and known `unmeasured_tests` case IDs.
A suite with no measured tests reports `not measured` with a reason naming the suite.
`measurement.slowest_tests` contains up to ten rows ranked by `cost_medians`, with suite,
case ID, baseline subject, `cpu_seconds` and `wall_seconds`. Each
finding includes the same cost and timing fields in its `measurement`.
`measurement.new_test_scope` is null when the optional ceiling is unset and otherwise carries
the base commit or a reason it could not be measured. A missing CPU counter yields absent CPU
evidence. A check with unusable suite evidence reports why it could not measure that suite.
