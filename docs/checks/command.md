# command

Standard profile: optional; no threshold; judges test files; judges files the inventory does not decide are code.
Rules: `command/exit-status` (repository-wide); `command/output-mismatch` (repository-wide); `command/no-test-executed` (repository-wide); `command/leftover` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

## Policy

* A command's `run` is an argument list; no element may contain NUL.
  `{files}` expands to the sorted selected files, with a leading `./` when a
  path begins with `-`. `{tool:NAME}` expands to a pinned tool binary.
  The standalone argument `{workers}` expands to the gate's worker count, sized by
  logical CPUs by default or by physical cores with `check --cpu-unit physical`.
  Embedding `{workers}` inside a longer argument is a usage error.
  A command may declare
  `layer = "<name>"` from the [fixed order](../SCHEMA.md#fixed-debt-burn-down-order).
* A command check may also declare `tests_pattern` and `skipped_pattern`.
  It then has `tests` evidence and counts executed tests the same way:
  `executed = ran - skipped`, and zero executed tests fail.
* A command that completes and fails reports one finding with `subject` (`check`), `rule`, `message`
  and `blocking`: `exit-status` for a nonzero exit, `output-mismatch` for output that does not match
  `must_match`, and `no-test-executed` for zero executed tests.
* A test-producing command check (`tests_pattern` set) runs with its own empty `TMPDIR` in the
  explicit environment built for it. After a passing run, each entry left there is a
  `command/leftover` finding whose subject names the entry and whose message names the test run,
  with bound zero. The temporary directory is removed afterwards. A failed run reports its failure
  only and its leftovers are removed with the directory.
