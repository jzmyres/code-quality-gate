# command

Standard profile: optional; no threshold; judges test files; judges `code = false` files.

## Policy

* A command's `run` is an argument list; no element may contain NUL.
  `{files}` expands to the sorted selected files, with a leading `./` when a
  path begins with `-`. `{tool:NAME}` expands to a pinned tool binary.
  The standalone argument `{workers}` expands to the gate's worker count, sized by
  logical CPUs by default or by physical cores with `check --cpu-unit physical`.
  Embedding `{workers}` inside a longer argument is a usage error.
  A command with a baseline or advisory enforcement requires
  `layer = "<name>"` from the [fixed order](../SCHEMA.md#fixed-debt-burn-down-order).
  A command baseline uses metric version `command-exit/1`, direction `max`, and
  subject `command`. A completed command failure measures 1 against a threshold of 0.
* A command check may also declare `tests_pattern` and `skipped_pattern`.
  It then has `tests` evidence and counts executed tests the same way:
  `executed = ran - skipped`, and zero executed tests fail.
