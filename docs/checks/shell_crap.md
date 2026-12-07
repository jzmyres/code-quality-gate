# shell_crap

Standard profile: required; threshold 6.

## Shell CRAP

    [checks.shell-crap]
    adapter = "shell_crap"
    tier = 1
    enforcement = "enforced"
    requires = "tests"
    threshold = 6
    reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"

`requires` names an earlier `tests` check with a Python runner, and every selected file's class must list
both checks. The finite threshold defaults to 6. An optional `baseline` names an existing
baseline file. If the test check did not pass, shell CRAP is `unsupported` with
`coverage unreliable: CHECK did not pass`.

The test check runs its suite once. Its child environment sets `BASH_ENV` to a private
copy of the gate's `quality_gate/shell_trace.sh`. Each non-interactive Bash that reads
the startup file sets `PS4` to include its source path and line, directs xtrace to a
per-run evidence file through `BASH_XTRACEFD`, and enables `set -x`. The test's
stdout and stderr keep their usual output. The gate uses the traced lines of the
selected files as execution evidence.

The pinned shfmt Bash parser identifies each function as `PATH:NAME` and top-level
statements as `PATH:<module>`. Coverage is the fraction of traceable statement lines
in the subject that appear in the trace. Function declarations, blank lines and
comments are excluded. Cyclomatic complexity starts at 1.

| Construct | Decisions added |
| --- | --- |
| `if`, `elif` | One per condition. |
| `while`, `until`, `for` | One per loop. |
| `case` | One per arm, including the catch-all. |
| `&&`, `||` | One per operator. |

A selected file with no Bash trace is reported as `not measured` with its shebang if
present, including scripts run under `sh` or `dash`. Only files with trace evidence
are scored. Within a traced file, a function whose statement lines never ran has
zero coverage. A check with no measured subjects is `unsupported`.
The [shared CRAP scorer](python_crap.md#python-crap) reports `cc`, `statements` and `executed`.
The metric version is `shell-xtrace/1`.

## Policy

* `shell_crap` measures Bash functions and top-level statements using the pinned shfmt
  parser and Bash xtrace from an earlier `tests` check with a Python runner named by `requires`.
  Every selected file's class must list both checks. The finite `threshold` defaults
  to 6. An optional `baseline` must name an existing baseline file. If the test
  check did not pass, the outcome is `unsupported` and the reason is
  `coverage unreliable: CHECK did not pass`.
  The test check runs its suite once with `BASH_ENV` set for its children to a private
  copy of `quality_gate/shell_trace.sh`. Bash runs that file to set the source path
  and line in `PS4`, redirect xtrace through `BASH_XTRACEFD` to a per-run evidence
  file and enable tracing. Xtrace is kept out of suite stdout and stderr.
  A selected file with no Bash trace is `not measured`, with its shebang in
  the diagnostic if present. This includes scripts run under `sh` or `dash`.
  A check with no measured subjects is `unsupported`.
