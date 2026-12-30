# crap

Standard profile: required; threshold 6; skips test files; skips files the inventory does not decide are code.
Rules: `crap/score` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

CRAP is built into the standard profile and is declared nowhere. Each production language is
scored from the coverage of every suite that measures it, and a language with code and no such
suite is refused by name. The threshold is 6 with no baseline. Test-flagged and non-code files are
skipped. If a suite fails, CRAP reports `unsupported` with `coverage unreliable: CHECK did not
pass`. In the first stage and in `check --preflight`, CRAP consumes the suite run the preflight
already selects and judges only the changed files. In the first stage a function whose complexity
alone exceeds the bound ends the run, while a coverage finding that a remaining test may still
cure is settled after the second stage joins the remaining tests and their coverage. Changed Python
or Emacs Lisp code that no selected test executes scores as unexecuted, as it does in a full run. A
changed shell script that no selected test starts is not measured. When the selection ran under a
module graph incomplete with unresolved rows, a settled finding with uncovered points carries the
message `the module graph is incomplete with N unresolved rows; a test outside the selection may
cover the code`.

## Scoring

Python, Emacs Lisp and shell drivers report per-subject identities, source spans, complexity,
measurable points, points hit, reporting data, and unmeasured file or function reasons.
`quality_gate/crap.py` enforces the same steps in the same order for every language: required
suites passed, every selected file instrumented, duplicate identities, unmeasured subjects, score
and verdict. A full check whose selected files hold no measured subject is `unsupported`.
Coverage is points hit divided by measurable points (line coverage). CRAP is
`CC^2 * (1 - cov)^3 + CC`. A zero-point measurement produces no finding and reports its supplied
reason. Findings go through threshold evaluation with the identity as `subject` and the unrounded
CRAP as `value` for comparisons. The human report rounds to one decimal, except that a value that
rounds to its threshold is printed exactly. An untested CC-3 function has value `3^2 * 1^3 + 3 = 12`.

## Python

Add `[checks.<id>.python]` and name a suite with a Python runner.

A measured function is every `def` or `async def` that is not inside another function: module-level
functions and methods of classes at any depth. Nested functions and lambdas belong to their enclosing
function. A lambda with no enclosing function and at least one decision is its own subject,
`PATH:<lambda@LINE>`: its body is measured on the lines after its declaration, and a body sharing the
declaration line is `unmeasured` with a message asking for the body on its own line. A `@property`
getter is `PATH:Class.x`, and its `@x.setter` and `@x.deleter` functions are
`PATH:Class.x.setter` and `PATH:Class.x.deleter`; a bare `@setter` is an ordinary decorator.
Declarations decorated with `typing.overload`, an `overload` imported from `typing` or
`typing_extensions`, or `typing.overload` are skipped only when the body is `...`; a decorator with
that spelling and a runtime body keeps its subject. Every other function's identity is
`PATH:Qualified.name`, for example `quality_gate/policy.py:ConfigDocument.config` or
`quality_gate/files.py:Repository.read`. When one file defines a name more than once, each definition
keeps its own subject and line, `PATH:Qualified.name@LINE`; a name defined once keeps its unchanged
identity. Across languages, coincident lines and conflicts with literal names use numbered
suffixes such as `@3#1` and `@3#2`, reserving all original names first.

Executable code outside every function - module and class bodies - is one subject per file,
`PATH:<module>`. Its CC is the complexity of those statements and its coverage is their combined
coverage, so top-level control flow goes through the same threshold evaluation as a function.

Cyclomatic complexity is 1 plus the decisions in the table below. An irrefutable pattern is a
capture name, `_`, or an or-pattern with an irrefutable alternative, so `case remaining` and
`case 1 | _` add nothing, like `case _`. Nested function and lambda bodies add to the enclosing
function. A function's own CC counts only its executable body: defaults, decorators and annotations
count once, in the owner where they execute (the enclosing function, or the module subject for a
module-level definition). The construct rules and the named-table selections are data tables in
`quality_gate/python_crap.py`.

| Construct | Decisions added |
|---|---|
| `if` (an `elif` is a nested `if`), conditional expression | One per form. |
| `for`, `async for`, `while` | One per loop. |
| comprehension `for` clause, comprehension `if` | One per clause. |
| `except` handler (including `except*`) | One per handler. |
| `match` case | One, except an unguarded irrefutable pattern. |
| `and`/`or` | One per operand after the first. |
| `any`/`all` whose single argument is a tuple or list display | One per element after the first, as for `and`/`or`; a starred element that is itself a tuple or list display expands to its elements, recursively, so an empty one adds none. |
| subscript whose value is a tuple or list display and whose index is not a constant | One per element after the first, a selection among them. A signed numeric constant such as `-1` or `+2` is a constant. |
| subscript of a dict display whose key is not a constant | One per key after the first, a selection among them. Tuple keys of one length that mix booleans with other constants add one per position that holds a boolean constant in every key; string and number positions add nothing. The same subscript of a name counts the most decisions of any such table bound to that name at module level or in the function's body. A binding that is not such a table (an empty dict, a string-keyed dict, anything else) removes that scope's table but never lowers another scope's count, and a binding inside a nested function or class never lowers the count. Names are not scope-resolved: a parameter, local, lambda or comprehension variable, nested binding or default that reuses a module table's name is counted as that table. |
| `.get` on a dict display | One per key after the first, a selection among them, plus one for a default argument, which is a branch. A dict bound to a name is data and adds nothing, unless its keys are all booleans or tuples of booleans, or tuples of one length with a boolean position, when it counts like the display, by the same name rule as the subscript row. |
| `getattr` with three arguments | One, the default is a branch. |
| `next` with two arguments | One, the default is a branch. |
| a string literal or tuple/list display multiplied by a non-constant on either side | One, the repetition chooses a length or count. |
| `map` | One, a loop as a comprehension's `for`. |
| `filter`, `itertools.filterfalse`, `itertools.dropwhile`, `itertools.takewhile` | Two, a loop and its condition. |

Shadowing a table's name is itself a defect, and renaming it is the fix; the count never resolves a name to a scope, and a table of the same name never lowers another scope's count.

A starred element whose length the source does not write counts as one element, and a written
empty display contributes none. In a dict display, each `**` entry counts as one key whatever it
unpacks, the same unwritten-length limit. Calls are recognised
by the called name, so a user function with one of these names counts too; a call imported under
another name, such as `from itertools import filterfalse as reject`, is not recognised. This is the
same name-based limit the `shape` check's rules share.

Coverage comes from coverage's own analysis of the combined data (`Coverage.analysis2`) under the same
gate-owned configuration as collection and combination, which also reports files the tests never imported
with every statement missing. A function's statements are those whose line falls between its first body
statement and its `end_lineno`: the `def` and decorator lines run when the module is imported, so
counting them would credit a function no test calls. A function whose first body statement shares the
`def` line is therefore `unmeasured` and fails with `body shares the def line; put the body on its own
line`; it is never scored as covered. A function with zero measurable statements is `unmeasured`
with the reason `no coverage statements in the measured span`.

Each finding carries `measurement`: `cc`, `statements`, `executed` and `excluded_lines` (the lines
excluded by `# pragma: no cover` inside the measured span). An added pragma is therefore visible in
`check --json`. Coverage is line-only; the `coverage` setting is an unknown key and is refused. The
metric version is `python-lines/1`.

Loading the combined data refuses unusable evidence: data with no measured file (a missing, emptied or
vanished file loads as empty) fails the check with an error naming the combined data file.

## Emacs Lisp

Add `[checks.<id>.lisp]` and name a suite with a Lisp runner. Every selected file must be
instrumented by the required suite. CRAP consumes the Edebug
evidence recorded by that run.

Subjects are top-level `defun`, `defsubst`, `defmacro` and `cl-defun` forms in the selected files.
The subject is `PATH:NAME`, using Emacs `symbol-name`, and the location is the form's first line.
Other top-level forms are not subjects. A repeated definition keeps its own subject,
`PATH:NAME@LINE`, and a name defined once keeps `PATH:NAME`. Emacs Lisp checks run the `emacs` found on PATH, and only when the selection
contains Emacs Lisp files. The complexity reader reads the source without evaluating or instrumenting
it. An unreadable form fails the check and names the file and error.

Complexity is 1 plus decisions in the body after the argument list. The table below gives the
Emacs Lisp decision rules; nested functions and lambdas contribute to their enclosing subject.
Quoted data is skipped. Each family uses the listed forms and counting algorithm.

| Family | Forms | Decisions added |
|---|---|---|
| `branch` | `if`, `when`, `unless`, `while`, `dolist`, `dotimes`, `cl-dolist`, `cl-dotimes`, `cl-do`, `cl-do*`, `dolist-with-progress-reporter`, `ignore-errors`, `bound-and-true-p` | One per form. |
| `operands` | `and`, `or` | One per operand after the first. |
| `cond` | `cond` | One per clause, except a final `t`, `_` or `otherwise` clause. |
| `bindings` | `if-let`, `if-let*`, `when-let`, `when-let*`, `and-let*` | One per binding. |
| `handlers` | `condition-case`, `condition-case-unless-debug` | One per handler. |
| `case` | `pcase`, `pcase-exhaustive`, `cl-case`, `cl-ecase`, `cl-typecase` | One per clause, except a final `t`, `_` or `otherwise` clause; patterns are data and are not counted. |
| `loop` | `cl-loop` | One for the loop and one for each top-level conditional clause keyword: `when`, `if`, `unless`, `while`, `until`, `always`, `never`, `thereis`. |

Edebug entries are attributed to the first subject in the same physical file whose character span
contains the entry's position, including the start and excluding the end; symlinks and hard links
to the same file match, and entries outside every subject are ignored.
This includes lambda points in the enclosing subject. `points` is the sum of its entries' stop points,
and `hits` the sum reached. The adapter passes these counts to the
[shared CRAP scorer](#scoring). A subject with no stop points is `unmeasured` and fails with
`no Edebug stop point in this definition`.

Each finding's `measurement` contains `cc`, `points` and `hits`, and the
metric version is `elisp-edebug/1`.

## Bash

Add `[checks.<id>.bash]` and name a suite with a Python runner. Every selected file must be
instrumented by the required suite.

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
present, including scripts run under `sh` or `dash`, and the ledger row for Bash names it. Only
files with trace evidence are scored. A repeated function keeps its own subject,
`PATH:NAME@LINE`, and a name defined once keeps `PATH:NAME`. Within a traced file, a function whose statement lines never ran has
zero coverage.
The [shared CRAP scorer](#scoring) reports `cc`, `statements` and `executed`.
The metric version is `shell-xtrace/1`.

## Relation to `shape/complexity` and known limits

`crap` itself does not fold helpers across endpoints: a function split into parts that each meet the
CRAP limit (or are covered) passes the standing `crap` check. `shape/CPF` and `shape/GSPLIT` are
retired in favor of decision-counting `shape/RC` and `change`'s call-graph-free `shape/complexity`
rule, which rejects debt increases per function. Credit for falling excess cannot exceed
the number of removed decisions. See [shape](shape.md) for matching and growth rules.

Known trade-offs and limits: unrelated deletions can mask decision growth in the total;
the standing `crap` check accepts a split; decisions hidden in lookup tables or dynamic calls are
not counted as decisions; a split accepted in one change is ordinary code for the next (a pinned
base still sees it); deleting a needed check is not distinguished statically.
