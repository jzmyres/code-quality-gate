# crap

Standard profile: required; threshold 6; skips test files; skips `code = false` files.

The standard profile requires an enforced CRAP check for each detected language with a driver.
Each check takes its files from the classes that list it and names exactly one language sub-table.

```toml
[checks.crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "tests"
threshold = 6
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
baseline = "quality-gate-crap.toml"

[checks.crap.python]
```

`requires` names an earlier `tests` check that can supply coverage for the named language.
An unknown, later or incompatible reference is a configuration error. If the suite fails, CRAP
reports `unsupported` with `coverage unreliable: CHECK did not pass`.
The finite `threshold` defaults to 6. An optional `baseline` names an existing file.

## Scoring

Python, Emacs Lisp and shell supply per-subject identities, source spans, complexity, measurable
points, points hit and reporting data. `quality_gate/crap.py` defines the score and builds findings.
Coverage is points hit divided by measurable points. When the measurement also carries `branches`
(branch exits in the span) and `covered_branches` (exits taken), coverage is the smaller of that
fraction and `covered_branches / branches`; a span without branches uses the statement fraction. CRAP is
`CC^2 * (1 - cov)^3 + CC`. A zero-point measurement produces no finding and reports its supplied
reason. Findings go through the generic ratchet with the identity as `subject` and the unrounded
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
`PATH:Qualified.name`, for example `quality_gate/policy.py:load_config` or
`quality_gate/files.py:Rule.matches`; two remaining functions with the same identity in one file fail
the check, naming both lines.

Executable code outside every function - module and class bodies - is one subject per file,
`PATH:<module>`. Its CC is the complexity of those statements and its coverage is their combined
coverage, so top-level control flow goes through the same ratchet as a function.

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
`check --json`. When the required `tests` check with a Python runner sets `coverage = "branch"`, each finding also
carries `branches` and `covered_branches`, summed from coverage's per-line branch statistics over the
span's statement lines, and CRAP uses the smaller of statement and branch coverage. The gate sets
coverage's `report:partial_branches` to an empty list, so `# pragma: no branch` marks nothing as
covered and branch scoring counts every branch. In line mode nothing changes. The check's
`measurement` carries `coverage_mode`.

The metric version follows the required suite's mode: `python-lines/1` for line and
`python-lines-branches/1` for branch, so a baseline recorded in one mode is refused in the other.
Loading the combined data refuses unusable evidence: data with no measured file (a missing, emptied or
vanished file loads as empty) fails the check with an error naming the combined data file, and so does
branch-mode data without arcs. A check that fails with partly scored functions still carries
`coverage_mode` in its `measurement`.

## Emacs Lisp

Add `[checks.<id>.lisp]` and name a suite with a Lisp runner. Every selected file's class
must also list the required suite so that the suite instruments it. CRAP consumes the Edebug
evidence recorded by that run.

Subjects are top-level `defun`, `defsubst`, `defmacro` and `cl-defun` forms in the selected files.
The subject is `PATH:NAME`, using Emacs `symbol-name`, and the location is the form's first line.
Other top-level forms are not subjects. Two definitions with the same identity in one file fail,
with both lines reported. Emacs Lisp checks run the `emacs` found on PATH, and only when the selection
contains Emacs Lisp files. The complexity reader reads the source without evaluating or instrumenting
it. An unreadable form fails the check and names the file and error.

Complexity is 1 plus decisions in the body after the argument list. The table below is the
Emacs Lisp default; nested functions and lambdas contribute to their enclosing subject.
Quoted data is skipped. Each family uses the listed forms and counting algorithm.

| Family | Default forms | Decisions added |
|---|---|---|
| `branch` | `if`, `when`, `unless`, `while`, `dolist`, `dotimes`, `cl-dolist`, `cl-dotimes`, `cl-do`, `cl-do*`, `dolist-with-progress-reporter`, `ignore-errors`, `bound-and-true-p` | One per form. |
| `operands` | `and`, `or` | One per operand after the first. |
| `cond` | `cond` | One per clause, except a final `t`, `_` or `otherwise` clause. |
| `bindings` | `if-let`, `if-let*`, `when-let`, `when-let*`, `and-let*` | One per binding. |
| `handlers` | `condition-case`, `condition-case-unless-debug` | One per handler. |
| `case` | `pcase`, `pcase-exhaustive`, `cl-case`, `cl-ecase`, `cl-typecase` | One per clause, except a final `t`, `_` or `otherwise` clause; patterns are data and are not counted. |
| `loop` | `cl-loop` | One for the loop and one for each top-level conditional clause keyword: `when`, `if`, `unless`, `while`, `until`, `always`, `never`, `thereis`. |

The Lisp sub-table accepts `decision_rules`, a table of
symbol-name arrays. A supplied family **replaces** its default list; omitted families keep the
Emacs Lisp default. An empty array disables that family. The additional `loop_clauses` and
`catch_all` lists replace the default loop keywords above and the catch-all symbols
`["t", "_", "otherwise"]`, respectively. Catch-all exemption applies only to the final clause
of the `cond` and `case` families. An empty `catch_all` array counts every clause.

For example, this adds `my-branch` to the branching family while retaining its default forms:

```toml
[checks.legacy-crap.lisp.decision_rules]
branch = ["if", "when", "unless", "while", "dolist", "dotimes", "cl-dolist", "cl-dotimes",
          "cl-do", "cl-do*", "dolist-with-progress-reporter", "ignore-errors", "bound-and-true-p",
          "my-branch"]
```

Only the nine documented family/list keys are accepted. Entries must be non-empty, printable
symbol names without whitespace, and unique within each list. A form may belong to only one
of the seven counting families; move it by replacing both affected lists. Loop keywords and
catch-all symbols may overlap form lists. Invalid rules are configuration errors naming the
policy key and offending entry. The helper receives these effective rules as data and never
evaluates symbol names. Omitting `decision_rules` preserves all existing default scores.

Edebug entries are attributed to the first subject in the same physical file whose character span
contains the entry's position, including the start and excluding the end; symlinks and hard links
to the same file match, and entries outside every subject are ignored.
This includes lambda points in the enclosing subject. `points` is the sum of its entries' stop points,
and `hits` the sum reached. The adapter passes these counts to the
[shared CRAP scorer](#scoring). A subject with no stop points is `unmeasured` and fails with
`no Edebug stop point in this definition`.

Each finding's `measurement` contains `cc`, `points` and `hits`, and the
metric version is `elisp-edebug/1`. The measured domain is the selected files, so resolved baseline
entries and `--prune` follow the same ratchet rules as Python CRAP.

## Bash

Add `[checks.<id>.bash]` and name a suite with a Python runner. Every selected file's class
must also list the required suite.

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
The [shared CRAP scorer](#scoring) reports `cc`, `statements` and `executed`.
The metric version is `shell-xtrace/1`.
