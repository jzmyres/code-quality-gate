# mutation

Standard profile: optional; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `mutation/SURVIVED` (python, lisp, bash); `mutation/NO-TEST` (python, lisp, bash); `mutation/OVER-BUDGET` (python, lisp, bash); `mutation/leftover` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

Each original, reference and mutant test run gets a private temporary directory. A passing run that leaves entries produces a blocking finding per entry, independently of which mutants survived.

## Mutation testing

The `mutation` adapter gets mutation sites and test runners from the language registry.
Python, Emacs Lisp, and Bash currently provide both. The check reports `not measured` when
a selected language has no mutation site reader. `python_mutation` is an unknown adapter.

    [checks.elisp-mutation]
    adapter = "mutation"
    scope = "changed"
    base = "HEAD"
    requires = "elisp-tests"

Use `requires` to name an earlier test check. Emacs Lisp uses the ERT suite and load paths
from the required `tests` check with a Lisp runner. Python and Bash accept the same required
checks: a command check with test summary patterns, a Python unittest suite, or an ERT suite.
The suite can establish that it reaches an Emacs Lisp or Bash function in a separate copy with a
function-entry probe. A function in either language no test reaches is a finding.

All three languages use the changed-definition selection shared with `shape`. The gate compares
definitions by path, qualified name and the language reader's structural representation. It
selects new and changed definitions, including definitions changed by deletion. It excludes
test files and unchanged definitions moved within a file. A function may produce zero mutants
without a finding. Each mutant replaces one source span in a fresh repository copy.

### Emacs Lisp operators

The batch Emacs reader locates operators and literals in the original source. It swaps
`<`/`<=`, `>`/`>=`, `=`/`/=` and `and`/`or`. It wraps `(eq ...)` in `not`
or removes `not` from `(not (eq ...))`. Other unary `not` calls are replaced by their operand.
The reader swaps `t` and `nil` in returned positions and increments integer literals.

### Shell operators

The pinned shfmt Bash parser supplies spans for test operators, conditional commands, negation
and exit calls. The adapter swaps `-eq`/`-ne`, `-lt`/`-le`, `=`/`!=`, and
`-z`/`-n` in tests, swaps `&&`/`||`, drops `!`, and swaps `exit 0`/`exit 1`.

## Python mutation

    [checks.mutation]
    adapter = "mutation"
    scope = "changed"                     # only changed
    base = "HEAD"                         # required; the diff base
    test_runner = "unittest"              # optional; use "pytest" for pytest tests
    mutant_seconds = 10                   # optional; one mutant's test run
    reasons.mutant_seconds = "allow up to 10 seconds for one mutant's tests"
    function_mutants = 3                  # optional; maximum per function
    reasons.function_mutants = "cap the example at 3 mutants per function"
    run_seconds = 300                     # optional; the whole check
    reasons.run_seconds = "cap the whole mutation check at five minutes"

Python compares definitions with `ast.dump`, including decorators. A changed function
with no matching tests receives a finding.

For each selected function, in source order, the adapter generates these mutants from a fixed
operator set:

* a comparison operator flipped to its complement: `==`/`!=`, `<`/`>=`, `>`/`<=`, `in`/`not in`,
  `is`/`is not`, in both directions;
* `and` and `or` swapped;
* a condition negated: an `if`, `while`, ternary or comprehension `if` test;
* a `return` value replaced by `None`, or `True` and `False` swapped for a boolean constant;
* one whole statement deleted, decorators included, replaced by `pass` when deleting it would
  leave an empty block;
* an integer constant `n` changed to `n + 1`, and a string constant changed to the empty string.
  A signed integer literal is one constant, so `-1` becomes `0`.

The operator label in a finding is the new spelling (`!=`, `>=`, `or`, `return False`, `n+1`,
`empty string`, ...), except that negation is `not` and deletion is `delete`. One table holds each
operator's complement and its display text. Python checks that each source splice parses as the
intended AST and compiles with `compile(source, PATH, "exec")`. Messages keep
the original line numbers and show the changed expression (`ast.unparse` of the changed node)
substituted into the original source line it came from. Lines are split only on `\n`, and the
target's span uses its UTF-8 byte offsets, so non-ASCII text, a form feed, or a Unicode line
separator inside a string before the target cannot shift the shown line. A deleted statement is
shown as `deleted: <first line of the statement's own source segment>`. At most
`function_mutants` mutants are generated per function: the first that many generated mutants
ordered by source position (line, then column), not counting a suppressed candidate.

The JSON report gives each suppressed candidate the outcome `not generated` and names the rule that
suppressed it.

* `unparsed source unchanged`: the edit leaves the syntax tree unchanged;
* `does not compile`: the mutated source fails `compile`, so the mutant is not counted as killed;
* `self-comparison`: both sides are the same plain name or the same constant, as in `x == x`;
* `constant statement`: a statement that is a bare constant, or a string that is not the first
  statement of a function body, cannot change behaviour and is not mutated;
* `only statement`: deleting it would remove the only non-docstring statement of a function body;
* `docstring`: the mutation would change the first statement's string;
* `return None`: the return is already `return None` or a bare `return`;
* `deletion removes a retained local binding` applies when deleting a statement in a module-level
  function or a method of a module-level class turns a remaining local read into a global lookup
  with no apparent fallback. The generator keeps the candidate eligible if the source indicates
  dynamic namespace access, another local binding remains, or a module or builtin binding can supply
  the value.

A surviving mutant is answered with a test or by fixing a generation rule here.

In discovery mode, the Python driver selects test files whose parsed source names the function
or imports the function's module in any form:
`import pkg.mod`, `import pkg.mod as m`, `from pkg import mod`, `from pkg.mod import name` and
`from pkg.mod import *` all select it. Module names are relative to `python_import_roots`.
Discovery uses the configured Python `tests` check to find tests. When no Python `tests` check
is configured, it considers every selected test-shaped Python file. A function no such file names is a finding with
`no test names it`: it has no tests, and mutation testing cannot show its tests can fail. Each
mutant is written to a copy of the repository in a temporary directory; the working tree is never
written. The mutant run, and the baseline run of the unmutated copy, get a fresh allowlisted
environment: the gate's executable search path as `PATH`, and `LANG`, `LC_ALL` and
`PYTHONDONTWRITEBYTECODE` set by the gate. Python mutation children receive the resolved tools
directory as an interpreter argument.
`PWD` points to the copied repository, and `HOME` and `TMPDIR` point to private directories
alongside it. Temporary test repositories can then use their own configuration discovery. Every `PATH` entry is resolved with `os.path.realpath` and written as
its absolute path, with an empty entry resolved as the gate's current directory; an entry inside
the source repository is replaced by the same relative path inside the copy. No other allowlisted
value is a path the gate does not set itself, and no
other variable is inherited, so no inherited path or relative traversal can reach the source
tree. An unmutated baseline is required for every changed function that has tests, including
functions without generated mutants. A baseline failure in this environment is a check error naming
the failing test. By default, the selected test files run against the original for each changed
function and against each mutant, using separate copies. The bounded runner starts
`unittest discover -s DIR -p FILE` in isolated Python, one file at a time.

Use `requires` to run a named Python unittest suite or test-producing command as a cohort.
The isolated interpreter for required suites and unittest discovery can import from the copy root and the configured
`python_import_roots` within that copy. Unittest cohorts must complete at least one unskipped
case. Skipped fixtures contribute zero cases. A required suite must also satisfy its configured
summary checks, with `skipped_pattern` optional. A run containing only skipped cases is reported
as `not measured` with the reason. A signal-terminated run is a check error naming the function,
the original or mutant run, and the signal.

Use `test_runner = "pytest"` to run ordinary pytest test functions and fixtures. Install pytest
in the same Python environment that runs the gate. This mode considers `test_*.py` and
`*_test.py` in the selected test inventory.
For each changed function, pytest can start with a smaller cohort of files or test functions.
Files with an explicit reference to the changed function rank first. Ties favor more distinct
changed symbols, then more distinct module members. The ranking qualifies references through
explicit absolute imports from the measured module. The highest-ranked files run together when
their score is positive and they form a strict subset.
It can prefer tests of a module's public entry points when they exercise a changed helper indirectly.
Direct calls through proven import bindings in unique top-level `test_` functions can narrow the
preferred cohort further using `file.py::test_name`. These selectors include all parameter IDs
for the selected functions. The full file selection runs when no smaller cohort qualifies and for
each mutant that passes the preferred tests. Within one pytest mutation measurement, original and
mutant runs use fresh copies from the same private snapshot of the repository. The measured
production and candidate test files used for selection must match that snapshot byte for byte.
Before running mutants for a module and an ordered cohort, pytest verifies a passing original in
its own copy. Later measurements of functions in that module can reuse the original evidence for
the identical cohort. Each child has the configured time limit, and the aggregate deadline covers
the snapshot, both cohorts and cleanup.

Pytest reads its configuration from the copy and starts Python's import path with the copied
`python_import_roots` in policy order, followed by the copy root when it is distinct.
Both runs must collect tests from the selected copied files, execute at least one
test, and import the measured module from the copy. The mutant must collect and execute the same
test IDs as the original. A failed assertion or explicit pytest failure in the test body kills a
mutant. A verified passing mutant survives. Empty collection, zero execution, collection or import
errors, fixture errors and per-mutant timeouts invalidate the check. Each mutant result reports
its decisive test cohort in `tests`. A suppressed mutant lists the selected original cohort.

Each run makes the check process a child subreaper (`prctl(PR_SET_CHILD_SUBREAPER)` on Linux). After
the mutant's process group is stopped, every remaining descendant the check adopted is stopped and
reaped, including a child a test started with `start_new_session=True`. A process record counts as
gone only when reading it raises `FileNotFoundError` or `ProcessLookupError`; any other failure to
read a record is a check error naming the pid and the failure. Where the subreaper is unavailable,
or the process table cannot be enumerated to confirm the adopted descendants stopped, the check is
an error naming why, never a pass or a completed run.
Runner tests check that a noisy timeout ends with SIGKILL and returns `execution == "budget"`.
That outcome establishes the absence of a cleanup error because cleanup failure takes precedence
over the timeout outcome. A separate test checks that the drain requests SIGKILL before `_reap`
and that the run reports a cleanup error when it cannot confirm the group's absence. The tests
also check that a permission failure reading a process record propagates from the reader.

`mutant_seconds` bounds one mutant's test run (default 10), `function_mutants` bounds the generated
mutants per function (default 20), and `run_seconds` bounds the whole check (default 300), covering
generation, copying, test runs and cleanup. The deadline is checked after every copy, run, cleanup
and temporary-directory removal, the last removal included, and each run gets the time remaining
after its copy. In unittest mode, a mutant that exceeds its run is `timed out` and counts as killed
only when the original tests passed within `mutant_seconds`. If the original tests fail or exceed
their own time, the check is an error. A check whose total time reaches `run_seconds` stops and
reports an `over budget` finding for each unfinished function. It records each generated mutant
that did not run as `not run (over budget)`. An invalid `base` is a check error.

A surviving mutant is one finding, value `1` against threshold `0`, with the exact message:

    mutation: FILE:LINE FUNCTION survives OPERATOR (CHANGED EXPRESSION IN ITS ORIGINAL LINE); tests run: FILES. Add a test that fails on this change, or fix the generation rule if the mutant cannot change behaviour.

The parenthetical substitutes the changed expression between the prefix of its first source line
and the suffix of its last. A deletion shows `deleted: ` followed by the statement's exact source
on its first line. For a single-line statement this ends at the statement boundary, excluding
any following statement or trailing comment. For a multi-line statement it extends to the end of
the first line. `FILE:LINE` is the original number of the first line.

For example, a weak test that only asserts the result is one of the possible strings:

    def classify(value):
        if value > 0:
            return "positive"
        return "other"

    class ClassifyTests(unittest.TestCase):
        def test_classify(self):
            self.assertIn(classify(1), ("positive", "other"))

reports the complement that takes the same branch for `1`:

    check: mutation: mutation: pkg/app.py:2 classify survives <= (if value <= 0:); tests run: tests/test_app.py. Add a test that fails on this change, or fix the generation rule if the mutant cannot change behaviour.: value 1 exceeds threshold 0 at pkg/app.py:1-3

The finding's `measurement` carries `subject` (`FILE:FUNCTION`), `file`, `function`, `operator`,
`line`, `mutated`, `outcome` and `tests`. The check's JSON `measurement` carries every mutant in
`mutants`, each with those fields plus `rule` (the suppressed rule, otherwise null), and the
`functions` count, the `test_files` considered and the `base` commit. Outcomes are `killed`,
`survived`, `timed out`, `not generated` and `not run (over budget)`. The metric version is
`mutation/1`.

## Policy

* `mutation` replaces the `python_mutation` identifier, which is an unknown adapter.
  It measures Python, Emacs Lisp, and shell through the language registry. It requires `base`. `scope`, when present, is
  `changed`; `mutant_seconds` (default 10), `function_mutants` (default 20) and
  `run_seconds` (default 300) are positive integers. Each mutant is a single source span
  replacement in a repository copy. `requires` names an earlier test-producing check.
  The gate's shipped policy contains no checks using this adapter. `make mutation` runs the
  gate's Python, Emacs Lisp, and shell mutation tests on demand.
  For Emacs Lisp this is an ERT suite from the Lisp runner. Bash uses a test-producing command or
  Python unittest or ERT suite and reports functions with neither a test reference nor observed reach.
  Python runs the same required suites as Bash with `requires`. Omit `requires` to use
  discovery. Discovery accepts `test_runner = "unittest"` (the default) or `test_runner = "pytest"`. A policy that sets both
  `requires` and `test_runner` is an error. Test homes and temporary directories are created
  alongside the copied tree so fixture repositories can discover their own configuration.
  Pytest mode requires verified collection and test execution in both copied trees.
  A strict subset ranked by explicit module and symbol use can run first. References to the exact
  changed function rank ahead of references to other symbols. When directly bound calls inside
  unique top-level `test_` functions support a smaller cohort, the preferred run can use
  `file.py::test_name` selectors. It verifies the copied files and function families and retains
  all their parameter IDs. A mutant that passes the preferred tests runs against the full file
  selection with its own verified original. Within a pytest mutation
  measurement, functions in the same module can reuse a passing original for the identical ordered
  cohort. Pytest originals and mutants run in fresh copies from the same snapshot. Source bytes used
  for selection must match the snapshot. `mutant_seconds`
  bounds each child invocation, and `run_seconds` includes both cohorts, copying and cleanup.
  Python flips comparisons and `and`/`or`, negates conditions, changes return values, deletes
  statements, increments integers and empties strings. A deletion that turns a retained local read
  into a global lookup with no apparent fallback is reported as `not generated` and leaves its slot
  available in the function's sample. This rule applies when the compiler scope of a module-level
  function or a method of a module-level class can be matched and the source gives no indication of
  dynamic namespace access. A deletion can still be measured when another local binding remains or
  a module or builtin binding can supply the value.
  Emacs Lisp swaps `<`/`<=`,
  `>`/`>=`, `=`/`/=`, `eq`/negated `eq`, and `and`/`or`, drops `not`, swaps
  returned `t`/`nil`, and increments integers. Shell swaps `-eq`/`-ne`, `-lt`/`-le`,
  `=`/`!=`, `-z`/`-n`, `&&`/`||` and `exit 0`/`exit 1`, and drops `!`.
