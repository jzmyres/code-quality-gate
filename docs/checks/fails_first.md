# fails_first

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `fails_first/passed_on_base` (python, lisp); `fails_first/hidden_behaviour_change` (python, lisp); `fails_first/not_runnable_on_base` (python, lisp); `fails_first/setup_changed` (python, lisp); `fails_first/exempted` (python, lisp); `fails_first/unproven_growth` (python, lisp); `fails_first/leftover` (python, lisp).
Rule `fails_first/unproven_growth` (python, lisp) compares production decisions (sum of CC minus one per function)
with the [shared base](change.md) for every subject line. An increase requires a new
or altered test proved red there. Branchless helpers add zero decisions.
The comparison reads replay results for the same base under any check identifier.
If replay did not run or no native runner can supply proof, the comparison reports
the missing evidence and refuses growth. This applies to every measured language.
One red test can justify unrelated growth. The gate has no evidence tying an
assertion to each new branch. [Function debt and RC](shape.md) apply independently.
Delete needless code first, inline it or move it
back beside the caller, then merge related code. Preserving ranges retain their stricter rules.

Each finding carries its catalog rule id in the `rule` field.

A passing overlay replay that leaves entries in its private temporary directory produces a blocking finding per entry, including for a preserving change.

## Tests that fail on the base

    [checks.fails-first]
    adapter = "fails_first"

In the first stage and in `check --preflight`, fails-first consumes the tests the change can
affect and judges only the changed files and selected tests. A first-stage failure ends the run
before the remaining tests.

The test classes are the convention table's test classes (see [inventory](inventory.md)); the
policy does not declare them.

The standard profile requires this check for Python and Emacs Lisp. Use the [shared base](change.md) or supply `--diff-base REV`.
The check compares native IDs discovered by configured
`python -m unittest`, bundled `test_shards.py`, pytest (module or executable),
`python -m doctest FILE...`, and Emacs Lisp ERT suites. It judges new IDs and
existing IDs whose assertions changed. Discovery compares Python `assert`,
`self.assert*` and `pytest.raises`, and ERT `should`, `should-not` and
`should-error`, ignoring formatting whitespace. Doctest assertions also
include the example's input, expected output or exception, and option
overrides. A doctest example is named by its file, source text and a digest of
its source and expected output, so inserting, deleting or moving neighbours
does not change its ID; identical examples in one file differ by an ordinal
suffix. A changed doctest source or expected output gets a new ID and is judged
on the base as a new test. A test whose definition changed but whose assertions
stayed the same is reported as `setup changed` and excluded from replay. An ID
present only in the candidate and an ID present only in the base match when
their function name is the same and each has no other candidate-only or
base-only ID with that function name: after the first `::`, the final `::`
component before any `[` with the `[...]` suffix kept, or the final component
after `.` when the ID has no `::`. A unique match whose assertions are
the same is reported as `setup changed` from the base ID and file to the
candidate ID and file, and excluded from replay. A unique match whose
assertions differ is an altered test. When more than one test fits, each
candidate-only ID is a new test and a base-only ID with no match follows
removal. Aggregate
shell summary counts are unmeasured. An unsupported Python test launcher
leaves the check unmeasured and reports the command and supported launcher kinds.

The preserving rule applies when every commit in the non-empty range
`BASE..HEAD` has a subject starting with the gate-owned prefix `refactor (` and the
candidate has no uncommitted changes. The strict rule applies to all other changes. The
prefix is a gate constant; a policy that sets `preserving_subjects` is refused, naming the key.

For a strict change, when all classified changes from the diff base belong
to the test side, fails-first counts new and altered tests by discovery and
passes with `test-only change: no production file changed, nothing to prove red`.
Unclassified paths, such as documentation outside the inventory classes, count
as neither side. A change in any other class requires replay. A preserving
change replays new and altered tests even when only the test side changed.

For each check id shared by the candidate and the base, fails-first discovers tests on the
base tree using the candidate's runner and suite settings, regardless of the base adapter.
If a configured suite file, load directory, or test discovery root is absent on the base,
the check has no base tests.

Replay starts from a temporary checkout of the base's production code and
applies the candidate's entire test side. The convention table's test classes
contain the test sources, support files, suite runners, and fixtures; replay copies
their candidate files and removes test-side files deleted by the candidate. Doctest replay
also runs earlier examples in the same doctest to preserve shared state.
When pytest-xdist is loaded, a replay runs its selected tests serially whatever the suite's
worker setting (`-n`, `--dist` or `--tx`): the check appends `-n 0`, so the verdict is the same
under `-n 0` and `-n N`.
Under the strict rule, replay first adds a stub for each definition that the
changed production sources define only in the candidate. The stub is appended
to the same file in the base checkout, which is created if the base lacks it.
A Python stub binds the name in its module or class scope to a callable that
raises `NotImplementedError("not implemented")`. An Emacs Lisp stub is
`(defun NAME (&rest _) (error "not implemented"))`, printed by the Emacs Lisp
reader for each `defun`, `cl-defun` or `defmacro` and installed only when the
name is not already a function. New variables get no stub. Each new or altered
test therefore runs against stubs of the new names. Structure it so it fails
there by assertion; a test that only fails to load, import, find or call a new
definition does not prove the change.

Under the strict rule, a new or altered test is proved red only when its
replay fails by assertion. A missing definition, failed import, other error,
skip, or replay startup or load failure does not prove a test red and leaves
the check unmeasured; the reason retains the actual startup or failure
detail. If both attempts fail to start, the check is unmeasured and reports
both reasons. A passing test blocks the change.

Under the preserving rule, a test may pass on the base. An assertion failure
blocks the change and names the test as a hidden behaviour change in the
preserving commit range. A Python import, attribute or name error, or an ERT
`void-function` or `void-variable` condition, is reported as `not runnable on
the base` and allowed when it is the only reason the test could not run and the
changed production sources define the missing name only in the candidate.
A Python attribute error also needs a matching class or module scope. An
attribute error for a name defined on both sides, or on a different receiver
than the candidate defines it for, blocks as a hidden behaviour change. Other
unavailable results and a missing or unusable base leave the check unmeasured.

A preserving commit range must also keep the public interface. The check reads the names that
each changed code file outside the test side defines at module or class level, on the base and in
the candidate, with the reader [module depth](#module-depth) uses, and keeps those the language
does not mark private. Each added or removed public name blocks the change and is reported with
its file, so a rename gives two findings. Label such a change as a behaviour change. An Emacs Lisp
name is global, so moving it to another file keeps it; a Python name belongs to its file. A name
counts once in each namespace it binds, so an Emacs Lisp function added under the name of a
variable is an added name. A changed code file in a language with no such reader or no public-name rule, such as Bash, leaves
the check not measured.

For a strict change that deliberately documents existing behavior, add the Git trailer
`Characterization-Test: <test id>` to a commit in the judged change. Use its
exact native ID, for example `test_parser.ParserTests.test_empty` for unittest,
`tests/test_parser.py::test_empty` for pytest, or the content-derived ID
naming the `answer` example in `tests/shell-tests.txt`. Use one trailer per
exempt test. The report names the test and the exempting commit. The check
has no layer.
