# fails_first

Standard profile: required; threshold 0; judges test files; skips `code = false` files.

## Tests that fail on the base

    [checks.fails-first]
    adapter = "fails_first"
    enforcement = "enforced"
    preserving_subjects = ["refactor ("]

The test classes are the classes with `test = true` in `[classes.NAME]`; the policy must
declare at least one.

The standard profile requires this check for Python and Emacs Lisp. List it
in the relevant code classes and supply the judged base with `--diff-base REV`.
The check compares native IDs discovered by configured
`python -m unittest`, bundled `test_shards.py`, pytest (module or executable),
`python -m doctest FILE...`, and Emacs Lisp ERT suites. It judges new IDs and
existing IDs whose assertions changed. Discovery compares Python `assert`,
`assert*` method calls and `pytest.raises`/`pytest.warns`, and ERT `should`, `should-not` and
`should-error`, ignoring formatting whitespace. Doctest assertions also
include the input and expected output or exception of examples with those
expectations. A test whose definition changed but whose assertions stayed
the same is reported as `setup changed` and excluded from replay. Aggregate
shell summary counts are unmeasured. An unsupported Python test launcher
leaves the check unmeasured and reports the command and supported launcher kinds.

The optional `preserving_subjects` array lists Git commit-subject prefixes
that declare a behaviour-preserving change. The preserving rule applies
when every commit in the non-empty range `BASE..HEAD` starts with one of
those prefixes and the candidate has no uncommitted changes. The strict rule
applies to all other changes and when the array is absent or empty.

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
applies the candidate's entire test side. The test-flagged classes (`test = true`)
are the inventory classes that contain test sources, support files, suite runners,
and fixtures. Flag every class that supplies these files so each suite starts
with all of its candidate test dependencies. Replay copies files in the listed
classes and removes test-side files deleted by the candidate. Doctest replay
also runs earlier examples in the same doctest to preserve shared state.
When pytest-xdist is loaded, a replay runs its selected tests serially whatever the suite's
worker setting (`-n`, `--dist` or `--tx`): the check appends `-n 0`, so the verdict is the same
under `-n 0` and `-n N`.
To keep each test file loadable on the base, reach definitions that are new in
the change inside the tests that use them, so each test fails on the base by
itself.

Under the strict rule, a failure or error proves a new or altered test red.
A replay startup or load failure proves the tests it prevents red when the
same suite starts on the unmodified base. The report names each test proved red
this way and quotes the overlay error. If both attempts fail to start, the
check is unmeasured and reports both reasons. A passing test blocks the change.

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

For a strict change that deliberately documents existing behavior, add the Git trailer
`Characterization-Test: <test id>` to a commit in the judged change. Use its
exact native ID, for example `test_parser.ParserTests.test_empty` for unittest,
`tests/test_parser.py::test_empty` for pytest, or `tests/shell-tests.txt::2`
for the second example in a doctest text file. Use one trailer per exempt
test. The report names the test and the exempting commit. The check is
enforced and has no debt layer or baseline.
