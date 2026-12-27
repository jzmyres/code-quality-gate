# shape

Standard profile: required; threshold 0; `max_chain` at most 6; `clone_min_tokens` at most 30; `clone_similarity` at most 0.95; skips test files; skips files the inventory does not decide are code.
Rules: `shape/GSPLIT` (python, lisp, bash); `shape/CPF` (python, lisp, bash); `shape/PTW-SU` (python, lisp, bash); `shape/SCC` (python, lisp, bash); `shape/RFB` (python, lisp, bash); `shape/RC` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Function shape

    [checks.shape]
    adapter = "shape"

The `shape` adapter refuses a change that meets a CRAP threshold by fragmenting a function or
shattering a duplicate. The registered Python, Emacs Lisp and shell
readers supply facts to four shared structural rules. Every finding has value `1` against a
threshold of `0`.

* **CPF**. Delete an unnecessary helper first. Inline it or move its work back beside
  the caller. Merge overlapping implementations. A test written solely for this threshold
  supplies no reason to keep the split.

  **CPF**, CRAP-payoff fragmentation and an untested single-use helper. Every production
  function with exactly one production call site, no direct test and no outside function value
  reference is an untested single-use helper. A method, or a function whose only call site is in
  another module, fails as one. A non-method function whose only call site is in its own file fails
  when the caller's complexity plus the helper's complexity minus one is at most the CRAP limit,
  naming the caller, the helper, both complexities and the limit; the finding expects the helper
  to be inlined, or given a direct test because it has a meaningful independent contract, and
  never renamed or moved to another file to dodge it (a moved helper is still judged by the
  other-module case). A helper whose inlining would exceed the limit is not flagged. This helper
  condition states a fact of the tree and judges the whole tree with or without a diff base: a
  helper already in the base is reported, and a change that removes its second caller or its
  direct test is rejected although it does not touch the helper.
  The CRAP-payoff condition compares a caller's complexity with the base: a function present before
  and after in a changed file has complexity above the CRAP limit before and at most it after, and
  the change adds a helper whose only call site is inside that function and which no test
  references. That condition keeps the change scope and reports only an added helper. A function
  value reference outside the helper's definition can introduce a caller the gate cannot see, so
  CPF skips the helper. This includes Python callbacks passed as arguments and Emacs Lisp symbol
  occurrences such as `#'helper`, `'helper`, or a bare symbol in data. A direct callee occurrence
  counts once as a call. CPF counts direct calls from production files, and a direct test names
  the function. The unused check reports functions with no live production consumer. CPF takes its
  CRAP limit from the gate's CRAP threshold. CPF and PTW-SU share the
  [unused definition](unused.md) rules for string references. A bare module path does
  not consume its definitions. Keep the caller's work together by deleting unnecessary
  helpers, inlining them or moving them back to the caller, and merging related code.
* **PTW-SU**, pass-through wrapper, single-use, untested. A function's body, after an
  optional docstring, is exactly one call (or `return CALL`, with or without `await`) that forwards
  each of its own parameters exactly once and whose other values are constants, the callee is not
  its own parameter, and the function has exactly one outside call site, no outside function
  value reference, and no direct test. A method's
  leading `self` or `cls` is not a parameter.
* **SCC**, single-caller chain. Among production functions, an edge `f -> g` exists when `g`'s only
  outside call site is inside `f` and `g` has no outside function value reference. A chain
  deeper than `max_chain` fails, naming every function in it. A
  chain head that branches reports only its deepest path, so each function appears in one finding.
* **RFB**, repeated function body. Two production functions, neither an ancestor of the other,
  whose bodies share a normalised token run of `clone_min_tokens` or more tokens at similarity at
  least `clone_similarity`. Tokenising the body excludes the docstring and the signature, normalises
  identifiers to `ID`, numbers to `N` and strings to `S`, and keeps keywords and operators; an
  f-string's data is not structure. The clone check compares text anywhere, while this rule compares
  the meaning of a function body.
* **GSPLIT**, extracted decisions. A new helper with one production caller counts when it
  contains a whole decision statement that disappeared from that caller. The comparison
  normalises names and literals and follows calls through new helpers across files. Multiple
  calls in the same function still have one caller. The caller and its extracted helpers must
  together have lower cyclomatic complexity than the caller had before the commit. The commit
  subject, a direct test and the CRAP limit do not affect this comparison.
  A full check starts at surviving helpers and traces their declarations through Git.
  An older split remains a finding while its total exceeds the original complexity and
  the helpers still have that one caller. Preflight judges only the change.
  The report names the commit, caller, helpers and totals. The `split_helpers` counts by
  language include single-caller helpers that pass both CPF and GSPLIT.
* **RC**, refactor total complexity. Each commit in the judged `BASE..HEAD` range whose subject
  starts with the gate constant `refactor (` is judged against its own first parent. The total holds
  the complexity of every production function, including the functions of programs held in strings
  of production files, and may not rise from the parent to the commit.
  A new function counts its own base one, so splitting one function into two raises the total by at
  least one. The finding names the commit, both totals, and every production function that was added
  or rose. No tolerance, baseline or policy key exists: the bound is the parent's own total. A
  commit with any other subject is not judged. Uncommitted working-tree changes have no commit
  subject and are not judged; the check reports that and keeps judging the commits of the range.
  Complexity is read through the same `shape_facts` driver as the other shape rules, which is the
  reader behind the CRAP checks, and commits are read through the same Git tree reader as the base
  comparison. A program that becomes real code is judged by the total alone, edited or not, and code
  moved into a string of a production file still counts. Programs are what
  `embedded_programs.measure_programs` recognizes. Code that moves between production files or
  between production and tests is counted on both sides when the former place can be read; a program
  in a string of a test file is test code; code moved from a place the gate cannot read is new code.
  A program whose host or text cannot be read, or whose language has no shape reader, is reported as
  `not measured` by its host path, as a production file is. A production file whose complexity
  cannot be measured in either tree is reported as `not measured` and is never counted as zero. The
  rule needs no policy entry and every language with a shape complexity reader has `flag` and `pass`
  fixtures.
Each language supplies function spans, complexity, calls, bodies and direct-test references.

* Python uses `ast` and the Python CRAP complexity counter. In a selected test file, a direct
  test reference is a name or attribute in a `test*` function or a method in a `Test*`, `*Test`
  or `*Tests` class.
* Emacs Lisp uses the batch Emacs reader for `defun`, `cl-defun` and `defmacro` and the Elisp CRAP
  decision counter. The reader tracks symbol occurrences through data and evaluated forms.
  A symbol named by the body of an `ert-deftest` is a direct test reference.
  Calls inside `ert-deftest` are excluded from production call counts. A wrapper consists of one call after
  an optional docstring, forwards each parameter once, and may pass constants as well.
* Shell uses the pinned shfmt Bash parser for function declarations, calls, and token runs.
  Complexity counts branches, loops, conditional command operators and non-default case arms.
  A one-command wrapper can forward `"$@"` or consecutive quoted positional parameters.
  Shell direct-test references come from test-flagged shell files (Bash has no suite runner).
  A literal argument alone adds no call or direct test. A `trap` handler with a signal is a
  callback, and a test file's `run` command names the function it tests.

A file is a test for shape when its convention class is a test class, in any language, whether or not a
tests check is configured. The Python and ERT suites, and verification's not-run rule, use only the
test-flagged files of their own language.
Test files contribute no candidate definitions or production calls. Calls and test references are
matched by name within one language. The native readers track which definitions enclose each call,
including when a call and a definition share a line. They normalise body tokens using their own
syntax, preserving control forms and operators.

PTW-SU, SCC, RFB and CPF's untested single-use helper condition judge all functions in the
selected production files, with or without a diff base. RC judges each refactor
commit of the range against its first parent along the commit graph, reading each refactor commit's
touched files from both its parent and its tree; intervening non-refactor commits on paths leading to
a refactor commit are stepped back once per touched file to recover the parent totals. CPF's
CRAP-payoff condition compares a caller's complexity with the base commit and checks an added helper
in a new file or whose first line or signature line the diff adds. Those base comparisons declare
what they compare where the rules are registered; a rule whose verdict is a fact of the tree
declares none. Current call and value references are matched by function name. Current call evidence includes inventoried files selected by the check and sources recognised by
suffix or shebang, including inventoried untracked sources. CPF reads previous complexity from
regular Git blobs at changed paths in the selected tree, using the base blob's suffix or shebang.
Policy `scope` and `base` keys are unknown keys and are refused.

A missing or invalid input is a configuration error, never a skipped rule: unknown keys and a bound
set by the policy are rejected. A required source that cannot be read, decoded or parsed raises an
error naming the path. A path Git still quotes in the patch also raises an error.

In `check --preflight`, `shape` is an affected check and the result lists it in
`preflight.changed_only`. It judges only what the change can alter: definitions the change replaces,
helpers whose call or value references or direct tests the change adds or removes, and chains or
reused pairs those definitions belong to. An unrelated finding already in the tree stays out of the
preflight. The shape check widens to the whole tree and records the reason in `preflight.widened`
when the changed paths include the policy file, tool lock, gate source or gate checkout.

The shapes the rules accept are deliberate. A single-use helper with a direct test passes CPF and
PTW-SU; a helper with two call sites passes them too. A same-file helper whose inlining would put
its caller over the CRAP limit also passes CPF. A refactor that moves decisions into a data
table adds no single-use helper, so CPF does not fire, but each table entry still needs a direct test
or the unused check refuses it. A tested decision function plus a thin effect adapter is accepted when the
adapter has a direct test or a second caller. Its helpers are directly tested, so CPF reports
nothing.

Each finding's `subject` names the rule, the functions and the measured values, and the expected
limit. The human report adds the check id and the location:

    check: shape: CPF pkg/app.py:process CC 7 -> 2, helper pkg/app.py:_step (1 call site, no direct test; limit 6 CC; expected the helper to have a direct test or a second caller, or the function to stay unsplit): value 1 exceeds threshold 0 at pkg/app.py:1-5
    check: shape: CPF pkg/app.py:_step -> pkg/app.py:process (1 call site, no direct test; caller CC 3, helper CC 2, limit 6 CC; expected inline the helper, or give it a direct test because it has a meaningful independent contract; never rename it or move it to another file): value 1 exceeds threshold 0 at pkg/app.py:10-13
    check: shape: PTW-SU pkg/app.py:render_json -> json.dumps (forwards data, 2 constants, 1 call site, no direct test; limit 1 call site with no direct test; expected a direct test, a second caller, or no wrapper): value 1 exceeds threshold 0 at pkg/app.py:8-9
    check: shape: SCC chain depth 7: pkg/chain.py:run -> pkg/chain.py:_chain_1 -> pkg/chain.py:_chain_2 -> pkg/chain.py:_chain_3 -> pkg/chain.py:_chain_4 -> pkg/chain.py:_chain_5 -> pkg/chain.py:_chain_6 (limit 6; expected at most 6 consecutive single-caller functions): value 1 exceeds threshold 0 at pkg/chain.py:1-3
    check: shape: RFB pkg/app.py:chip_class <-> pkg/app.py:lane_class (34 normalised tokens, similarity 1.00; limit at least 30 tokens at similarity 0.95; expected no repeated function body): value 1 exceeds threshold 0 at pkg/app.py:1-4
    check: shape: RC commit 0123456789abcdef parent fedcba9876543210 (refactor (split step)): total complexity 6 -> 7 exceeds parent total 6; added or risen: added pkg/app.py:_step CC 2; expected remove duplication, turn branches into data, or delete code, never relabel the commit as a behaviour change: value 1 exceeds threshold 0 at pkg/app.py:10-13

The `measurement` carries the measured values per rule: `rule`, `file`, `name`, `caller`, `helper`,
`caller_cc`, `helper_cc`, `call_sites`, `direct_test`, `callee`, `forwarded`, `constants`, `cc_before`, `cc_after`, `limit`,
`chain_depth`, `chain`, `longest`, `ratio`, `tokens`, `commit`, `parent`, `subject`, `total_before`,
`total_after`, `delta` and `functions`. The check reports `{"functions": N, "added": M}` in its
measurement, so a run shows how much it measured, plus `refactor_commits` rows when the range holds
refactor commits and `refactor_unmeasured` when a production file could not be measured. A dirty
working tree also adds `working_tree` stating that it has no commit subject and is not judged. The
metric version is `python-shape/1`.

The standard's one `shape` check reads Python, Emacs Lisp and shell and judges every function of
the selected production files with or without a diff base. The [shared base](change.md) applies to both CPF and RC.
An unresolved comparison requires `--diff-base REV`. When the judged range has no refactor commit, RC adds one log query and no source
read; only files touched by a refactor commit are read from both its parent and its tree, while
intervening non-refactor commits along the path to a refactor commit read only their parent blobs.
A gate run resolves the caller's base once before any adapter runs, and every
check that diffs uses that commit, so a branch that moves during the run cannot
make checks judge different changes. The flag must name a commit. An existing
tree or blob is a configuration error that names the flag and its value.

## Policy

* `shape` is the adapter identifier. A policy that names `scope` or `base`
  is refused as an unknown key, and the bounds are the gate's own.
  The registry provides Python facts through `ast`, Emacs Lisp facts through the batch Emacs
  reader and shell facts through pinned shfmt. Python test functions and Emacs Lisp
  `ert-deftest` bodies supply direct-test references, and shell functions take theirs from
  test-flagged shell files. The metric version is `python-shape/1`.
  CPF skips a helper with a value reference outside its own definition because the reference
  can introduce another caller. A direct callee occurrence counts once as a call. PTW-SU and
  SCC use call-site counts. [Unused definitions](unused.md) states the use evidence shared
  with the unused check.

A history comparison can read two full revisions. The reader has two standard check
budgets for that work. Both measurements remain necessary to judge a preserving commit.
