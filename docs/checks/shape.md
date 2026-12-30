# shape

Standard profile: required; threshold 0; `max_chain` at most 6; `clone_min_tokens` at most 30; `clone_similarity` at most 0.95; skips test files; skips files the inventory does not decide are code.
Rules: `shape/PTW-SU` (python, lisp, bash); `shape/SCC` (python, lisp, bash); `shape/RFB` (python, lisp, bash); `shape/RC` (python, lisp, bash); `shape/complexity` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Function shape

    [checks.shape]
    adapter = "shape"

The `shape` adapter flags unnecessary structural indirection and repeated function bodies, judges
refactor decision totals, and supplies the call-graph-free decision and excess totals used by
`change`. The registered Python, Emacs Lisp and shell readers supply facts to the shared rules.
Every structural finding has value `1` against a threshold of `0`.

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
* **RC**, refactor decision complexity. Each commit in the judged `BASE..HEAD` range whose subject
  starts with the gate constant `refactor (` is judged against its own first parent. The total holds
  the decisions (`sum(CC - 1)`) of every production function, including the functions of programs
  held in strings of production files, and may not rise from the parent to the commit.
  A helper's entry point costs zero decisions, so splitting one function into two without adding
  branches keeps the total unchanged. The finding names the commit, both totals, and every
  production function that was added or rose. No tolerance, baseline or policy key exists: the
  bound is the parent's own total. A commit with any other subject is not judged. Uncommitted
  working-tree changes have no commit subject and are not judged; the check reports that and keeps
  judging the commits of the range.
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
* **complexity**, call-graph-free decision and excess comparison (`change` comparison, unit `excess`).
  When a definition crosses between tests and production, credit the outermost
  definition that crosses on the test side. A local helper moving alone receives its
  own credit. Moving its enclosing function with it counts the helper once.
  * Every production function has debt `max(0, CC - 6)`. On every label, a function may
    keep or lower its debt. A new function must have zero debt, including helpers created
    by splitting or functions created by inlining. Match by path and qualified name first.
    Pair remaining indebted functions once by language, normalized body tokens and CC.
    This accepts moves and renames. A simultaneous rewrite can lose the match, and
    unrelated bodies with the same normalized tokens and CC can match.
    Within a file and qualified name, both comparisons reserve unchanged bodies before
    pairing the remaining definitions in order. This preserves debt across repeated
    registrations and line shifts in embedded programs. Editing several registrations
    while reordering them can still pair the wrong bodies. A shifted embedded program
    whose indebted body also changes can lose its match.
  * Let `E` be total debt and `D = sum(CC - 1)` across production functions. Nested
    Python decisions already included in the enclosing function count once in D.
    Each function still has its own debt limit. Recognized embedded programs participate.
    Credit is the smaller of the positive drops in E and D. Report any remaining drop
    in E as `moved by splitting`. A pure extraction earns zero credit.
  * [fails_first](fails_first.md) requires evidence for rising D. RC also forbids
    rising D on refactor commits, even with a red test.
  A deletion elsewhere can hide net decision growth or increase credit for an unrelated
  split. Table lookups and dynamic dispatch can hide decisions. A red test can cover
  unrelated behaviour. The comparison cannot establish whether a deleted check was necessary.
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

PTW-SU, SCC and RFB judge all functions in the selected production files, with or without a diff
base. RC judges each refactor commit of the range against its first parent along the commit graph,
reading each refactor commit's touched files from both its parent and its tree; intervening
non-refactor commits on paths leading to a refactor commit are stepped back once per touched file to
recover the parent totals. `complexity` is compared by `change` from the two endpoints' total
decisions `D` and excess `E`. Those base comparisons declare what they compare where the rules are
registered; a rule whose verdict is a fact of the tree declares none. Current call and value
references are matched by function name. Current call evidence includes inventoried files selected
by the check and sources recognised by suffix or shebang, including inventoried untracked sources.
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

The shapes the rules accept are deliberate. A single-use pass-through wrapper with a direct test
passes PTW-SU; a helper with two call sites passes PTW-SU and does not extend an SCC chain. Pure
splitting, renaming, moving, extracting and inlining leave `D` unchanged in `change`. A refactor
that moves decisions into a data table adds no branches to `D`.

Each finding's `subject` names the rule, the functions and the measured values, and the expected
limit. The human report adds the check id and the location:

    check: shape: PTW-SU pkg/app.py:render_json -> json.dumps (forwards data, 2 constants, 1 call site, no direct test; limit 1 call site with no direct test; expected a direct test, a second caller, or no wrapper): value 1 exceeds threshold 0 at pkg/app.py:8-9
    check: shape: SCC chain depth 7: pkg/chain.py:run -> pkg/chain.py:_chain_1 -> pkg/chain.py:_chain_2 -> pkg/chain.py:_chain_3 -> pkg/chain.py:_chain_4 -> pkg/chain.py:_chain_5 -> pkg/chain.py:_chain_6 (limit 6; expected at most 6 consecutive single-caller functions): value 1 exceeds threshold 0 at pkg/chain.py:1-3
    check: shape: RFB pkg/app.py:chip_class <-> pkg/app.py:lane_class (34 normalised tokens, similarity 1.00; limit at least 30 tokens at similarity 0.95; expected no repeated function body): value 1 exceeds threshold 0 at pkg/app.py:1-4
    check: shape: RC commit 0123456789abcdef parent fedcba9876543210 (refactor (add branch)): total complexity 5 -> 6 exceeds parent total 5; added or risen: rose pkg/app.py:target CC 6 -> 7; expected remove duplication, turn branches into data, or delete code, never relabel the commit as a behaviour change: value 1 exceeds threshold 0 at pkg/app.py:1-9

The `measurement` carries the measured values per rule: `rule`, `file`, `name`, `call_sites`,
`direct_test`, `callee`, `forwarded`, `constants`, `limit`, `chain_depth`, `chain`, `longest`,
`ratio`, `tokens`, `commit`, `parent`, `subject`, `total_before`, `total_after`, `delta` and
`functions`. The check reports `{"functions": N, "added": M}` in its measurement, so a run shows
how much it measured, plus `refactor_commits` rows when the range holds refactor commits and
`refactor_unmeasured` when a production file could not be measured. A dirty working tree also adds
`working_tree` stating that it has no commit subject and is not judged. The metric version is
`python-shape/1`.

The standard's one `shape` check reads Python, Emacs Lisp and shell and judges every function of
the selected production files with or without a diff base. The [shared base](change.md) applies to
`RC` and `complexity`.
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
  PTW-SU and SCC skip a helper with a value reference outside its own definition because the
  reference can introduce another caller. A direct callee occurrence counts once as a call.
  [Unused definitions](unused.md) states the use evidence shared with the unused check.

A history comparison can read two full revisions. The reader has two standard check
budgets for that work. Both measurements remain necessary to judge a preserving commit.
