# shape

Standard profile: required; threshold 0; `max_chain` at most 6; `clone_min_tokens` at most 30; `clone_similarity` at most 0.95; skips test files; skips files the inventory does not decide are code.
Rules: `shape/CPF` (python, lisp, bash); `shape/PTW-SU` (python, lisp, bash); `shape/SCC` (python, lisp, bash); `shape/LTC` (python, lisp, bash); `shape/UNCALLED` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Function shape

    [checks.shape]
    adapter = "shape"
    scope = "changed"                     # changed or tree
    base = "HEAD"                         # required; the diff base
    crap_check = "crap"                   # required; the id of a CRAP check
    max_chain = 6                         # optional; this is the default
    reasons.max_chain = "not derived: no recorded origin; derivation is queue row GTD"
    clone_min_tokens = 30                 # optional; 20-49; this is the default
    reasons.clone_min_tokens = "not derived: no recorded origin; derivation is queue row GTD"
    clone_similarity = 0.95               # optional; 0.5-1.0; this is the default
    reasons.clone_similarity = "not derived: no recorded origin; derivation is queue row GTD"

The `shape` adapter replaces `python_shape`. It refuses a change that meets a CRAP threshold by
fragmenting a function or shattering a duplicate. The registered Python, Emacs Lisp and shell
readers supply facts to five shared structural rules. Every finding has value `1` against a
threshold of `0`.

* **CPF**, CRAP-payoff fragmentation and an untested single-use helper. A function present before
  and after in a changed file has complexity above the CRAP limit before and at most it after, and
  the commit adds a helper whose only call site is inside that function and which no test
  references. An added method, or an added function whose only call site is in another module, with
  exactly one production caller and no direct test also fails as a single-use helper. An added
  non-method function whose only call site is in its own file also fails when the caller's
  complexity plus the helper's complexity minus one is at most the CRAP limit, naming the caller,
  the helper, both complexities and the limit; the finding expects the helper to be inlined, or
  given a direct test because it has a meaningful independent contract, and never renamed or moved
  to another file to dodge it (a moved helper is still judged by the other-module case). A helper
  whose inlining would exceed the limit is not flagged. A function
  value reference outside the helper's definition can introduce a caller the gate cannot see, so
  CPF skips the helper. This includes Python callbacks passed as arguments and Emacs Lisp symbol
  occurrences such as `#'helper`, `'helper`, or a bare symbol in data. A direct callee occurrence
  counts once as a call. CPF counts direct calls from production files, and a direct test names
  the function. UNCALLED handles functions with zero production call sites. CPF takes its CRAP
  limit from the `threshold` of the check named by `crap_check`.
* **PTW-SU**, pass-through wrapper, single-use, untested. An added function's body, after an
  optional docstring, is exactly one call (or `return CALL`, with or without `await`) that forwards
  each of its own parameters exactly once and whose other values are constants, the callee is not
  its own parameter, and the function has exactly one outside call site, no outside function
  value reference, and no direct test. A method's
  leading `self` or `cls` is not a parameter.
* **SCC**, single-caller chain. Among the added functions, an edge `f -> g` exists when `g`'s only
  outside call site is inside `f` and `g` has no outside function value reference. A chain
  deeper than `max_chain` fails, naming every function in it. A
  chain head that branches reports only its deepest path, so each function appears in one finding.
* **LTC**, lower-threshold token clone. Two functions added by the same commit, both production and
  neither an ancestor of the other, whose bodies share a normalised token run of
  `clone_min_tokens` to 49 tokens at similarity at least `clone_similarity`. Tokenising the body
  excludes the docstring and the signature, normalises identifiers to `ID`, numbers to `N` and
  strings to `S`, and keeps keywords and operators; an f-string's data is not structure. The upper
  bound keeps the rule in the gap the 50-token clone check does not cover.
* **UNCALLED**, no outside use. An outside production call, a direct test, or a function value
  reference in production or test code counts as a use. A definition in a file
  [run as a program](#files-run-as-programs) is exempt. A Python name or attribute used as an
  argument (including a keyword argument), registry or mapping entry, assignment, or return value
  counts. In Emacs Lisp, any occurrence of the function's symbol outside its own definition
  counts, including quoted data, `pcase` patterns, and property lists. A production string literal
  can name a definition or its module, including from another language. For example,
  `getattr(obj, "handle")` references the method named `handle`. In changed scope, UNCALLED checks added
  definitions and surviving definitions that lost their last outside call or function value
  reference. A finding points to the current definition. Matching uses the callable's name, so an
  unrelated name with the same spelling can count as a use. Private functions that call only
  each other are not reported. Python data-model methods such as `__post_init__` and
  `__enter__`, and methods of classes with a base outside the repository, are protocol methods.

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

A file is a test for shape when its convention class is a test class, in any language, whether or not a
tests check is configured. The Python and ERT suites, and verification's not-run rule, use only the
test-flagged files of their own language.
Test files contribute no candidate definitions or production calls. Calls and test references are
matched by name within one language. The native readers track which definitions enclose each call,
including when a call and a definition share a line. They normalise body tokens using their own
syntax, preserving control forms and operators.

`scope = "changed"` compares definitions in selected changed files by their path, qualified name
and their reader's structural representation. Python shares this selection with `mutation`
and compares the `ast.dump` of the definition, with decorators included. This selects a deletion
inside a function and skips a moved unchanged definition. PTW-SU, SCC and LTC judge added functions
(a new qualified name). A relocated or rewritten call or value reference still counts for
UNCALLED when the current reader matches the function name.

`scope = "tree"` evaluates every function of the selected production files. CPF compares against
`base` in both scopes. Current call evidence includes inventoried files selected by policy and
sources recognised by suffix or shebang, including inventoried untracked sources. Historical call
evidence comes from regular Git blobs at changed or deleted paths, using the current policy and the
base blob's suffix or shebang.

A missing or invalid input is
a configuration error, never a skipped rule: unknown keys,
a `scope` other than `changed` or `tree`, a missing or non-existent `base`, `max_chain` below 1,
`clone_min_tokens` outside 20-49,
`clone_similarity` outside 0.5-1.0, and a `crap_check` naming no check or a check other than
a `crap` check are all rejected. A required source that cannot
be read, decoded or parsed raises an error naming the path. A path Git still quotes in the patch also raises an error.

The shapes the rules accept are deliberate. A single-use helper with a direct test passes CPF and
PTW-SU; a helper with two call sites passes them too. A same-file helper whose inlining would put
its caller over the CRAP limit also passes CPF. A refactor that moves decisions into a data
table adds no single-use helper, so CPF does not fire, but each table entry still needs a direct test
or UNCALLED refuses it. A tested decision function plus a thin effect adapter is accepted when the
adapter has a direct test or a second caller. That is the QF12 shape: its helpers are directly
tested, so CPF reports nothing.

Each finding's `subject` names the rule, the functions and the measured values, and the expected
limit. The human report adds the check id and the location:

    check: shape: CPF pkg/app.py:process CC 7 -> 2, helper pkg/app.py:_step (1 call site, no direct test; limit 6 CC; expected the helper to have a direct test or a second caller, or the function to stay unsplit): value 1 exceeds threshold 0 at pkg/app.py:1-5
    check: shape: CPF pkg/app.py:_step -> pkg/app.py:process (1 call site, no direct test; caller CC 3, helper CC 2, limit 6 CC; expected inline the helper, or give it a direct test because it has a meaningful independent contract; never rename it or move it to another file): value 1 exceeds threshold 0 at pkg/app.py:10-13
    check: shape: PTW-SU pkg/app.py:render_json -> json.dumps (forwards data, 2 constants, 1 call site, no direct test; limit 1 call site with no direct test; expected a direct test, a second caller, or no wrapper): value 1 exceeds threshold 0 at pkg/app.py:8-9
    check: shape: SCC chain depth 7: pkg/chain.py:run -> pkg/chain.py:_chain_1 -> pkg/chain.py:_chain_2 -> pkg/chain.py:_chain_3 -> pkg/chain.py:_chain_4 -> pkg/chain.py:_chain_5 -> pkg/chain.py:_chain_6 (limit 6; expected at most 6 consecutive single-caller functions): value 1 exceeds threshold 0 at pkg/chain.py:1-3
    check: shape: LTC pkg/app.py:chip_class <-> pkg/app.py:lane_class (34 normalised tokens, similarity 1.00; limit 30-49 tokens at similarity 0.95; expected no duplicated run below the clone detector's 50-token minimum): value 1 exceeds threshold 0 at pkg/app.py:1-4
    check: shape: UNCALLED pkg/app.py:_run_files (0 call sites, no value reference or direct test; expected a direct test, an outside call or value reference, or the decision kept as data in its one owner): value 1 exceeds threshold 0 at pkg/app.py:5-6

The `measurement` carries the measured values per rule: `rule`, `file`, `name`, `caller`, `helper`,
`caller_cc`, `helper_cc`, `call_sites`, `direct_test`, `callee`, `forwarded`, `constants`, `cc_before`, `cc_after`, `limit`,
`chain_depth`, `chain`, `longest`, `ratio` and `tokens`. The check reports
`{"functions": N, "added": M}` in its measurement, so a run shows how much it measured. The metric
version is `python-shape/1`.

This repository's own `quality-gate.toml` uses the adapter for Python in the `shape` check
and for Emacs Lisp and shell in the `native-shape` check, both with `scope = "tree"`, so both judge
every function with or without a diff base. The base defaults to the policy's `HEAD` for local
changes. The landing harness judges each change on its exact range with `make check DIFF_BASE=REV`,
with `REV` set to the main commit it lands on, before `main` moves.
With `scope = "changed"`, when the policy supplies the base and it resolves to HEAD
on a clean tree, the shape check reports that it was not measured and the gate rejects the run.
An empty diff from an explicit base passes and reports the judged commit with no changed definitions.
A caller can also pass `--diff-base` directly. A runner gates one item from
the item's base commit, and the pre-push hook of a repository without the landing harness supplies
the destination's advertised commit as the base. Push CI runs the full check on the whole pushed
tree without a diff base; both shape checks judge that tree, and `fails-first` reports that there is
no change to judge.
A gate run resolves the caller's base once before any adapter runs, and every
check that diffs uses that commit, so a branch that moves during the run cannot
make checks judge different changes. The flag must name a commit. An existing
tree or blob is a configuration error that names the flag and its value.

## Files run as programs

The shape check measures which files the repository runs as programs. No policy key
names them. A file is a program when one of these launches it:

* a process launch in Python or Emacs Lisp whose literal command names the file, or names its module
  after `-m`;
* a shell command that executes the file, or `runpy.run_path` or `runpy.run_module` with
  `run_name="__main__"`;
* a `command` check or a test suite the policy configures;
* a makefile, outside its comments;
* the `scripts`, `gui-scripts` or `entry-points` tables of the root `pyproject.toml`, by module.

A path is read relative to the launching file's folder and to the repository root. Importing,
sourcing or loading a file does not run it as a program, and neither does naming it in a comment or
in a tool's settings.

Proof boundary: every file a launched command names counts, so a file passed to another program as an
argument is treated as a program. A command that is computed, or that only a CI workflow, `setup.py`
or `setup.cfg` names, is not measured, so its file is judged like any other.

## Policy

* `shape` replaces the `python_shape` adapter identifier. It requires `base` and `crap_check`
  fields. `scope` is `changed` or `tree`. `crap_check` names a `crap` check of any language;
  its `threshold` is CPF's limit; `max_chain` is an integer of at least 1; `clone_min_tokens` is 20-49;
  `clone_similarity` is a finite number in [0.5, 1.0]. An unknown or invalid value is a
  configuration error, never a skipped rule.
  The registry provides Python facts through `ast`, Emacs Lisp facts through the batch Emacs
  reader and shell facts through pinned shfmt. Python test functions and Emacs Lisp
  `ert-deftest` bodies supply direct-test references, and shell functions take theirs from
  test-flagged shell files. The metric version is `python-shape/1`.
  UNCALLED accepts an outside production call, a direct test, or a function value reference
  in production or test code. A definition and references inside it supply no use
  evidence. Python value references include non-callee names or attributes in arguments,
  registry or mapping entries, assignments and return values. In Emacs Lisp, every occurrence
  of a function's symbol outside its own definition counts, including occurrences in quoted
  data, `pcase` patterns and property lists. Production string literals can reference
  definitions across Python, Emacs Lisp and shell. CPF skips a helper with a value reference outside its own
  definition because the reference can introduce another caller. A direct callee occurrence
  counts once as a call. PTW-SU and SCC use call-site counts.
  With `scope = "changed"`, a policy base that resolves to HEAD on a clean tree leaves
  the check unmeasured when the caller omits `--diff-base`.
  The result has `execution: "not_run"`, `outcome: "unsupported"`, `satisfied: false`,
  no `measurement` field, and the reason
  `no change from HEAD to judge on a clean tree; pass --diff-base`.
  The gate rejects the run. An explicit base with an
  empty diff passes and records the commit and zero changed definitions in the measurement.
