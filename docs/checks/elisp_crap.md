# elisp_crap

Standard profile: required; threshold 6.

## Emacs Lisp CRAP

    [checks.legacy-crap]
    adapter = "elisp_crap"
    tier = 1
    enforcement = "enforced"
    requires = "legacy-tests"                  # an earlier tests check id with a lisp runner
    threshold = 6                              # optional; finite; this is the default
    reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
    baseline = "quality-gate-crap-legacy.toml" # optional; must name an existing file

`requires` must name an `tests` check with a Lisp runner declared earlier. Every file selected by this CRAP
check must belong to a class that also lists the required test check, so that it was instrumented.
An unknown, later or different-adapter reference, or a selected file without that instrumentation,
is a configuration error. If the required check did not pass, CRAP is `unsupported` with
`coverage unreliable: CHECK did not pass` and nothing is scored. The suite runs once; CRAP consumes
its recorded Edebug evidence.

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

An `elisp_crap` check may set one optional policy key, `decision_rules`, to a table of
symbol-name arrays. A supplied family **replaces** its default list; omitted families keep the
Emacs Lisp default. An empty array disables that family. The additional `loop_clauses` and
`catch_all` lists replace the default loop keywords above and the catch-all symbols
`["t", "_", "otherwise"]`, respectively. Catch-all exemption applies only to the final clause
of the `cond` and `case` families. An empty `catch_all` array counts every clause.

For example, this adds `my-branch` to the branching family while retaining its default forms:

```toml
[checks.legacy-crap.decision_rules]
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
[shared CRAP scorer](python_crap.md#python-crap). A subject with no stop points is `unmeasured` and fails with
`no Edebug stop point in this definition`.

Findings use `PATH:NAME` as `subject` and unrounded CRAP as `value` in the generic ratchet; the human
report rounds to one decimal. Each finding's `measurement` contains `cc`, `points` and `hits`, and the
metric version is `elisp-edebug/1`. The measured domain is the selected files, so resolved baseline
entries and `--prune` follow the same ratchet rules as Python CRAP.

## Policy

* `elisp_crap.requires` names an earlier `tests` check with a Lisp runner. Every file selected
  for CRAP must belong to a class that also lists that test check.
* `elisp_crap.decision_rules` is an optional table overriding the
  [Emacs Lisp default decision rules](#emacs-lisp-crap). Its only keys
  are `branch`, `operands`, `cond`, `bindings`, `handlers`, `case`, `loop`,
  `loop_clauses` and `catch_all`. Each value is an array of non-empty, printable
  symbol-name strings without whitespace. A supplied array replaces that list;
  omitted lists retain their defaults and empty arrays are allowed. The first
  seven keys select forms for the corresponding counting algorithms; a form
  must occur in only one of those families. `loop_clauses` selects top-level
  conditional loop keywords, and `catch_all` selects final clause heads exempt
  from `cond` and `case` clause counts (default `t`, `_`, `otherwise`). Entries
  must be unique within each array; auxiliary lists may overlap form families.
  Unknown keys, wrong types, invalid names and duplicate assignments are
  configuration errors naming the key and offending entry. For example,
  `decision_rules = { branch = ["if", "my-branch"] }` replaces the entire
  branching list with those two forms, retaining every other default list.
  Without this key, scores are unchanged.
