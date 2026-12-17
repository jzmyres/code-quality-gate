# speculative_generality

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `speculative_generality/constant_argument` (python, lisp); `speculative_generality/unused_default` (python, lisp); `speculative_generality/unchanged_defcustom` (python, lisp); `speculative_generality/single_entry_dispatch` (python, lisp); `speculative_generality/single_implementation` (python, lisp).
Each finding carries its catalog rule id in the `rule` field.

## Speculative generality

Add `speculative_generality` to the classes whose source it should measure.
The check allows zero findings. Each finding locates the definition at its
source line and reports the path, line, definition, and kind in its measurement.
A parameter finding also names the parameter.

| Kind | Finding |
| --- | --- |
| `constant_argument` | At least two resolved Python or Emacs Lisp calls explicitly pass the same literal for a parameter; a single call is not a finding |
| `unused_default` | Every resolved call omits an optional or keyword parameter with a default |
| `unchanged_defcustom` | No measured Emacs Lisp source or listed settings file gives a `defcustom` a value different from its default |
| `single_entry_dispatch` | A Python dict or Emacs Lisp alist or plist literal used for lookup has one entry |
| `single_implementation` | A measured Python Protocol, ABC, or base class or an Emacs Lisp generic or base class has one measured implementation or subclass |

Argument measurements need a resolved call. A function referenced as a value is
exempt from `constant_argument` and `unused_default` in Python and Emacs Lisp,
even when other callers invoke it directly. In Emacs Lisp this includes `#'name`,
`'name`, and other symbol occurrences outside the function's own definition,
such as names in quoted data or a `pcase` pattern. Direct-call-only functions
are measured as usual. Unpacked Python calls and computed Emacs Lisp calls
mark affected definitions as `not_measured`.
A Python function defined in the class scope of a Protocol class, one that
derives from `Protocol` imported from `typing` or `typing_extensions`, is
exempt from `constant_argument` and `unused_default`: its parameters are fixed by
the structural type it describes, so narrowing them would break conformance with
the real implementation. A function nested in such a method is still measured,
and the same method in any other class is measured as usual.
Bash has no reader: a policy whose selection contains shell files is refused when it loads until
the check's `classes` key leaves them out.
Use `public_entry_points` for externally callable definitions and
`settings_files` for additional Emacs Lisp settings. Reader failures give
the check an `error` outcome with the reader's message. See the
[policy schema](#speculative-generality-policy).

## Speculative generality policy

The `speculative_generality` adapter belongs to the `shape` layer and
measures the code and test-flagged files its adapter judges. Its metric version is
`speculative-generality/1` and its fixed maximum threshold is zero.

```toml
[checks.speculative_generality]
adapter = "speculative_generality"
public_entry_points = ["pkg/cli.py:main", "lisp/tool.el:tool-run"]
settings_files = ["lisp/site-settings.el"]
```

Each `public_entry_points` entry is recorded as an excluded allowance row in the ledger with
its policy key and stable id; `inventory` lists the same id. The `public_entry_points` and
`settings_files` keys are optional.
Each `public_entry_points` entry uses an exact repository-relative path and
a definition name. Use dotted names for Python methods and nested
definitions. Listed subjects appear in `measurement.not_measured` with
their path, line, definition, and reason. Each `settings_files` entry is an
exact repository-relative path to Emacs Lisp read as data. Files listed
only there contribute customization writes. Python uses the AST and configured
[import roots](../SCHEMA.md#python-import-roots). Python implementation counts use
declared bases and protocol implementations evidenced by annotated
assignments. Emacs Lisp uses the positioned batch
reader. Bash records the path and its measurement status.

Python and Emacs Lisp functions referenced as values are exempt from `constant_argument`
and `unused_default`, even when they also have direct callers. Emacs Lisp recognizes
`#'name`, `'name`, and other symbol occurrences outside the function's own definition as
value references when the occurrence is outside a direct call's callee position. Functions
used only in direct calls are measured as usual.

See the [source guide](#speculative-generality) for finding
kinds. The report lists individual occurrences in `measurement.findings`
and groups matching occurrences by file, definition name, kind, and subject
in `findings`.
Unmeasured subjects do not contribute to the threshold.
