# api_shape

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `api_shape/cross-file-private` (python, lisp); `api_shape/foreign-exception` (python, lisp); `api_shape/placeholder-docstring` (python, lisp); `api_shape/unused-public` (python, lisp).
Each finding carries its catalog rule id in the `rule` field.

## API shape

    [api_shape]
    error_root = "quality_gate.policy.GateError"

    [checks.api-shape]
    adapter = "api_shape"

`api_shape` is an interface-layer static check with a zero threshold. The
standard profile requires it for Python and Emacs Lisp.

* Production files must use other files' public symbols. Python underscore-prefixed names and Lisp
  `stem--name` symbols are private to the defining file. Tests can reach private symbols in code
  they exercise.
* A Python function or class with no production import or entry-point use belongs behind a
  private name. A test-only import does not count. The shape check measures whether a function is
  called or directly tested, and API shape measures whether other production files need it exposed.
  A definition whose file is [run as a program](#files-run-as-programs) is exempt.
  A name declared in the module's `__all__` is an intentional export and is exempt from
  `unused-public`, however `__all__` is built from literal sequences, concatenation, `+=`,
  `append`, or `extend`.
* An Emacs Lisp public definition, one whose name has no `--`, with no reference from another
  production file is `unused-public`, except in a file [run as a program](#files-run-as-programs).
  A `(defvar NAME)` declaration without a value defines nothing and is not reported. Entry points
  used by name are exempt: interactive commands
  (an `interactive` form after the docstring and any `declare`), modes from `define-minor-mode`,
  `define-global-minor-mode` or `define-derived-mode`, `defvar-keymap` keymaps, user options from
  `defcustom`, faces from `defface`, variables named with a `-hook`, `-functions` or `-map`
  suffix, definitions under a `;;;###autoload` cookie, and names registered through `add-hook`,
  `advice-add`, `autoload`, `define-key`, `global-set-key`, or `local-set-key`. Bash has no
  `api_shape` reader, so `unused-public` is not measured for shell files.
* A docstring must add information beyond the name. The check compares lowercase words after
  removing punctuation and the words `return`, `returns`, `the`, `a`, `an`, `of`, `for`,
  `to` and `and`. It splits the definition name at underscores and case changes, and flags
  a docstring whose remaining words all come from that name.
* Python exception classes must derive from the class named by `[api_shape].error_root`.
  The root itself is permitted to derive from a Python built-in exception.

Python measurements come from its AST and Emacs Lisp measurements from the isolated batch reader.
Both collect evidence from production files and report findings in the check's selected classes.

## Policy

* `api_shape` supplies static evidence in the interface layer at threshold 0. Any policy declaring
  this adapter must also declare a fully qualified Python
  class name in `[api_shape].error_root`. The shipped policy uses `quality_gate.policy.GateError`.
  A policy whose selection contains shell files is refused when it loads until the check's
  `classes` key leaves them out.
* Interface findings use the rules `cross-file-private`, `unused-public`,
  `placeholder-docstring`, and `foreign-exception`. Each measurement finding has `path`,
  `line`, `name`, `rule` and `message`. `measurement.missing_readers` has one row with
  `language` and `driver: "api_shape"` per reader gap. Files with no detected language
  share a row with `language: null`. `measurement.not_measured` is empty for this check.
  Production files may only reference public symbols of another source file.
  Tests may reference private symbols in the code they exercise. Test references do not
  turn an otherwise internal Python function or class into an export. Python exception classes
  must descend from the declared root, with the root itself exempt. A placeholder docstring
  uses only words from its symbol's name after lowercasing and dropping punctuation and
  `return`, `returns`, `the`, `a`, `an`, `of`, `for`, `to` and `and`. The name
  splits at underscores and case changes.

## Files run as programs

The API shape and shape checks measure which files the repository runs as programs. No policy key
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
