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
* A public definition with no production [consumer](#consumers) is `unused-public`: it belongs
  behind a private name. A test-only use does not count. The unused check measures whether live
  production code reaches a function, and API shape measures whether other production files need it
  exposed. A public Emacs Lisp name is one without `--`. A `(defvar NAME)` declaration without a
  value defines nothing: no check reads it as a definition. Bash has no `api_shape` reader, so
  `unused-public` is not measured for shell files.
* A docstring must add information beyond the name. The check compares lowercase words after
  removing punctuation and the words `return`, `returns`, `the`, `a`, `an`, `of`, `for`,
  `to` and `and`. It splits the definition name at underscores and case changes, and flags
  a docstring whose remaining words all come from that name.
* Python exception classes must derive from the class named by `[api_shape].error_root`.
  The root itself is permitted to derive from a Python built-in exception.

Python measurements come from its AST and Emacs Lisp measurements from the isolated batch reader.
Both collect evidence from production files and report findings in the check's selected files.

## Policy

* `api_shape` supplies static evidence in the interface layer at threshold 0. A policy for a
  repository whose production files selected by `api_shape` include Python must declare a fully
  qualified Python class name in `[api_shape].error_root`; a repository with no such Python file
  is not asked for it, even when its code launches Python. The shipped policy uses
  `quality_gate.policy.GateError`.
  Bash has no `api_shape` reader, so the standard leaves shell files out of this check.
* Interface findings use the rules `cross-file-private`, `unused-public`,
  `placeholder-docstring`, and `foreign-exception`. Each measurement finding has `path`,
  `line`, `name`, `rule` and `message`. `measurement.unresolved_launches` lists the
  [launches](#launches) whose entry is not spelled. `measurement.missing_readers` has one row with
  `language` and `driver: "api_shape"` per reader gap. Files with no detected language
  share a row with `language: null`. `measurement.not_measured` is empty for this check.
  Production files may only reference public symbols of another source file.
  Tests may reference private symbols in the code they exercise. Test references do not
  turn an otherwise internal Python function or class into an export. Python exception classes
  must descend from the declared root, with the root itself exempt. A placeholder docstring
  uses only words from its symbol's name after lowercasing and dropping punctuation and
  `return`, `returns`, `the`, `a`, `an`, `of`, `for`, `to` and `and`. The name
  splits at underscores and case changes.

## Consumers

A public definition has a production consumer when one of these is measured. No definition is
exempt from the rule and no name pattern counts. [Unused definitions](unused.md) uses the same
consumers.

* **A reference from another production file**: a Python import or attribute use, or an occurrence
  of the Emacs Lisp name.
* **A [launch](#launches) that names it.**
* **An outside interface that its language declares in the definition's own form.** Each language's
  declarations are data of its language record in `adapters.py`.
  * Python: a name in the module's `__all__`, however it is built from literal sequences,
    concatenation, `+=`, `append` or `extend`, and a name that the body of an
    `if __name__ == "__main__":` statement loads.
  * Emacs Lisp: a command (an `interactive` form after the docstring and any `declare`); a
    definition under a `;;;###autoload` cookie; `defcustom`, `defface` and `defgroup`;
    `define-minor-mode`, `define-global-minor-mode`, `define-globalized-minor-mode` and
    `define-derived-mode`; `defvar-keymap`; and
    a `defvar` or `defconst` that the repository runs as a hook, by naming it quoted in a hook
    position of `run-hooks`, `run-mode-hooks`, `run-hook-with-args`,
    `run-hook-with-args-until-success`, `run-hook-with-args-until-failure`, `run-hook-wrapped` or
    `run-hook-query-error-with-timeout`. The mode hook that `define-derived-mode` runs implicitly
    is not a named definition of the repository.

## Launches

Every production file, and the command of each configured test suite, is read for the
entries it hands an interpreter.

* The launchers are the process calls that [module graph](module_graph.md) reads in Python, the
  process calls of Emacs Lisp, the commands of shell files and the recipe commands of makefiles.
* Each makefile recipe command is read on its own, including one inside a conditional. Variables
  the makefile sets are expanded; what only make can compute, such as an unset or automatic
  variable or a function call, is a computed word however the shell quotes it. A makefile with
  recipes needs the pinned shfmt.
* Emacs `-f`, `-funcall` or `--funcall FUNCTION` consumes the function. `-eval`, `--eval`,
  `-execute` or `--execute FORM` consumes every name the form refers to. Both consume only Emacs
  Lisp definitions. A form in which make computes a name is unresolved; the names it does spell
  still count.
* A `pyproject.toml` `scripts`, `gui-scripts` or `entry-points` value `module:object` consumes the
  object in that module.
* Python `-m MODULE` and a script run by its path name a file, not a definition: the file's main
  guard and `__all__` declare what it offers.

A launch whose entry cannot be read from its text consumes nothing. It is listed in
`measurement.unresolved_launches` with its `path`, `line` and `entry` (`function`, `form`, `module`
or `script`): a computed operand or program, a form the Lisp reader refuses, an Emacs Lisp
`apply`, or a process call that takes shell text. A configured test suite command is reported at line 1 of the
policy file. An unresolved launch is not a finding.
