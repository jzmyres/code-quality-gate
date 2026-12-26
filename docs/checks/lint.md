# lint

Standard profile: required; threshold 0; `pylint.max-args` at most 5; judges test files; skips files the inventory does not decide are code.
Rules: `lint/ruff` (python); `lint/shellcheck` (bash); `lint/byte-compile` (lisp); `lint/checkdoc` (lisp).
Each finding carries its catalog rule id in the `rule` field.

## Lint

    [checks.lint]
    adapter = "lint"
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    budget_seconds = 900                 # optional
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

The `lint` check belongs to the `detail` layer. It selects the code and test-flagged files its
adapter judges and uses the language registry to gather diagnostics.

For Python it runs pinned Ruff with an explicit config file and reads the Ruff JSON output in
full. The default is the repository-root `ruff.toml`. Without that file Ruff runs with its built-in
settings (`--isolated`). Set `ruff_config` to `pyproject.toml`, `ruff.toml` or `.ruff.toml` to
explicitly select the config file. An explicitly selected file must exist, and `pyproject.toml`
must contain `[tool.ruff]`. The config file must be regular and self-contained: lint refuses
`extend` and `extend-per-file-ignores` (write `per-file-ignores` instead), whose ignores the gate
could not override. Ruff runs twice and lint joins the diagnostics: once with the consumer's rules,
and once with the gate's floor, which no ignore, exclusion or fix setting in the config can hide.
The standard profile owns the floor and refuses a narrowed selection, a loosened limit or a name
or rule exemption while the policy loads; see [profile](profile.md). Verification counts each
remaining ignore entry of the config as a finding (see `verification`).

For Emacs Lisp it runs the batch byte compiler and Checkdoc with the configured `load_path`, and
directory-local variables (`.dir-locals.el`) have no effect. It reads the Emacs byte-compile
output in full. Each file compiles in a fresh Emacs process, with warnings treated as errors and
generated `.elc` files written to a temporary directory. Checkdoc runs once on the selected Elisp
batch. Emacs Lisp data files with suffix `.eld` are data and are never selected for compilation or
Checkdoc.

For Bash it runs the `shellcheck` found on PATH over the selected shell files together, with its
default rules, and reports each comment under its `SC` code. Neither a `.shellcheckrc` file nor
`SHELLCHECK_OPTS` has an effect; `verification` counts the directives in the files themselves.

A file that cannot be parsed is an `error` that names the file in every language, not a lint
finding. Without `shellcheck` or `emacs` the runner reports that tool as missing and the language
as not measured, and the check does not pass.

Lint uses a threshold of zero and metric version `lint/1`. The gate validates `load_path` against
the candidate tree. The report lists each diagnostic's repository-relative path, line, rule and
message. An empty selection fails. A tool that cannot run or returns invalid output fails the
check with its name and input paths. A tool run with zero diagnostics passes. Lint supplies static
evidence.

## Policy

* `ruff_config` optionally selects a root-level `ruff.toml`, `.ruff.toml`, or
  `pyproject.toml`; otherwise `ruff.toml` is used, or Ruff's built-in settings when that file is
  absent. When Python inputs are selected, the selected filename must name a regular TOML file.
  `pyproject.toml` must contain `[tool.ruff]`.
* The optional `load_path` lists repository-relative directories in lookup order. The optional
  `budget_seconds` is a positive integer. The defaults are an empty load path and 900 seconds.
* Lint's `measurement.diagnostics` lists the `path`, `line`, `rule` and `message` of each
  diagnostic. `measurement.missing_readers` has one row with `language` and `driver: "lint"` per
  reader gap. Files with no detected language share a row with `language: null`.
  `measurement.not_measured` is empty for lint.
