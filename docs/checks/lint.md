# lint

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `lint/ruff` (python); `lint/shellcheck` (bash); `lint/byte-compile` (lisp); `lint/checkdoc` (lisp).
Each finding carries its catalog rule id in the `rule` field.

## Lint

    [checks.lint]
    adapter = "lint"
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    budget_seconds = 900                 # optional
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

The `lint` check belongs to the `detail` layer. It selects the code and test-flagged files its adapter judges and
uses the language registry to gather diagnostics. For Python it runs pinned Ruff with an explicit
config file and reads the Ruff JSON output in full. The default is the repository-root
`ruff.toml`. Without that file Ruff runs with its built-in settings (`--isolated`). Set
`ruff_config` to `pyproject.toml`, `ruff.toml` or `.ruff.toml` to explicitly select
the config file. An explicitly selected file must exist, and `pyproject.toml` must contain
`[tool.ruff]`. The config file must be regular and self-contained: lint refuses `extend` and
`extend-per-file-ignores` (write `per-file-ignores` instead), whose ignores the gate could not
override. Ruff runs twice and lint joins the diagnostics: once with the consumer's rules, and once
with the gate's floor, which no ignore, exclusion or fix setting in the config can hide. The gate's
floor selects `E`, `F`, `W`, `B`, `N`, `ANN`, `RUF100`, `PLR0124`, `FBT`, `PLR0913` and `D100`–`D103`,
enforces `lint.pylint.max-args` at most 5 and a line limit for `E501` at most 110, and applies the
consumer's tighter `max-args`, `line-length` or `lint.pycodestyle.max-line-length`. A Ruff
configuration that sets `select` must include every floor rule, and any Ruff configuration must set
those limits no looser than the standard; it may add rules (including with `extend-select`) and
tighten any limit. Narrowing a selected rule or loosening a limit is refused by the standard
profile while the policy loads, naming the rule or limit. A configuration that exempts a
name (`ignore-names` or `extend-ignore-names`) or a floor rule (an `ignore`, `extend-ignore`,
`per-file-ignores` or `extend-per-file-ignores` entry matching a floor rule) is likewise
refused by the standard profile while the policy loads, naming the setting and entry.
Verification counts each remaining ignore entry of the config as a finding (see `verification`). Each entry the config exempts is an
excluded allowance row in the ledger, with its policy key and stable id. For Emacs Lisp it runs
the batch byte compiler and Checkdoc with the configured `load_path`, and directory-local
variables (`.dir-locals.el`) have no effect. It reads the Emacs
byte-compile output in full. Each file compiles in a fresh Emacs process, with warnings treated as
errors and generated `.elc` files written to a temporary directory. Checkdoc runs once on the
selected Elisp batch. Emacs Lisp checks run the `emacs` found on PATH, and only when the selection
contains Emacs Lisp files. For Bash it runs the `shellcheck` found on PATH over the selected
shell files together, with its default rules, and reports each comment under its `SC` code.
Neither a `.shellcheckrc` file nor `SHELLCHECK_OPTS` has an effect; `verification` counts the
directives in the files themselves. A file that cannot be parsed is an `error` that names the
file in every language, not a lint finding. Without `shellcheck` or `emacs` the runner reports
that tool as missing and the language as not measured, and the check does not pass.

Lint uses a threshold of zero and metric version `lint/1`. The gate
validates `load_path` against the candidate tree.
The report lists each diagnostic's repository-relative path, line, rule and message. An empty
selection fails. A tool that cannot run or returns invalid output fails the check with its name and
input paths. A tool run with zero diagnostics passes. Lint supplies static evidence.

The `elisp_compile` and `elisp_checkdoc` adapters were removed. A policy that uses either adapter
fails to load with the standard unknown-adapter error. Choose a check ID for the `lint` adapter,
narrow it with `classes` where needed, and move the Emacs `load_path` to that check's table.

The gate's Ruff floor requires parameter and return annotations (`ANN`, including `ANN401`),
rejects Boolean positional parameters and arguments (`FBT`), limits function definitions to five
arguments (`PLR0913`), requires contract docstrings on public modules, classes, methods and
functions (`D100`–`D103`), and selects `E`, `F`, `W`, `B`, `N`, `RUF100` and `PLR0124`. Its
`line-length` maximum is 110. Boolean flags in overloads and dataclass constructors are keyword-only.
A consumer's Ruff configuration may add rules and tighten either limit; a narrowed selection or a
limit above the standard is refused by the standard profile.

## Policy

* The shipped Ruff configuration selects the gate's full floor with `line-length` 110 and
  `max-args` 5. Overloads and dataclass constructors follow the regular keyword-only Boolean rule.
  A consumer may add rules and tighten limits; narrowing the selection or loosening either limit is
  refused by the standard profile, naming the rule or limit.
* `lint` is a `detail` check with threshold 0 and metric version `lint/1`.
  It selects the code and test-flagged files its adapter judges
  and uses the language registry. Python runs pinned Ruff with an explicit
  config path and JSON output, and adds the gate floor (`E`, `F`, `W`, `B`, `N`, `ANN`, `RUF100`,
  `PLR0124`, `FBT`, `PLR0913`, `D100`–`D103`; `max-args` at most 5, `line-length` at most 110) to
  the rules the consumer selects. `ruff_config` optionally selects a root-level
  `ruff.toml`, `.ruff.toml`, or `pyproject.toml`. When Python inputs are
  selected, the selected filename must name
  a regular TOML file. `pyproject.toml` must contain `[tool.ruff]`. The
  config must be self-contained and cannot use `extend` or `extend-per-file-ignores`. Omitting
  `ruff_config` uses `ruff.toml`, or Ruff's built-in settings when that file is absent. A present
  config that sets `select` must include every floor rule, and any present config sets `max-args`
  at most 5 and `line-length` and `pycodestyle.max-line-length` at most 110; added rules (including with `extend-select`) and tighter limits are allowed and
  narrower selections or looser limits are refused, as are name exemptions and ignores of
  floor rules, naming the setting and entry. A name a framework imposes is accepted only
  under a verified `@override`. Emacs
  Lisp runs batch byte compilation and Checkdoc without directory-local variables.
  The optional `load_path` lists repository-relative directories in lookup
  order. The optional `budget_seconds` is a positive integer. The defaults
  are an empty load path and 900 seconds.
  `load_path` validation uses the candidate tree.
  A tool that cannot run or produces malformed output fails with its name and
  input paths. A tool that reports zero diagnostics passes. An empty file
  selection fails.
* Lint's `measurement.diagnostics` lists the `path`, `line`, `rule` and
  `message` of each diagnostic. `measurement.missing_readers` has one row with
  `language` and `driver: "lint"` per reader gap. Files with no detected language
  share a row with `language: null`. `measurement.not_measured` is empty for lint.
* The `elisp_compile` and `elisp_checkdoc` adapters were removed. Policies
  that use them fail to load with the standard unknown-adapter error.
  Check IDs are consumer-chosen. Use an entry with `adapter = "lint"`,
  narrow it with `classes` where needed, and move the Elisp `load_path` there.
