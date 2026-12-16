# lint

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.

## Lint

    [checks.lint]
    adapter = "lint"
    enforcement = "enforced"
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    budget_seconds = 900                 # optional
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

The `lint` check belongs to the `detail` layer. It selects files from the classes that list it and
uses the language registry to gather diagnostics. For Python it runs pinned Ruff with an explicit
config file and reads the Ruff JSON output in full. The default is the repository-root
`ruff.toml`. Without that file Ruff runs with its built-in settings (`--isolated`). Set
`ruff_config` to `pyproject.toml`, `ruff.toml` or `.ruff.toml` to explicitly select
the config file. An explicitly selected file must exist, be
regular and self-contained, and `pyproject.toml` must contain `[tool.ruff]`. The gate always
selects its Ruff floor (`E`, `F`, `W`): it passes `--select` for the floor and each consumer
`select`/`extend-select` entry on the Ruff command line, deduplicated, with `--isolated` when
no config file is present. Consumer `ignore`/`extend-ignore` entries therefore do not suppress
a selected floor rule. Consumer `per-file-ignores`/`extend-per-file-ignores` entries still
suppress diagnostics for matching files; verification counts each such config ignore entry,
and each global ignore entry, as a finding (see `verification`). For Emacs Lisp it runs
the batch byte compiler and Checkdoc with the configured `load_path`. It reads the Emacs
byte-compile output in full. Each file compiles in a fresh Emacs process, with warnings treated as
errors and generated `.elc` files written to a temporary directory. Checkdoc runs once on the
selected Elisp batch. Emacs Lisp checks run the `emacs` found on PATH, and only when the selection
contains Emacs Lisp files. The runner reports `bash: not measured (no lint reader)`
once when the selection contains shell files.

Lint uses a threshold of zero and metric version `lint/1`. The gate
validates `load_path` against the candidate tree.
The report lists each diagnostic's repository-relative path, line, rule and message. An empty
selection fails. A tool that cannot run or returns invalid output fails the check with its name and
input paths. A tool run with zero diagnostics passes. Lint supplies static evidence.

The `elisp_compile` and `elisp_checkdoc` adapters were removed. A policy that uses either adapter
fails to load with the standard unknown-adapter error. Choose a check ID for the `lint` adapter,
list it in the affected classes, and move the Emacs `load_path` to that check's table.

The gate's Ruff configuration requires parameter and return annotations (`ANN`, including
`ANN401`), rejects Boolean positional parameters and arguments (`FBT`), limits function
definitions to five arguments (`PLR0913`), and requires contract docstrings on public modules,
classes, methods and functions (`D100`–`D103`). Boolean flags in overloads and dataclass
constructors are keyword-only.

## Policy

* The shipped Ruff configuration enables `FBT`, `PLR0913` with a five-argument limit and
  `D100`–`D103`. Overloads and dataclass constructors follow the regular keyword-only Boolean rule.
* `lint` is a `detail` check with threshold 0 and metric version `lint/1`.
  It selects files from the classes listing it
  and uses the language registry. Python runs pinned Ruff with an explicit
  config path and JSON output, always selecting the gate floor (`E`, `F`, `W`) together
  with the consumer's `select`/`extend-select` entries. `ruff_config` optionally selects a root-level
  `ruff.toml`, `.ruff.toml`, or `pyproject.toml`. When Python inputs are
  selected, the selected filename must name
  a regular TOML file. `pyproject.toml` must contain `[tool.ruff]`. An explicit
  config must be self-contained and cannot use `extend`. Omitting `ruff_config`
  uses `ruff.toml`, or Ruff's isolated built-in settings with only the gate floor when that file is absent. Emacs Lisp runs batch byte compilation and Checkdoc.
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
  list its ID in the affected classes, and move the Elisp `load_path` there.
