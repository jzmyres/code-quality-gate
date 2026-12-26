# code-quality-gate - Agent Guide

A reusable, offline code-quality gate any repository can run, built to keep AI-written code high
quality and maintainable. Consuming repositories pin it as a git submodule and declare their own
configuration (`quality-gate.toml`); this repository gates itself with the same tool. The
implementation is the `quality_gate/` package; `qg.py` is the entry point. `suites` is the `tests` check,
with `python_tests` and `elisp_tests` as its runners; `crap` is the shared CRAP check, with `python_crap`,
`elisp_crap` and `shell_crap` as its language evidence; `ledger` records what each rule measured, did not
measure or excluded. Each check module owns its descriptor, spec parser, and runner.
`adapter_core.py` provides the shared adapter types, registration validation, and helpers.
`adapters.py` assembles the descriptors in registry order, loads policy, and owns the immutable
language driver table. Module structure is measured from the dependency graph by file and folder
cycles, folder interfaces, the per-file depth bound and the program-dependency rule; policy declares
no module contract.
Checks receive the drivers through their run context. The gate judges the tree it checks using
that tree's own policy and tool configuration. Every tool of a run resolves from the tools lock
read at its start.
The regular gate and the CI run on push to `main` omit mutation testing. For mutation
sessions, run `make mutation` locally, or manually dispatch the CI workflow to run
`qg.py mutate` over the whole tree. Record surviving mutants as backlog items.

Pull requests do not start CI. Before reviewing one targeting `main`, run these commands
from its checkout.

```sh
git fetch origin
python3 -I qg.py tools fetch
make -k check DIFF_BASE=origin/main
```

See [the README](README.md#check) for how the gate judges a candidate tree.

Policy declares `schema = 2` and only what the gate cannot know; `quality_gate/profile.py` applies
every standard check itself. A `[checks.ID]` table uses an adapter from the
registry in `adapters.py`. The gate fixes file classes in one convention table, `InventoryClasses.TABLE`
in `quality_gate/files.py` (see [inventory](docs/checks/inventory.md#convention-table)), which carries
each class's authoritative `test` flag; the behaviour-preserving commit prefix is the gate constant
`refactor (`. A policy that declares a top-level `classes` or `rule`, a check's `classes` key, or a
fails-first `preserving_subjects` key, is refused at load. Each check selects the files by the kinds
its adapter judges and the languages its readers cover — production code files are selected by every
check whose driver reads their language, test-flagged files only by adapters that judge tests, and
non-code files only by adapters that judge non-code. No policy key narrows that selection; a clones
check selects every inventory code file itself. Adapters declare evidence (`tests`, `crap`,
`duplication`, `static`) and the result reports each inventoried class with its checks.
Adapters measure subjects; the core in `thresholds.py` decides raw outcome and policy satisfaction
against the configured threshold. Every subprocess goes through `runner.py`. Python
coverage uses one gate-owned
configuration, never repository coverage files or `COVERAGE_*` overrides; Python subjects include
property accessors, overload declarations are skipped, and each file's outside-function code is a
`PATH:<module>` subject. Clone evidence is complete only when jscpd's own source count covers every
selected file and its SARIF has one jscpd run with results. `check --json` writes one machine-readable
schema-3 result to stdout, with execution, raw
outcome, satisfaction and diagnostics; human
lines go to stderr. Start by reading `README.md` and `docs/SCHEMA.md`, then the module
that owns the concern; tests execute the real command on disposable fixture repositories.

## Principles

* Simplest implementation that fully meets the current requirements; no speculative configuration,
  plugin layers or indirection. Grow in layers on top of a version that works end to end.
* Compose maintained tools where they fit (pinned and checksum-verified in `tools.lock.toml`); build
  only what no tool provides (inventory, hygiene, threshold checks, CRAP).
* A gate must be able to fail: every check gates on a measured quantity, and every failure mode has a
  test that makes it fail. A missing input is an error, never a skipped check or a plausible default.
* Tests execute the real command on disposable fixture repositories; no network, no real home.
* Messages name what failed, the offending input, and expected versus actual.
* Checks fail against their configured thresholds; there are no baseline exceptions to record.
* Every rule works for any repository. No rule names a module, function, file or project of this
  repository or of a consumer; what a project's launch helpers do is read from their code or reported
  as not known. Every check that reads code finishes on code nobody wrote for the gate, and a small
  policy is enough for an application. In `tests/test_universal.py`, `RuleInvariantTests` inspects rule
  literals and `OutsideCodeTests` runs the source checks and reports file counts for findings, errors
  and missing measurements. Starting with the first regular source in path order, take every tenth
  Python standard library file and every fiftieth installed Emacs Lisp file of at most 64 KiB,
  outside test and third-party package directories. Include the installed reader regressions
  `leim/quail/PY-b5.el` and `language/ethio-util.el`. Only read the samples. Run lint on Python
  because Lisp lint compiles, and supply verification with a fixture suite in the other language.
  `tests/test_acceptance.py` checks small application policies with Python, Lisp and shell suites.

## Rules

* The core is standard-library Python 3.12 only, run as `python3 -I`; the Python adapters
  load the pinned coverage wheel from the tools cache.
* `make -k check` passes before committing.
* Never commit binaries or downloaded tools; they live in the external tools cache at
  `~/.local/share/code-quality-gate/tools`.
