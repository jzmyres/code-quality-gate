# code-quality-gate - Agent Guide

A reusable, offline code-quality gate any repository can run, built to keep AI-written code high
quality and maintainable. Consuming repositories pin it as a git submodule and declare their own
configuration (`quality-gate.toml`); this repository gates itself with the same tool. The
implementation is the `quality_gate/` package (`policy`, `adapters`, `command`, `files`, `tools`, `runner`,
`ratchet`, `clones`, `source_chars`, `output_patterns`,
`suites` (the `tests` check), `python_tests` (Python runner), `crap` (the shared CRAP check), `python_crap`, `elisp_crap` and `shell_crap` (language evidence), `shape`, `mutation`, `variant_dispatch`, `elisp_tests` (Lisp runner), `elisp_lint`, `shell_lint`, `elisp/qg-elisp-child.el`,
`elisp/qg-elisp-complexity.el`, `elisp/qg-elisp-lint.el`, `verification`, `covrun`,
`coverage_tool`, `checks`, `ledger` (what each rule measured, not measured or excluded, including allowances and dynamic evaluations), `gate_result`,
`identity`, `cli`);
`qg.py` is the entry point. Each check module owns its descriptor, spec parser, and runner.
`adapter_core.py` provides the shared adapter types, registration validation, and helpers.
`adapters.py` assembles the descriptors in registry order, loads policy, and owns the immutable
language driver table. Imports between modules follow the module contracts in `quality-gate.toml`.
Checks receive the drivers through their run context. The gate judges the tree it checks using
that tree's own policy and tool configuration. Every tool of a run resolves from the tools lock
read at its start. This repository's own
`quality-gate.toml` enables `variant_dispatch` in the `python`, `entry`, `hooks`, and `elisp`
classes with `scope = "tree"`.
The regular gate and the CI run on push to `main` omit mutation testing. For mutation
sessions, run `make mutation` locally or manually dispatch the CI workflow to run its mutation
job. Record surviving mutants as backlog items.

Pull requests do not start CI. Before reviewing one targeting `main`, run these commands
from its checkout.

```sh
git fetch origin
python3 -I qg.py tools fetch
make -k check DIFF_BASE=origin/main
```

See [the README](README.md#check) for how the gate judges a candidate tree.

Policy declares `schema = 2`, inventory classes (code classes carry the authoritative `test` flag), and one `[checks.ID]` table per check
using an adapter from the registry in `adapters.py`. Each check selects the files by the kinds its adapter judges — production code always, test-flagged and non-code files only when the adapter judges them — narrowed by the check's optional `classes` key; a `[classes.NAME].checks` list is refused at load. Adapters declare evidence
(`tests`, `crap`, `duplication`, `static`) and the result reports each configured class with its checks.
Adapters measure subjects; the core in `ratchet.py` decides raw outcome and policy satisfaction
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

## Rules

* The core is standard-library Python 3.12 only, run as `python3 -I`; the Python adapters
  load the pinned coverage wheel from the tools cache.
* `make -k check` passes before committing.
* Never commit binaries or downloaded tools; they live in the external tools cache at
  `~/.local/share/code-quality-gate/tools`.
