# profile

Rules: `profile/ruff-floor` (repository-wide).

## Standard profile

The gate applies the standard profile to every repository for the languages detected in its
inventory. Each [check document](.) states its adapter's standard profile rule; a required check
reads every file its adapter judges whose language has a reader. A policy declares only what the
standard cannot know. A key that a check table does not accept is refused as an unknown key, naming
the keys that are allowed; the standard profile fixes the CRAP threshold, clone token floor,
hygiene size bound, shape bounds, module-depth bound and test-cost ceilings, and no policy key sets
them.

Each standard check has a reserved ID. A policy may configure its adapter only at that ID.
Loading refuses a policy when a language with code has no suite that measures it, or when
`api_shape` selects Python files and `[api_shape].error_root` is missing. The error names the
language (`unknown language` when none is detected), one file and its class. A
programming-language file the gate has no reader for is refused by the inventory alone, not at
policy load.

The standard profile owns the banned names and minimum length in
[names](names.md#source-names).

The standard profile owns the Ruff floor: a Ruff configuration that sets `select` must include `E`,
`F`, `W`, `B`, `N`, `ANN`, `RUF100`, `PLR0124`, `FBT`, `PLR0913` and `D100`–`D103`, and any Ruff
configuration sets `line-length` and `lint.pycodestyle.max-line-length` to at most 110 and
`lint.pylint.max-args` to at most 5. A consumer may add rules (including with `extend-select`) and
tighten any limit. A narrowed selection or loosened limit is refused while the policy loads,
naming the rule or limit. A Ruff configuration also may not exempt a name or a floor rule:
`ignore-names`/`extend-ignore-names` entries and ignores (`ignore`, `extend-ignore`,
`per-file-ignores`, `extend-per-file-ignores`) of floor rules are refused while the policy loads,
naming the setting and entry. A name a framework imposes is accepted only under a verified
`@override`. `profile/ruff-floor` is the catalog rule those refusals carry.

Bash requires the available shell checks. `lint`, `tests` and `verification` are required for
Python, Emacs Lisp and Bash. Every check that runs repository tests gives each run an empty private
`TMPDIR`; a leftover after a passing run is a finding, and no configuration key can disable the
rule.

## Part limits and spread rules

Every positive limit on a part must declare either a catalog rule that reports the same work spread
over more parts (`spread_rules`), or an explicit non-blank reason (`spread_exceptions`).
Registration refuses any positive limit that omits both, any blank exception, and any declared
spread rule missing from the catalog (even if an exception is also present). `qg.py catalog`
refuses the same gaps. No policy entry enables or changes them.

| Limit | How it can be spread | Rule |
| --- | --- | --- |
| `module_depth` threshold | one file's used names over several files | `module_depth/move` |
| `test_cost` threshold and `max_changed_test_cost_medians` | one test's statements over several tests | `test_cost/split` |
| `clones` `min_tokens` | one repeated text over several functions | `shape/RFB` |

Three catalog fixtures hold the same work for each declared spread rule,
`tests/fixtures/catalog/spread-ADAPTER-LIMIT-{over,spread,reduced}.toml`: one part over the limit, which
the limit's check reports; parts that each meet the limit, which the named rule reports while the original limit passes; and
the work reduced, on which neither check reports anything.

Five positive limits are explicitly listed in `spread_exceptions` after retiring `shape/CPF` and
making `shape/RC` count decisions (`CC - 1`):

| Limit | Reason |
| --- | --- |
| `lint` `pylint.max-args` | no single-tree rule detects splitting parameters across helpers |
| `shape` `max_chain` | single-tree `shape/SCC` stops at fan-out |
| `shape` `clone_min_tokens` | decision totals ignore straight-line duplicate bodies |
| `shape` `clone_similarity` | decision totals ignore straight-line duplicate bodies |
| `crap` `threshold` | `crap` does not fold; `change`'s `shape/complexity` rejects individual debt increases and caps credit at removed decisions |

Regression fixtures in `tests/fixtures/catalog/` remain for `lint` `pylint.max-args`, `shape`
`max_chain` and `shape` `clone_min_tokens` to document that those spread shapes escape the
remaining checks.
