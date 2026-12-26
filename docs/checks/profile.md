# profile

Rules: `profile/ruff-floor` (repository-wide).

## Standard profile

The gate applies the standard profile to every repository for the languages detected in its
inventory. Each [check document](.) states its adapter's standard profile rule; a required check
reads every file its adapter judges whose language has a reader. A policy declares only what the
standard cannot know, and one that sets a value the standard fixes is refused with the key named.

Policy loading refuses a fixed key or value: `[names]` banned names and minimum length, CRAP
thresholds and requires, clone `min_tokens`, `[hygiene].max_bytes`, the shape bounds and
`crap_check`, the module-depth threshold, the test-cost ceilings, source-character `allow` and
`deny`, and untyped-data sources the gate already knows. Loading also refuses a policy when a
language with code has no suite that measures it, or when `api_shape` selects Python files and
`[api_shape].error_root` is missing. The error names the language (`unknown language` when none is
detected), one file and its class, or the setting and value. A programming-language file the gate
has no reader for is refused by the inventory alone, not at policy load.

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

Each standard limit above zero on a part (a function, a file or a test) names the catalog rule that
reports the same work spread over more parts. Registration refuses an adapter with such a limit and no
rule, and `qg.py catalog` refuses a rule that no check reports. No policy entry enables or changes them.

| Limit | How it can be spread | Rule |
| --- | --- | --- |
| `crap` threshold | one function's branches over several functions | `shape/RC` |
| `module_depth` threshold | one file's used names over several files | `module_depth/move` |
| `test_cost` threshold and `max_changed_test_cost_medians` | one test's statements over several tests | `test_cost/split` |
| `lint` `pylint.max-args` | one function's parameters over several functions | `shape/CPF` |
| `shape` `max_chain` | one call chain over several chains | `shape/CPF` |
| `shape` `clone_min_tokens` and `clone_similarity` | one repeated body over several helpers | `shape/CPF` |
| `clones` `min_tokens` | one repeated text over several functions | `shape/RFB` |

A part that has a direct test or a second caller is not a fragment to CPF, and RC judges only `refactor (`
commits. Three catalog fixtures hold the same work for each limit,
`tests/fixtures/catalog/spread-ADAPTER-LIMIT-{over,spread,reduced}.toml`: one part over the limit, which
the limit's check reports; parts that each meet the limit, which the named rule reports while the original limit passes; and
the work reduced, on which neither check reports anything.
