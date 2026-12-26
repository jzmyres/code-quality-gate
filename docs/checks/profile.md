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
language with code has no suite that measures it, or when `api_shape` applies and
`[api_shape].error_root` is missing. The error names the language (`unknown language` when none is
detected), one file and its class, or the setting and value. A programming-language file the gate
has no reader for is refused by the inventory alone, not at policy load.

The standard profile owns the banned names and minimum length in
[names](names.md#source-names).

## Part limits and spread rules

Each standard limit above zero on a part names the catalog rule that rejects the same work spread over
more parts. No policy entry enables or changes these rules.

| Limit | Rule |
| --- | --- |
| `crap` function threshold | `shape/RC` |
| `module_depth` per-file bound | `module_depth/move` |
| `test_cost` unchanged and changed ceilings | `test_cost/test-cost` |
| lint `pylint.max-args` | `shape/CPF` |
| shape `max_chain` | `shape/CPF` |
| shape `clone_min_tokens` | `shape/CPF` |
| shape `clone_similarity` | `shape/CPF` |
| clones `min_tokens` | `shape/RFB` |

Registration refuses an adapter whose positive threshold or limit names no rule. Every registered limit
has an over-limit, spread and reduced catalog fixture pair under
`tests/fixtures/catalog/spread-ADAPTER-KEY-{over,spread,reduced}.toml`; the gate's suite runs every
registered pair so a new limit cannot arrive without one. The over fixture reports the limit rule, the
spread fixture reports the named rule while the parts meet the limit, and the reduced fixture reports
nothing.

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
