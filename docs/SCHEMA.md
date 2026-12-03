# Schema reference (policy version 2, result version 3, trust result version 4)

This is the authoritative contract for the gate's policy, baseline and result
formats. The files in `plans/` are historical records; where they disagree with
this document, this document wins. The trust-root semantics behind
`--policy-from` are specified in [`TRUST.md`](TRUST.md).

Policy version 2 is a breaking change from version 1: policy files declare
`schema = 2`, baselines begin with the check identity header, and the result
separates execution, the adapter's raw outcome and policy satisfaction. Result
documents declare `schema = 3`, which adds `caused_by` to every check and every
obligation, naming the root check ids a failure follows from or null for a root
and for a satisfied entry. A result produced with `--policy-from` adds a
`trust` object and declares `schema = 4`; a result without it is schema 3 and
has no `trust` key.

## Process memory budget

Each `qg.py` command measures the budget once, before any subprocess starts. It takes the
minimum of `MemAvailable` from `/proc/meminfo` and the readable cgroup v2 headroom values along
its membership path through the cgroup root. Headroom is `memory.max` minus `memory.current`,
with a floor of zero. The gate skips levels with an unlimited `memory.max` or unreadable memory
files. An unreadable `/proc/meminfo` or a missing `MemAvailable` line stops the command with a
diagnostic naming the file and expected field.

The gate divides the budget in bytes by `runner.default_workers()` and rounds down. It lowers the
process's soft and hard `RLIMIT_DATA` to that share or its smaller inherited limit. Every
descendant inherits the cap on private writable memory.

The startup log on stderr contains one line,
`memory: <N> MiB per process (<A> MiB available / <W> workers)`. When the inherited limit is
smaller, the line reads `memory: kept inherited limit of <N> MiB per process`.

## Policy: `quality-gate.toml`

```toml
schema = 2

[code]
patterns = ["*.py"]
shebangs = ["python*"]

[modules.app]
files = ["app/*.py"]
entry_points = []
allowed_dependencies = ["library"]

[modules.library]
files = ["library/*.py"]
entry_points = ["library/api.py"]
allowed_dependencies = []

[hygiene]
max_bytes = 10485760          # optional
forbidden_paths = ["*.log", "*/artifact/*"]  # optional

[[hygiene.publication_trees]]  # optional
pattern = "reports/*"
reason = "Reviewed reports are explicitly published from a local output tree"

[levels]
required_tiers = [1]          # optional; must contain 1

[classes.python]
code = true
description = "Python programs"
checks = ["lint", "types", "api-shape", "clones", "tests", "crap"]

[classes.config]
code = false
description = "Configuration"

[checks.module-contracts]
adapter = "module_contracts"
tier = 1
enforcement = "enforced"

[checks.lint]
adapter = "lint"
tier = 1
enforcement = "enforced"
# baseline = "quality-gate-lint.toml"
# load_path = ["lisp", "emacs/lisp"]  # optional repository-relative directories
# emacs = "emacs"                     # optional command or path
# budget_seconds = 900                # optional

[api_shape]
error_root = "app.errors.AppError"

[checks.api-shape]
adapter = "api_shape"
tier = 1
enforcement = "enforced"

[checks.types]
adapter = "types"
tier = 1
enforcement = "enforced"
# budget_seconds = 900                # optional

[checks.clones]
adapter = "clones"
tier = 1
enforcement = "enforced"
min_tokens = 50               # optional
reasons.min_tokens = "jscpd's default minimum clone size (its --min-tokens default); the gate pins jscpd"
baseline = "quality-gate-clones.toml"

[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = "^Ran (\\d+) tests? in"   # required; one capture group
skipped_pattern = "skipped=(\\d+)"        # optional; one capture group
budget_seconds = 900          # optional
reasons.budget_seconds = "allow up to 15 minutes for the configured command"

[checks.legacy-tests]
adapter = "elisp_tests"
tier = 1
enforcement = "enforced"
suite = "tests/config-tests.el"     # required repository-relative regular file
load_path = ["lisp", "emacs/lisp"]  # optional repository-relative directories
emacs = "emacs"                     # optional command or path
budget_seconds = 900                # optional
reasons.budget_seconds = "allow up to 15 minutes for the configured command"

[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "tests"            # an earlier python_tests check
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
baseline = "quality-gate-crap.toml"

[checks.legacy-crap]
adapter = "elisp_crap"
tier = 1
enforcement = "enforced"
requires = "legacy-tests"     # an earlier elisp_tests check
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
baseline = "quality-gate-crap-legacy.toml"

[checks.shell-crap]
adapter = "shell_crap"
tier = 1
enforcement = "enforced"
requires = "tests"            # an earlier python_tests check
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"

[checks.verification]
adapter = "verification"
tier = 1
enforcement = "enforced"
requires = "tests"            # optional; defaults to every earlier test-producing check
baseline = "quality-gate-verification.toml"

[protect]                     # optional; used only with --policy-from
paths = ["ruff.toml", "Makefile", ".github/workflows/*.yml"]

[[not_applicable]]
class = "python"
tier = 2
reason = "tier 2 has no adapter yet"

[[rule]]
pattern = "*.py"
class = "python"
reason = "Python source"
```

Rules:

* `schema = 2` is mandatory. Unknown keys are configuration errors.
* Optional top-level `python_import_roots` configures Python import analysis. See
  [Python import roots](#python-import-roots).
* `[checks.module-contracts]` enables the built-in and requires `[modules]`. The shared loader
  applies that requirement to standalone commands and historical `debt --revision` reads.
  Existing policies can omit both tables.
* Each `[modules.NAME]` requires `entry_points` and `allowed_dependencies` arrays of unique
  strings. It also requires a nonempty `files` array of unique patterns unless the module
  declares `residual = true`. `files` uses case-sensitive `fnmatchcase` over the full
  repository-relative path. A wildcard can span slashes. A policy may declare at most one
  residual module. Its `files` array must be omitted or empty. `residual` is a boolean and
  defaults to `false`. `entry_points` names exact repository-relative files. Both path arrays reject
  empty, `.` and `..` components and NUL characters. `allowed_dependencies` names modules anywhere
  in the table. The optional `protected_paths` array uses the same path validation and names
  exact, case-sensitive repository-relative files without glob syntax. Each path may be
  declared only once across all modules. Non-code paths are allowed. Invalid declarations exit 2.
  The `module-contracts` check ID requires `adapter = "module_contracts"`, a tier from 1 to 4
  and `enforcement = "enforced"`.
  It produces a built-in result with a null tier and supplies no class obligation evidence.
  An optional nonblank `shared_base` revision opts into both shared entry point rules.
* Optional `[capabilities.NAME]` tables declare a nonblank capability name and exactly two
  required fields. `owner` is a nonblank string naming a declared module. `entry_points` is a
  nonempty array of distinct, exact, case-sensitive repository-relative paths. The paths reject
  glob syntax, empty, `.` and `..` components, and NUL characters. Declaring any capability
  requires `[checks.module-contracts]`. An omitted or empty `[capabilities]` declares none.
* `tier` is an integer from 1 to 4. `enforcement` is `enforced` or
  `advisory`. `direction` is `max` (the default) or `min`: a `max`
  metric's value must not exceed its bound and tightening lowers the bound,
  while a `min` metric's value must not fall below its bound and tightening
  raises it.
* Each `[checks.ID]` table and the optional `[history]` table can declare a
  `reasons` table. Give each explicitly set nonzero numeric key a non-empty
  string explaining the value. The ordering key `tier` is exempt. A zero
  threshold allows no findings under the rule itself and needs no reason.
  Every reason must refer to an explicitly set nonzero numeric key that requires one.
  For example, `reasons.min_tokens` in `[checks.clones]` records the reason
  for that check's configured `min_tokens`.
* A command's `run` is an argument list; no element may contain NUL.
  `{files}` expands to the sorted selected files, with a leading `./` when a
  path begins with `-`. `{tool:NAME}` expands to a pinned tool binary.
  A command with a baseline or advisory enforcement requires
  `layer = "<name>"` from the [fixed order](#fixed-debt-burn-down-order).
  A command baseline uses metric version `command-exit/1`, direction `max`, and
  subject `command`. A completed command failure measures 1 against a threshold of 0.
* `api_shape` supplies static evidence in the interface layer at threshold 0 and accepts
  no baseline. Any policy declaring this adapter must also declare a fully qualified Python
  class name in `[api_shape].error_root`. The shipped policy uses `quality_gate.policy.GateError`.
  The standard profile requires enforced coverage for Python and Emacs Lisp. Shell reports
  `bash: api_shape not measured`.
* Interface findings use the rules `cross-file-private`, `unused-public`,
  `placeholder-docstring`, and `foreign-exception`. Each measurement finding has `path`,
  `line`, `name`, `rule` and `message`. `not_measured` rows give the input `path` and
  `reason`. Production files may only reference public symbols of another source file.
  Tests may reference private symbols in the code they exercise. Test references do not
  turn an otherwise internal Python function or class into an export. Python exception classes
  must descend from the declared root, with the root itself exempt. A placeholder docstring
  uses only words from its symbol's name after lowercasing and dropping punctuation and
  `return`, `returns`, `the`, `a`, `an`, `of`, `for`, `to` and `and`. The name
  splits at underscores and case changes.
* The shipped Ruff configuration enables `FBT`, `PLR0913` with a five-argument limit and
  `D100`–`D103`. The argparse boundary in `quality_gate/cli.py` has a per-file `D103`
  ignore. Overloads and dataclass constructors follow the regular keyword-only Boolean rule.
* `python_tests` requires a one-group `tests_pattern`; `skipped_pattern` is
  optional, has one group, and is only valid with `tests_pattern`. Both are
  searched with `re.MULTILINE` over combined stdout and stderr.
* The `{python}` token expands to the gate's `covrun.py` under the current
  interpreter with a fresh data directory, the source root, the pinned coverage
  install, the gate-owned coverage configuration path and the registry
  directory.
* A command check may also declare `tests_pattern` and `skipped_pattern`.
  It then has `tests` evidence and counts executed tests the same way:
  `executed = ran - skipped`, and zero executed tests fail.
### Path scope

Declare a check such as `[checks.path-scope]` with `adapter = "path_scope"`,
`tier = 1`, and `enforcement = "enforced"`. Assign its ID through `[classes.NAME].checks`.
The adapter supplies static evidence in the detail layer with metric version `path-scope/1`
and a zero-finding threshold. The standard profile makes it optional.

The check scans regular text files in the selected inventory classes. Paths in a user
directory under Linux's `/home` or macOS's `/Users`, or in the Linux root user's home, fail.
An absolute path equal to or inside the checkout's real path also fails. A relative path
with a parent segment fails if it resolves outside the checkout from the directory of the
file that contains it. The standard system paths `/dev/null`, `/bin/sh`, `/usr/bin/env`,
and `/tmp`, and URLs of the form `scheme://…`, are allowed.

`test_classes` is an optional array of declared class names and defaults to empty.
In those classes, only absolute checkout paths fail. Home-root paths and escaping relative
paths are allowed.
With `--diff-base REV`, the adapter judges only added lines, including all lines in new files.
With no diff base, it scans the whole selected tree.

Each finding includes `path` for the source file, the one-based `line`, the offending
`literal`, `locations`, and the `message`.

    FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable

### Test cost

`test_cost` consumes the existing result of every earlier check producing `tests` evidence.
Set optional `requires` to limit it to one earlier suite check. Each test's cost is its CPU
seconds divided by the median CPU seconds of all tests measured by the check in the same run,
across suites. Set `max_test_cost_medians = 2.0` to allow twice the check median and optionally
`max_new_test_cost_medians = 1.0` to allow up to the check median for new tests. Both values
must be finite and nonnegative, and the new-test ceiling must be at most the required general
ceiling. `baseline` is an optional path. This is a maximum-direction ratchet in the detail
layer. `enforcement = "advisory"` reports violations,
and `enforcement = "enforced"` requires each measured case to satisfy its limit or valid bound.

Use `metric_version = "test-cost/3"` and set each reasoned baseline bound in check medians.
To migrate, replace `max_test_cpu_seconds` with `max_test_cost_medians` and
`max_new_test_cpu_seconds` with `max_new_test_cost_medians`, set the values in check medians,
and re-record any baseline. The historical comparison reports the metric version change and
skips comparing the bounds across versions. An entry's `subject` is
`SUITE:TEST_ID`, where `SUITE` is the producing check ID and `TEST_ID` is its native case ID.
For a repeated case within a suite, its highest measured CPU time counts once in the check
median and is used to calculate its cost. Pruning removes resolved entries and keeps surviving bounds
unchanged because CPU measurements can vary between runs on the same tree. Skipped,
uninvoked and unmeasured cases preserve their entries.

The optional new-test ceiling uses native IDs collected on the judged diff base
(`--diff-base`). A changed implementation of an existing test keeps the general
ceiling. With no diff base the general ceiling still applies. The check runs no additional tests.

`measurement.median_cpu_seconds` is the check median, or null when there are no CPU measurements.
A zero median leaves the check `not measured` with a reason naming the check.
`measurement.suites` lists each suite, its `status` (`measured` or `not measured`), reason,
`measured_tests` count and known `unmeasured_tests` case IDs.
A suite with no measured tests reports `not measured` with a reason naming the suite.
`measurement.slowest_tests` contains up to ten rows ranked by `cost_medians`, with suite,
case ID, baseline subject, `cpu_seconds` and `wall_seconds`. Each
finding includes the same cost and timing fields in its `measurement`.
`measurement.new_test_scope` is null when the optional ceiling is unset and otherwise carries
the base commit or a reason it could not be measured. A missing CPU counter yields absent CPU
evidence. A check with unusable suite evidence reports why it could not measure that suite.

### Coverage and complexity

* `python_crap.requires` names an earlier `python_tests` check. Anything else
  is a configuration error.
* `mutation` replaces the `python_mutation` identifier, which is an unknown adapter.
  It measures Python, Emacs Lisp, and shell through the language registry. It requires `base` and has no `baseline` key. `scope`, when present, is
  `changed`; `mutant_seconds` (default 10), `function_mutants` (default 20) and
  `run_seconds` (default 300) are positive integers. Each mutant is a single source span
  replacement in a repository copy. `requires` names an earlier test-producing check.
  The gate's shipped policy contains no checks using this adapter. `make mutation` runs the
  gate's Python, Emacs Lisp, and shell mutation tests on demand.
  For Emacs Lisp this is an ERT suite from `elisp_tests`. Shell uses the required suite
  in any language and reports functions with neither a test reference nor observed reach.
  Python uses the named `python_tests` check or falls back to discovery when `requires`
  is omitted. `test_runner` is `unittest` by default. The copied repository root is on the
  isolated unittest interpreter's import path. Test homes and temporary directories are created
  alongside the copied tree so fixture repositories can discover their own configuration.
  Set it to `pytest` to require verified collection and test execution in both copied trees.
  A strict subset ranked by explicit module and symbol use can run first. References to the exact
  changed function rank ahead of references to other symbols. When directly bound calls inside
  unique top-level `test_` functions support a smaller cohort, the preferred run can use
  `file.py::test_name` selectors. It verifies the copied files and function families and retains
  all their parameter IDs. A mutant that passes the preferred tests runs against the full file
  selection with its own verified original. Within a pytest mutation
  measurement, functions in the same module can reuse a passing original for the identical ordered
  cohort. Pytest originals and mutants run in fresh copies from the same snapshot. Source bytes used
  for selection must match the snapshot. `mutant_seconds`
  bounds each child invocation, and `run_seconds` includes both cohorts, copying and cleanup.
  Python flips comparisons and `and`/`or`, negates conditions, changes return values, deletes
  statements, increments integers and empties strings. A deletion that turns a retained local read
  into a global lookup with no apparent fallback is reported as `not generated` and leaves its slot
  available in the function's sample. This rule applies when the compiler scope of a module-level
  function or a method of a module-level class can be matched and the source gives no indication of
  dynamic namespace access. A deletion can still be measured when another local binding remains or
  a module or builtin binding can supply the value.
  Emacs Lisp swaps `<`/`<=`,
  `>`/`>=`, `=`/`/=`, `eq`/negated `eq`, and `and`/`or`, drops `not`, swaps
  returned `t`/`nil`, and increments integers. Shell swaps `-eq`/`-ne`, `-lt`/`-le`,
  `=`/`!=`, `-z`/`-n`, `&&`/`||` and `exit 0`/`exit 1`, and drops `!`.
* `shape` replaces the `python_shape` adapter identifier. It requires `base` and `crap_check`
  and has no `baseline` key. `scope` is `changed` or `tree`. `crap_check` names a `python_crap`
  or `elisp_crap` check whose `threshold`
  is CPF's limit; `max_chain` is an integer of at least 1; `clone_min_tokens` is 20-49;
  `clone_similarity` is a finite number in [0.5, 1.0]. An unknown or invalid value is a
  configuration error, never a skipped rule.
  The registry provides Python facts through `ast`, Emacs Lisp facts through the batch Emacs
  reader and shell facts through pinned shfmt. Python test functions and Emacs Lisp
  `ert-deftest` bodies supply direct-test references. Shell uses the suites declared by the
  policy's shell test class. With no registered shell test-suite driver, shell functions have
  no direct test. The metric version is `python-shape/1`.
  UNCALLED accepts an outside production call, a direct test, or a function value reference
  in production or test code. A definition and references inside it supply no use
  evidence. Python value references include non-callee names or attributes in arguments,
  registry or mapping entries, assignments and return values. In Emacs Lisp, every occurrence
  of a function's symbol outside its own definition counts, including occurrences in quoted
  data, `pcase` patterns and property lists. Comments and strings supply no use evidence.
  Shell has no function values. CPF skips a helper with a value reference outside its own
  definition because the reference can introduce another caller. A direct callee occurrence
  counts once as a call. PTW-SU and SCC use call-site counts.
  With `scope = "changed"`, a policy base that resolves to HEAD on a clean tree leaves
  the check unmeasured when the caller omits `--diff-base`.
  The result has `execution: "not_run"`, `outcome: "unsupported"`, `satisfied: false`,
  no `measurement` field, and the reason
  `no change from HEAD to judge on a clean tree; pass --diff-base`.
  The gate rejects the run, including when shape is advisory. An explicit base with an
  empty diff passes and records the commit and zero changed definitions in the measurement.
* `elisp_crap.requires` names an earlier `elisp_tests` check. Every file selected
  for CRAP must belong to a class that also lists that test check.
* `elisp_crap.decision_rules` is an optional table overriding the
  [Emacs Lisp default decision rules](../README.md#emacs-lisp-crap). Its only keys
  are `branch`, `operands`, `cond`, `bindings`, `handlers`, `case`, `loop`,
  `loop_clauses` and `catch_all`. Each value is an array of non-empty, printable
  symbol-name strings without whitespace. A supplied array replaces that list;
  omitted lists retain their defaults and empty arrays are allowed. The first
  seven keys select forms for the corresponding counting algorithms; a form
  must occur in only one of those families. `loop_clauses` selects top-level
  conditional loop keywords, and `catch_all` selects final clause heads exempt
  from `cond` and `case` clause counts (default `t`, `_`, `otherwise`). Entries
  must be unique within each array; auxiliary lists may overlap form families.
  Unknown keys, wrong types, invalid names and duplicate assignments are
  configuration errors naming the key and offending entry. For example,
  `decision_rules = { branch = ["if", "my-branch"] }` replaces the entire
  branching list with those two forms, retaining every other default list.
  Without this key, scores are unchanged.
* `shell_crap` measures Bash functions and top-level statements using the pinned shfmt
  parser and Bash xtrace from an earlier `python_tests` check named by `requires`.
  Every selected file's class must list both checks. The finite `threshold` defaults
  to 6. An optional `baseline` must name an existing baseline file. If the test
  check did not pass, the outcome is `unsupported` and the reason is
  `coverage unreliable: CHECK did not pass`.
  The test check runs its suite once with `BASH_ENV` set for its children to a private
  copy of `quality_gate/shell_trace.sh`. Bash runs that file to set the source path
  and line in `PS4`, redirect xtrace through `BASH_XTRACEFD` to a per-run evidence
  file and enable tracing. Xtrace is kept out of suite stdout and stderr.
  A selected file with no Bash trace is `not measured`, with its shebang in
  the diagnostic if present. This includes scripts run under `sh` or `dash`.
  A check with no measured subjects is `unsupported`.
* `lint` is a `detail` check with threshold 0 and an optional `baseline`
  using metric version `lint/1`. It selects files from the classes listing it
  and uses the language registry. Python runs pinned Ruff with an explicit
  config path and JSON output. `ruff_config` optionally selects a root-level
  `ruff.toml`, `.ruff.toml`, or `pyproject.toml`. When Python inputs are
  selected, the filename must appear literally in `[protect] paths` and name
  a regular TOML file. `pyproject.toml` must contain `[tool.ruff]`. An explicit
  config must be self-contained and cannot use `extend`. Omitting `ruff_config`
  uses `ruff.toml`. Emacs Lisp runs batch byte compilation and Checkdoc.
  The optional `load_path` lists repository-relative directories in lookup
  order, `emacs` selects a command or path, and `budget_seconds` is a positive
  integer. The defaults are an empty load path, `emacs` and 900 seconds.
  With a trusted policy, baseline resolution uses the policy root and
  `load_path` validation uses the candidate tree.
  A tool that cannot run or produces malformed output fails with its name and
  input paths. A tool that reports zero diagnostics passes. An empty file
  selection fails.
* Lint's `measurement.diagnostics` lists the `path`, `line`, `rule` and
  `message` of each diagnostic. `measurement.not_measured` lists inputs
  without a driver, including shell paths with reason `bash: lint not measured`.
* `types` belongs to the `interface` layer and measures Python with pinned mypy
  1.18.2 in strict mode. The gate loads only the four verified tool packages
  into isolated Python. The threshold is zero and the adapter accepts no baseline.
  Its measurement uses the same diagnostic and unmeasured fields as lint, with the
  mypy error code in `rule`. Calls to `typing.cast` use rule `cast`. Calls to `getattr`
  or `hasattr` with a string-literal attribute name use rule `dynamic-attribute`.
  Bash and Emacs Lisp are reported as `types not measured`.
  A launch or parse failure names mypy and the input paths. At the next gate pin
  bump, Python consumers must add an enforced `types` check to their Python classes.
* The `elisp_compile` and `elisp_checkdoc` adapters were removed. Policies
  that use them fail to load with the standard unknown-adapter error.
  Check IDs are consumer-chosen. Use an entry with `adapter = "lint"`,
  list its ID in the affected classes, and move the Elisp `load_path` there.
* `verification.requires`, when present, names an earlier test-producing
  check: a check whose parsed evidence includes `tests` (`python_tests`,
  `elisp_tests`, or `command` with `tests_pattern`). Without it the adapter
  uses every earlier check with that evidence. A reference to a check that
  produces no tests is a configuration error naming its id and adapter;
  for a command it also identifies the missing `tests_pattern`.
* A policy must list every `python_crap` check before every `verification`
  check: loading one that does not is a configuration error naming both
  checks, because verification counts the exclusions of every CRAP check.
  Checks run in policy order, so a full run and an `--only` selection run
  every prerequisite before the check that needs it.
* A baseline path must name an existing file and must be used by exactly one
  check. A key naming a missing file, or two checks naming the same resolved
  path, is a configuration error naming the check, the key and the path. A
  check with no debt has no key, so a refusal means the path is wrong rather
  than the debt gone. A consumer whose policy still names a missing file must
  first update to a gate where the key is optional, then delete the key, and
  only then take this version.
* Every class named by a rule and every check named by a class must exist.
  Every code class must list at least one check.
* `[[not_applicable]]` entries are the explicit, reasoned exemption for a
  class and required tier. A missing entry is an unsatisfied obligation, not a
  configuration error.
* `[protect]` has one optional key, `paths`, a list of repository-relative
  paths or `fnmatch` globs. It is the caller's protected-input list for
  `check --policy-from DIR`; without that option it is parsed and ignored. The
  list used by a trust run always comes from `DIR`.

### Standard profile

The gate validates the effective policy against the languages detected in the tree it measures.
The profile is defined in [`quality_gate/profile.py`](../quality_gate/profile.py). An enforced
coverage requirement means a check for the adapter must select files of each applicable detected
language with enforcement set to `enforced`.
Ordinary check selection comes from `[classes.NAME].checks`. The module graph uses
`[checks.ID].classes`. The module tree and folder interface checks measure the whole tree.
Repository-wide requirements without a language condition apply to every consumer.

| Adapter | Required | Languages or scope | Standard threshold |
| --- | --- | --- | --- |
| `api_shape` | Yes | Python, Emacs Lisp | 0 |
| `clones` | Yes | All | 0 findings, `min_tokens` at most 50 |
| `command` | No | Consumer-defined | — |
| `comments` | Yes | Python, Emacs Lisp, Bash | 0 |
| `compat_shims` | Yes, detector | Python, Emacs Lisp, Bash | 0 |
| `dead_code` | Yes | Python | 0 |
| `domain_model` | No | Python, Emacs Lisp | — |
| `elisp_crap` | Yes | Emacs Lisp | 6 |
| `elisp_tests` | Yes | Emacs Lisp | — |
| `env_surface` | Yes | Python, Emacs Lisp, Bash | 0 |
| `fails_first` | Yes | Python, Emacs Lisp | 0 |
| `lint` | Yes | Python, Emacs Lisp | 0 |
| `module_contracts` | Yes | Repository | — |
| `module_graph` | Yes | Python, Emacs Lisp, Bash | 0 |
| `module_tree` | Yes | Python, Emacs Lisp, Bash, across the whole tree | 0 |
| `tree_edges` | Yes | Python, Emacs Lisp, Bash, across the whole tree | 0 |
| `names` | Yes | Python, Emacs Lisp | 0 |
| `python_crap` | Yes | Python | 6 |
| `mutation` | No | Python, Emacs Lisp, Bash | 0 |
| `parallel_variants` | No | Python, Emacs Lisp | 0 findings |
| `path_scope` | No | Selected text files | 0 findings |
| `shape` | Yes, detector | Python, Emacs Lisp, Bash | 0 findings, `max_chain` at most 6, `clone_min_tokens` at most 30, `clone_similarity` at most 0.95 |
| `python_tests` | Yes | Python | — |
| `secrets` | Yes | Repository | — |
| `shell_crap` | Yes | Bash | 6 |
| `source_chars` | Yes | All | 0 |
| `speculative_generality` | Yes, detector | Python, Emacs Lisp, Bash | 0 |
| `surface_owner` | Yes | Python, Emacs Lisp | 0 |
| `swallowed_errors` | Yes, detector | Python, Emacs Lisp, Bash | 0 |
| `types` | Yes | Python | 0 |
| `untyped_interior` | Yes | Python | 0 |
| `variant_dispatch` | Yes, detector | Python, Emacs Lisp, Bash | 0 |
| `verification` | Yes | Python | 0 |

Detector rules require enforced coverage when `ALARMS` records reviews for that adapter on at least
two distinct repositories and none of its reviews is open. Until then, any configured advisory or
enforced check of that adapter satisfies the coverage requirement. If no check is configured, the
load error says the profile requires `a {adapter} check`.

Each `ALARMS` record is a review of one detector on one repository. It gives the adapter, repository
name, review date, `findings`, `false_alarms`, and `fixes`. Each fix gives the gate commit and the
unittest ID that reproduces the false alarm, such as `test_x.Class.test_name`. A review is open when
`false_alarms` is positive and `fixes` is empty. A nonempty `fixes` list marks the review's false
alarms fixed. Add a record when a new false alarm is found and leave it open until a fix with a
reproducing test is recorded. The gate's tests verify that every recorded test ID resolves.

For an enforced coverage requirement, a missing check, an advisory check, or a class assignment
that covers none of a detected language's files causes a load error naming the adapter and, when
applicable, the language and file count. A threshold looser than the standard causes a load error
naming the check, its value and the standard. Use a baseline for existing debt. The shell has no
registered lint driver.
The comments adapter also reads selected Make, TOML, and YAML files.

When upgrading the gate pin, every consumer must declare an enforced `secrets` check and install
the pinned Betterleaks scanner. Consumers with detected Python files must also declare an enforced
`dead_code` check and assign it to classes that select their tracked production Python files.
Consumers with Python or Emacs Lisp must declare an enforced `names` check, assign it to
the relevant classes, and supply the shared `[names]` table. These requirements apply to the editor
repository on its next pin bump.

With `--policy-from`, the gate applies the profile to the trusted policy against the candidate
inventory. The profile applies only to the policy judging the current tree. Layer-order comparisons
load historical inputs according to the [fixed debt burn-down order](#fixed-debt-burn-down-order).

A class-scoped check with zero selected files reports `not_applicable`, with `0 files` in its
reason and `measurement.files = 0` in JSON. This outcome contributes no evidence and does not block
the decision by itself. The success summary counts it separately, for example
`check: passed with 1 not applicable`. A required check with an empty selection fails when its
covered languages are present. The reason names the selected classes and the inventory file counts.
Suite checks run their configured test commands or suite files. The profile still requires an
enforced suite check assigned to each applicable suite language present in the inventory.

### Dead code

A `dead_code` check measures the tracked production tree, even in an affected
run. Add its check ID to the classes whose definitions it should examine. The
metric `dead-code/1` supplies static evidence and produces a finding of `1`
against threshold `0` for each supported definition with no production consumer.
Baseline and finding subjects use `PATH:qualified_name`. Coverage and test-only
references supply no consumer evidence. Files under `tests/`, files named
`test_*.py` or `*_test.py`, and untracked files are excluded from the consumer scan.

The supported definitions are unique, private Python functions with simple
signatures. This covers functions defined directly in a module and those defined
directly inside a module-level function. Signatures can have literal defaults
and literal annotations. Public names, special methods, decorated definitions,
methods and functions in other scopes are outside the measured syntax. The check
follows possible references from production statements, including imports,
attributes, callback registration and literal symbol names. A group of functions
that only reference each other has no such root. Same-spelled references are
conservative and can retain multiple definitions. Tracked production code in
other languages and recognized manifest files can also retain a module-level name
by spelling it explicitly.

The JSON measurement lists recognized namespace and frame access, ambiguous
definitions, exclusions and the number of definitions outside supported syntax.
Recognized indirect module or frame access, such as passing a module object to
an unknown caller, can leave definitions without a visible production consumer
ambiguous. In a module with possible local reflection, same-file name loads
still provide positive evidence when the name has no other visible binding.
Literals, unrelated modules and calls reached only from ambiguous definitions
do not establish this evidence. Ambiguous definitions appear in the measurement and leave their
existing baseline subjects unmeasured. When the check selects Python source
files and measures zero definitions, it reports `not measured` with the reason
and rejects the gate run. Invalid production Python input is a check error.

Declare native-only paths with a repository-relative pattern and a nonblank
reason. Both fields are required. Patterns use the same case-sensitive matching
as publication trees. Matching tracked paths remain production consumers and
appear in `measurement.native_only_paths` with their reasons.

```toml
[checks.dead]
adapter = "dead_code"
tier = 1
enforcement = "enforced"
native_only = [{ pattern = "src/native/*.py", reason = "Qualified on the device backend" }]
```

### Hygiene path policy

`[[hygiene.publication_trees]]` declares a repository-relative path pattern and
a nonblank reason. Names match case-sensitively against the full path with
`fnmatchcase`, so `*` spans subdirectories. Duplicate patterns are invalid.
The policy permits tracked ignored files matched by a declaration. It leaves
Git's ignore and staging behavior, file classification, and size and type
checks in force. Tracked ignored files outside the declarations fail hygiene.

`[hygiene].forbidden_paths` lists optional path patterns with the same matching
semantics. Both pattern forms reject empty, `.` or `..` components and NUL
characters. Forbidden paths fail for tracked and stageable files, including
inside a publication tree. Both settings follow the selected trusted policy
when using `--policy-from`.

### Python import roots

Set the top-level key `python_import_roots = ["src"]` when `src/pkg/mod.py` is imported as
`pkg.mod`. It takes a nonempty ordered array of unique, canonical repository-relative directory
paths. Use `.` for the repository root. It defaults to `["."]`. Roots must exist as directories
without symlink components when the analysis runs.

The module graph, module tree, and module contracts search those directories
in order for absolute imports and then search the importing file's directory. A relative import
starts from the package containing the importing file under its most specific configured root.
When no configured root contains the file, relative imports resolve from the file's own directory.
Python mutation uses names relative to the same roots to associate test imports with changed
production functions. This setting controls static analysis. Test imports at run time use the
suite's own setup.

A package initializer has its package's dotted name and its explicit `.__init__` import name.
A file can also have multiple dotted names when configured roots overlap. Graph extraction and
mutation fail when two files in their inputs provide the same dotted name.

### Module graph policy

The `module_graph` adapter requires `classes`, a nonempty array of inventory class names.
It reads supported Python, Emacs Lisp, and Bash files in those classes. The optional
`suites` and `programs` arrays contain case-sensitive `fnmatch` patterns for
repository-relative paths and default to empty arrays. The fixed maximum threshold is zero.
An optional `baseline` uses metric version `module-graph/1`.

A Python `from P import N` edge points to `P.N` when that module is in scope and
otherwise points to `P` when it is in scope. Each measured alias uses the import
statement's start line. The graph measures only edges between measured files.

Emacs Lisp `load` and `load-file` resolve `(expand-file-name "filename" BASE)`
when `BASE` has a unique top-level `defconst`, `defvar`, or `defcustom` in
the same file or a measured file brought in by a top-level literal feature
`require` with a unique provider. Its initializer must be
`(file-name-directory load-file-name)`, the same form with
`(or load-file-name buffer-file-name)` or
`(or load-file-name byte-compile-current-file)` as its operand, or an
`expand-file-name` of a literal relative directory using one of those forms.
The graph uses the defining file's directory, normalizes the paths inside the
checkout, and applies the usual `load` suffix rules or exact `load-file` lookup.
Calls at top level produce `path-load` edges. Calls in positions recognized for
deferred `require` produce `deferred-path-load` edges. Graph consumers can follow
both kinds to find suites that reach a changed file. Computed operands, shadowed
or ambiguous bases, absolute bases, paths that escape the checkout, and missing
or ambiguous measured targets produce located unresolved rows.

The file graph adds a `sourcer-call` reverse edge when a shell or Emacs Lisp library
calls a statically named function whose only measured definition file is its direct loader.
Shell loaders use `source` or `.`, and Lisp loaders use `require`, deferred `require`,
`load`, or `load-file`. Python has no reverse call edge. The row's `line` is the call
line and `target_line` is the definition line. A cyclic component with such a pair
shows that pair as its cycle witness, with both coordinates in the finding's
`locations`. The reverse edge participates in the module graph's cycle and fan counts.

### Module tree policy

The `module_tree` adapter measures the entire supported inventory, including files in
classes whose `checks` array omits it. It measures those paths whenever selected,
including with `--base` or `--only`. It reports static evidence with complete finding
locations, metric version `module-tree/1`, and a fixed maximum threshold of zero. The
optional `baseline` path uses the standard baseline format. Only the common check
fields and `baseline` are accepted. Specify `direction = "max"` or omit it.

A tree finding represents a distinct cyclic file edge, including a self-loop.
Directory cycles and ordinary unresolved evidence are advisory. Module interfaces,
allowed dependencies, and capabilities are configured through module contracts.

### Folder interface policy

`tree_edges` measures the same supported inventory as `module_tree`, including on targeted
runs and when classes omit the check. It reports static evidence with complete finding
locations in the `architecture` layer. Its metric version is `tree-edges/1`, with a fixed
maximum threshold of zero and an optional `baseline` path. Use `direction = "max"` or omit it.

Every folder containing measured sources directly or transitively has an interface.
It exposes Python `__init__.py` and measured files whose name or stem matches the folder
basename. The checkout directory supplies the root folder name. Exact paths from
`[modules.*].entry_points` replace the convention in their containing folders. A module
whose key is a repository-relative folder path can expose descendants of that folder or
declare an empty interface. Each folder crossed on the way to a descendant must expose
that target. `.` is the root's policy key.

Each finding has a value of 1. A bypass finding represents a distinct source, target,
dependency kind, and first bypassed folder. Its `location` describes the source path and
lines, target, and interface, with `no entry points` for a closed interface. Its
`measurement` records `rule`, `folder`, `source`, `target`, `interface` (sorted entry point
paths), and `occurrences` (resolved file edges).

| `rule` | Diagnostic |
| --- | --- |
| `subtree-internal` | `a/x.py:1 -> b/internal/z.py bypasses subtree b interface (b/__init__.py)` |
| `ancestor-internal` | `a/child/x.py:2 -> a/helper.py bypasses ancestor a interface (a/__init__.py)` |
| `folder-cycle` | `Folder cycle [a, b] via a/x.py:1 -> b/b.py (b interface: b/b.py), b/x.py:1 -> a/a.py (a interface: a/a.py)` |

Test paths and configured suite paths are exempt from the two bypass rules. Folder cycles
include every resolved edge, including edges from tests and between entry points. The
check uses the module tree's directory rollups and reports each distinct cyclic folder
component once, at its first depth. Cycle `measurement` has `rule`, sorted `component`, an
`interfaces` map from folder to sorted entry point paths, and every cross-folder edge
occurrence within that component. The check-level `measurement.value` is the number of
findings before applying the baseline.

### Static dependency extraction

Graph, tree, folder interface checks, and module contracts use the same extraction. Completed
evidence can be reused when their
sorted Python, Lisp, and Bash partitions and effective Python roots match. Inventory
supplies membership and language classification. Configured graph uses its policy
classes, module contracts use resolved ownership paths, and tree uses the whole
supported inventory. Dispatching a configured check other than graph or
tree invalidates completed extraction and diagnostic reuse. Later consumers reread source
bytes from the same inventory. Inventory or language changes require a new invocation.

The supported dependency forms and their operands are described in the [module graph
guide](../README.md#module-graph). Each recognized occurrence produces an edge or
located unresolved evidence within the measured scope. Measured Python imports preserve
aliases. Bash source words are proved against pinned shfmt output and the original bytes.
Positioned Emacs forms use static, measured-name lookup with lexical path normalization
for `load` and `load-file`. Runtime dispatch and expansion, runtime search paths and
working directories, arbitrary Lisp evaluation, unrecognized forms, and endpoints
outside the measured inventory are outside static resolution.

A valid Emacs preparation or reader refusal replaces a file's outgoing evidence and
providers with one located refusal. Incoming literal path edges may still resolve.
A computed Python dynamic import produces a refusal at the call site. Other imports
in that file remain measurable. Refusals block module contracts and limit the tree's measured baseline domain. Inventory
or policy failure can prevent extraction. Binding runs over all current files and includes unresolved
lookup operands. Graph,
tree, folder interface checks, and module contracts evaluate their rules over the reconstructed graph.

### Untyped data boundaries

The `untyped_interior` adapter selects files through the classes that list its
check ID. It supplies `static` evidence and complete finding locations in the
`interface` layer, with metric version `untyped-interior/1` and a fixed maximum
threshold of zero.

```toml
[checks.untyped-interior]
adapter = "untyped_interior"
tier = 1
enforcement = "enforced"
boundary = ["src/input.py"]
sources = ["json.loads", "tomllib.load", "argparse.ArgumentParser.parse_args"]
```

* `boundary` is an array of exact repository-relative Python module paths. The
  Python reader exempts those files from both rules.
* `sources` is an array of dotted Python function or method names.
* `baseline` is an optional path to a [reasoned baseline](#baseline-files).
  Subjects bind a file, finding code and stable expression identity. Each bound
  covers the count of matching occurrences in that file.

Both lists are required and may be empty. Omitting either produces a configuration
error identifying the missing key. `object-annotation` flags a parameter, return
or variable annotation containing bare `object`. `untyped-source` flags a call
to a configured source. Emacs Lisp and Bash report `not measured`.

### External surface ownership policy

The `surface_owner` adapter measures the production files in the code classes
that list its check. It belongs to the architecture layer and uses the
registered Python AST and batch Emacs Lisp readers.

```toml
[checks.surface-owner]
adapter = "surface_owner"
tier = 1
enforcement = "enforced"
```

| Role | Python | Emacs Lisp |
| --- | --- | --- |
| `command` | The first program in a literal argv passed to a `subprocess` launch or to an `os.exec*` call. | The program argument of `call-process`, `process-file`, `start-process`, or the literal `:command` argv of `make-process`. |
| `state path` | A literal passed to an open operation, or the last literal segment of a `Path(...)` or `/` expression used for file I/O such as `read_text` or `write_text`. | A literal passed to `find-file-noselect`, `insert-file-contents`, or `write-region`, including a filename joined through `expand-file-name`. |
| `data format` | A string value for a literal `schema` or `version` key in a dict. | A string value for a literal `schema` or `version` key in an alist. |

The same literal in different roles denotes different surfaces. Test files
are excluded, including configured Emacs Lisp suites. Literals used only in
messages do not match any role. Each selected shell file appears in
`measurement.not_measured` with its `path` and the reason
`bash: surface owner not measured`. Commands are part of shell syntax.

The state-path readers follow simple Python assignments and Emacs Lisp `let`
and `let*` bindings to the literal used for file I/O.

The check emits one finding per role and literal shared by multiple files.
The message has the form `command 'git': ... at first.py:12, second.el:8`.
The finding includes `measurement.role`, `measurement.literal`, and every
matching `locations` range. Its `value` counts the production modules beyond
the first owner. An optional `baseline` uses metric version `surface-owner/1`
and the reported subject, for example `command 'git'`. Its bound limits how
many additional modules may share that surface. Subjects escape colons as
`\x3a` because the baseline reader uses colons in file-qualified subjects.

### Environment access policy

The `env_surface` adapter reads all files in the classes that list the check.
Its optional `allow` array defaults to empty. Each entry specifies exactly one
nonempty `name` or `prefix` and a nonempty `owner`. Names and prefixes match
case-sensitively. The optional `allow_computed_python` defaults to false. When true,
the check still reports computed Python environment mappings and writes and enforces
named accesses and unresolved keyed reads. This policy allows `HOME` and names
beginning with `XDG_`.

```toml
[checks.env_surface]
adapter = "env_surface"
tier = 1
enforcement = "enforced"
allow = [
  { name = "HOME", owner = "POSIX" },
  { prefix = "XDG_", owner = "XDG Base Directory" },
]
```

The Python AST driver reads `.py` files and Python shebang scripts. The Emacs
reader handles `.el` files in batch mode. Shell sources use the inventory language
and the shared pinned shfmt JSON parser. A selected file without a driver or
with a reader error fails the check and appears in its reason. A shfmt JSON
schema mismatch identifies the mismatched field.

The Python reader follows direct local aliases such as `env = os.environ` and resolves
module-level string constants with a single binding.
A wildcard import from `os` produces a computed finding at the import line.

The Python reader reports literal child-environment overrides as writes at
their source lines when a function assigns a mapping to a local name and
immediately passes that name as `env=` to a recognized subprocess call.
The mapping can be a dictionary literal with one `**os.environ` unpack,
an argument-free `os.environ.copy()`, or a builtin `dict(os.environ, ...)`
call with explicit keywords. The inheritance itself adds no finding.
Computed keys, competing bindings, and references that can escape the
assignment and call retain the existing computed inventory behavior.

The Emacs Lisp reader reports `getenv` reads, `setenv` writes, and one
write per binding in `with-environment-variables`. It reports writes to
`process-environment` through `add-to-list`, `push`, `setq`, and `let` or
`let*` bindings. Other references to `process-environment` are reads. A
literal `NAME=value` supplies the name. A reference to `initial-environment`
produces a computed read of the entire environment.

Shell writes include `export`, `declare -x`, `typeset -x`, command-prefix
assignments, and named assignments passed to `env`. A named parameter expansion
is a read if the name is unassigned across the measured shell files and absent
from Bash's [Shell Variables table](https://www.gnu.org/software/bash/manual/html_node/Shell-Variables.html).
`printenv NAME` is a read regardless of those exclusions. Bare `env` and
`printenv` produce computed reads. The analysis is static and does not cover
`eval`, computed `declare` operands, or writes from `printf -v`.

### Source comments policy

The `comments` adapter reads every file in the classes that list its check.
It accepts the common check keys and an optional `baseline`, and uses a fixed table of
[tool-required lines](../README.md#source-comments).

```toml
[checks.comments]
adapter = "comments"
tier = 1
enforcement = "enforced"
```

`quality_gate/languages.py` resolves measurement functions for comments, shell
environment access, swallowed errors, names, module edges, CRAP, and native suite discovery,
selection, and result translation. The driver table in
`quality_gate/adapters.py` binds one immutable record per supported language and supplies
the registry through the run context. A `None` entry
marks an unavailable measurement.
A check that requests it reports the language and measurement as unmeasured.

To add a source language, bind one record and add its measurement module.
Update the inventory classification tables in `quality_gate/files.py` for any new
suffixes or interpreters. Declare the new module and the composition module's
allowed dependency on it in the gate's module map. The adapter passes the registered
functions to the existing checks. Direct imports from checks into the driver
modules fail the gate's module dependency rules.

The comments, swallowed errors, compatibility shims, module graph, and clone
adapters use the language recorded by inventory. For regular files, inventory takes the first-line shebang interpreter
after any `env` launcher and options, uses its basename, and strips trailing
version digits, including dotted versions. If that name matches a configured
`[code].shebangs` pattern, inventory uses its interpreter family when the
name is in the family table.
The shell family includes `sh`, `bash`, `rbash`, `dash`, `ksh`, `mksh`, and
`posh`. The Python and Emacs Lisp families use `python` and `emacs`,
respectively. The suffix decides the language when the interpreter is unmatched
or outside the family table. For example, a `.sh` file with a configured `zsh`
shebang still uses the shell driver. An eligible extensionless symlink
to a regular file with a configured Python shebang uses the Python driver.
Inventory resolves such a symlink's language when a check selects it for
language dispatch and caches the result for the rest of the run. Inventory
leaves unselected symlink targets unopened. Language precedence is
independent of which checks a class lists.

The comments adapter recognizes `Makefile`, `GNUmakefile`, and `.mk` as Makefiles,
`.toml` as TOML, and `.yml` and `.yaml` as YAML when inventory has no language
for the path. The Makefile driver inventories Make
comments outside recipes and literal shell comments in recipes, including
recipes following a target's semicolon. It reads source without expanding Make
variables. The TOML driver reads `#` outside basic, literal, and multiline
strings. The YAML driver reports full-line and trailing comments and preserves
hashes inside quoted and block scalars or within plain scalars such as URL
fragments. As with other inputs, YAML files are read only when their class
lists the comments check.

The shared `quality_gate/shell_syntax.py` module feeds source bytes to the
pinned shfmt from the tools directory on stdin with `--to-json` and
`--filename` in Bash mode. It validates the caller's declared JSON fields and
checks the remaining deadline before launch and after decoding. The comments
driver reads `Hash.Line` and `Text` from every object with a `Hash` key and
treats omitted `Text` as an empty comment body. The shell exception applies to
a line-1 shebang that matches the allowed form.

Any forbidden comment, parser error, timeout, or selected file without a driver produces
an outcome of `fail`. The reason includes each finding and each file error,
sorted by repository-relative path and line. File errors sort at line 0.
A complete scan with zero findings passes.

### Names policy

`names` is a static check in the `interface` layer. It uses metric version
`names/1`, a fixed maximum threshold of zero, and the common check keys.
The adapter accepts no baseline. All configured `names` checks share one
top-level policy table. Both keys are required when the adapter is configured.

```toml
[names]
banned = ["x", "tmp", "temp", "data", "obj", "res", "val", "ret", "foo", "bar", "baz", "l", "s"]
min_length = 2

[checks.names]
adapter = "names"
tier = 1
enforcement = "enforced"
```

`banned` is a case-sensitive array of strings. `min_length` is a positive
integer. The adapter measures the source spellings of Python and Emacs Lisp
bindings. It exempts comprehension and loop targets at their binding sites
and the discard name `_`. It compares banned names both as spelled and
after trimming surrounding underscores, and counts length after trimming.
Python's separate lint check uses Ruff's `N` selection in the shipped
`ruff.toml` for pep8-naming.

The Emacs Lisp driver checks explicit global definitions for the file stem
followed by `-` and a name. Private globals require the stem followed by
`--`. After removing the file prefix, a leading dash or underscore, a double
dash, or a leading or trailing `private` or `internal` component signals
private intent. For example, `sample-internal-update` requires `sample--`.
The batch reader inspects the source without evaluating it.

The first violation fails the check. A reader error also fails and names the
file. Shell has no driver and reports `bash: names not measured`.

### Swallowed errors policy

The `swallowed_errors` adapter belongs to the `detail` layer and measures every
file in the classes that list its check. It accepts the common check keys and
an optional `baseline`. Its metric version is `swallowed-errors/1` and it
applies a fixed maximum threshold of zero.

```toml
[checks.swallowed_errors]
adapter = "swallowed_errors"
tier = 1
enforcement = "enforced"
```

Python uses its AST, shell uses the shared shfmt JSON parser, and Emacs Lisp
uses the batch reader. The [source guide](../README.md#swallowed-errors)
lists the measured constructs. Files with no driver fail with
`<language>: swallowed errors not measured` and the path. Parser errors also
fail and name the path. For a whole-file exception, use a reasoned rule
whose pattern is the exact path, and assign it to a class that omits this
check. The adapter has no inline suppression syntax.

### Compatibility shims policy

The `compat_shims` adapter belongs to the `interface` layer and measures files
in the classes that list the check. It accepts the common check keys and an
optional `baseline`. Its metric version is `compat-shims/1` and its fixed
maximum threshold is zero.

```toml
[checks.compat_shims]
adapter = "compat_shims"
tier = 1
enforcement = "enforced"
```

The [source guide](../README.md#compatibility-shims) lists the constructs.
Python reads module-body bindings and static `__all__` entries, resolving
imports using [Python import roots](#python-import-roots). A module-level
`type` statement yields a finding when it renames a bare or dotted target.
Type expressions such as unions and subscripted generics pass. Emacs Lisp matches
function and variable names in their respective namespaces and recognizes
external bindings visible in clean batch Emacs. The shell driver uses the
shared shfmt parser and recognizes external Bash builtins and executables.
An unresolved target yields a `not measured` diagnostic with its path, line,
alias and target. Reader errors and missing language drivers also fail.

For an intentional public name, use a reasoned rule with an exact
repository-relative path and a class that omits the check. The adapter has
no inline suppression syntax.

### Speculative generality policy

The `speculative_generality` adapter belongs to the `shape` layer and
measures files in the classes that list the check. Its metric version is
`speculative-generality/1` and its fixed maximum threshold is zero.

```toml
[checks.speculative_generality]
adapter = "speculative_generality"
tier = 1
enforcement = "enforced"
public_entry_points = ["pkg/cli.py:main", "lisp/tool.el:tool-run"]
settings_files = ["lisp/site-settings.el"]
```

The `public_entry_points` and `settings_files` keys are optional.
Each `public_entry_points` entry uses an exact repository-relative path and
a definition name. Use dotted names for Python methods and nested
definitions. Listed subjects appear in `measurement.not_measured` with
their path, line, definition, and reason. Each `settings_files` entry is an
exact repository-relative path to Emacs Lisp read as data. Files listed
only there contribute customization writes. Python uses the AST and configured
[import roots](#python-import-roots). Python implementation counts use
declared bases and protocol implementations evidenced by annotated
assignments. Emacs Lisp uses the positioned batch
reader. Bash records the path and its measurement status.

Python and Emacs Lisp functions referenced as values are exempt from `constant_argument`
and `unused_default`, even when they also have direct callers. Emacs Lisp recognizes
`#'name`, `'name`, and other symbol occurrences outside the function's own definition as
value references when the occurrence is outside a direct call's callee position. Functions
used only in direct calls are measured as usual.

See the [source guide](../README.md#speculative-generality) for finding
kinds. The report lists individual occurrences in `measurement.findings`.
Unmeasured subjects do not contribute to the threshold.

### Domain model policy

The `domain_model` adapter belongs to the `shape` layer. It measures files
in classes that list the check and reports metric version `domain-model/1`.
The advisory check collects findings for the first measurement without a
configured threshold or baseline.

```toml
[checks.domain_model]
adapter = "domain_model"
tier = 1
enforcement = "advisory"
```

The check reports `data_clump` and `primitive_heavy_signature` rows in
`findings`. Each row has a `subject`, `kind`, `message`, `parameters`,
`functions` (objects with `path`, `line`, and `name`), and `locations`.
A clump lists the sorted names and all functions with that complete parameter
set across the selected files. A primitive-heavy row lists the Python
function and its parameter names in signature order. Python names include
enclosing classes and functions. Python recognizes primitive annotations as
bare names, `builtins`-qualified names, or quoted versions of those spellings.

`measurement.counts` gives the number of findings for each kind, including
zero. `measurement.not_measured` lists the path and reason for each selected
file whose language has no driver. Emacs Lisp measures parameter names using
the positioned batch reader. Reader errors identify the affected files.
For the finding rules, see the [source guide](../README.md#missing-domain-types).

### Evidence and obligations

Each adapter's parser declares the evidence for the configured check.
The same `tests` evidence identifies producers for verification and its
`requires` validation, and for evidence obligations:

| Adapter | Evidence |
|---|---|
| `command` without `tests_pattern` | `static` |
| `command` with `tests_pattern` | `tests` |
| `python_tests` | `tests` |
| `elisp_tests` | `tests` |
| `test_cost` | `static` |
| `lint` | `static` |
| `types` | `static` |
| `untyped_interior` | `static` |
| `names` | `static` |
| `clones` | `duplication` |
| `python_crap` | `crap` |
| `shape` | `duplication` |
| `parallel_variants` | `static` |
| `path_scope` | `static` |
| `module_graph` | `static` |
| `module_tree` | `static` |
| `tree_edges` | `static` |
| `surface_owner` | `static` |
| `env_surface` | `static` |
| `comments` | `static` |
| `swallowed_errors` | `static` |
| `compat_shims` | `static` |
| `speculative_generality` | `static` |
| `domain_model` | `static` |
| `mutation` | `static` |
| `fails_first` | `static` |
| `elisp_crap` | `crap` |
| `shell_crap` | `crap` |
| `verification` | none |

A code class has one obligation per required tier:

| Tier | Required evidence |
|---|---|
| 1 | `tests`, from a satisfied enforced check with at least one executed test |
| 2 | `properties` or `fuzzing` |
| 3 | `bounded` |
| 4 | `proof` |

Tier 1 is deliberately transitional in version 2: lint, duplication and CRAP
evidence do not satisfy it, and a policy with only a lint check rejects. Tiers
2-4 name the evidence later adapters (M4/M5) will produce; no version-2 adapter
produces them, so a required tier 2, 3 or 4 must be exempted until its adapter
exists. An unsatisfied obligation rejects the gate.

The `verification` adapter measures verification loss. For each earlier
test-producing check it records `tests:CHECK:executed` (direction `min`,
value `ran - skipped`) and `tests:CHECK:skipped` (direction `max`). For each
file a `python_crap` check measured it records `exclusions:FILE:no-cover`:
the number of distinct lines CRAP's coverage excluded in that check's measured
functions, one subject per file even when several CRAP checks measure it. The
count is read from the `excluded_lines` the checks reported, not from matching
text and not from verification's file selection, so a file CRAP measures but
verification's classes do not select is counted. The policy lists every
`python_crap` check before every `verification` check; loading a policy that
does not is a configuration error naming both checks, because verification
counts the exclusions of every CRAP check. Checks run in policy order, so a
full run and `--only verification` run every `python_crap` check before
verification. A `python_crap` check that ran without a measurement leaves the exclusion count
unmeasured: the check is an error naming that check, never 0. With no
`python_crap` check there are no `no-cover` subjects. It also records
`exclusions:FILE:noqa` (inline `# noqa` comments) and
`exclusions:FILE:file-suppression` (file-wide lint suppression
directives) for each selected Python file; all three exclusion subjects are
`max`. File-wide directives include Ruff's `# ruff: noqa`,
with or without codes, `# ruff: file-ignore[...]`, Flake8's `# flake8: noqa`
forms, and isort's `# isort: skip_file` (also recognized by Ruff). Each directive
contributes one to the file-wide count, separate from the inline count. The lint
directives are recognized in comment tokens using their directive syntax;
matching text inside a string does not count. The file-wide finding's location
includes the first directive and its line. Exclusion locations are numbered at
each `\n` after universal-newline decoding, as Git and the tokenizer number
them, so other Unicode line separators do not shift a later line.

Command producers supply their parsed ran and skipped counts through the same
normalized count fields as the test adapters. A missing or unmatched summary
leaves verification's counts unmeasured, never zero.

Test counts do not depend on Python files being selected: an empty selection
scans no suppressions, while no valid producer result means no measured
counts and makes the check unsupported.

These verification `max` metrics have threshold 0, so a missing baseline entry
accepts only 0; a `min` metric without an entry is unmeasured and fails until an
entry exists. A file-wide suppression needs its own baseline entry, and the
entry resolves when the count returns to 0. Replacing
inline `noqa` comments with a file-wide directive therefore still fails unless
the file-wide subject is covered.

### SHA-256 provenance policy

A publisher can declare public content identities by record and field in a
trusted policy. The declaration makes the writer responsible for that field.
`digest_fields` declarations take effect only when the effective policy
comes from the `--policy-from` directory.

```toml
[[checks.secrets.digest_fields]]
paths = ["reports/*.json", "reports/*.json.gz"]
pointer = ["summary", "content_sha256"]
algorithm = "sha256"
writer = "report publisher"
reason = "The report publisher hashes the public input bytes for reproducibility."
```

`paths` uses repository-relative shell-style patterns. Each `pointer` item
matches one field name or decimal array index. A leading `**` matches any
number of enclosing fields. A selector must end with a named field pattern.
The algorithm must be `sha256`, `sha384` or `sha512`. The value must be one
whole lowercase hexadecimal string of the exact algorithm width.

The gate verifies scanner coordinates against regular tracked files. It
accepts JSON, single-member gzip JSON, TOML, unambiguous YAML block-mapping
scalars, and Python literal string values in a named top-level dictionary.
For Python the pointer begins with the exact assignment name. YAML sequence
contents, block scalars and ambiguous constructs do not qualify.
Only direct `generic-api-key`, `generic-password` and `generic-username`
findings can be classified this way. All format-specific rules run on the
same original bytes. Ambiguous or transformed matches remain findings.
Reports include `measurement.verified_digest_fields` and redacted
`measurement.digest_field_locations`.

A `secrets` adapter can also declare an array of `sha256_provenance` tables. For
example, this policy is for a JSON record whose first pack records the digest
of a four-byte payload containing `abc` and a newline.

```toml
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "enforced"

[[checks.secrets.sha256_provenance]]
record = "evidence/report.json"
pointer = "/packs/0/tokens_sha256"
payload = "evidence/pack.raw"
payload_sha256 = "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
```

Choose the payload and independently verify its digest before adding the
declaration to the policy used by `--policy-from`. Whole-value
`sha256_provenance` declarations also take effect from an authorized
replacement policy. Use exact repository-relative paths to separate regular
files. With a string `payload`, the gate hashes the captured working-tree bytes
of a Git-tracked file.

A compressed payload uses an inline table for the same `payload` field.

```toml
payload = { path = "evidence/pack.gz", compressed_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", decoded_size = 4 }
```

Replace the sample `compressed_sha256` with the 64 lowercase hex digits of
the captured Git-tracked archive's SHA-256. The archive can be up to 16 MiB
and must contain one complete gzip member with a valid checksum and no
trailing bytes. `decoded_size` is the exact decoded byte count, from zero
through 32 MiB. The policy parser enforces this range, and the proof checks
that the decoded bytes have the declared length. `payload_sha256` is the
SHA-256 of the decoded bytes. The archive remains a regular input to the
standard scanner. These fields belong inside the `payload` table and are
independent of the pins on a gzip record.

A historical payload uses an inline table for the same `payload` field:

```toml
payload = { path = "evidence/pack.raw", commit = "1111111111111111111111111111111111111111", blob = "2222222222222222222222222222222222222222", size = 4 }
```

Replace the sample IDs with full lowercase hexadecimal commit and blob IDs in
the repository's object format. The commit must be an ancestor of the
candidate HEAD captured by the check, or equal to it. Git lookups ignore
replacement references and grafts and do not fetch. Repositories configured
for promisor lookups leave historical proofs unresolved. The literal path
must identify exactly one regular blob at that commit. The policy parser
requires a declared size from zero through 16 MiB. The gate verifies the
blob's object ID, byte length and `payload_sha256` within the check's budget.
This lookup does not add its historical contents to the working-tree scan.
The rest of the declaration uses the same record and pointer fields.

A plain `.json` record can contain up to 16 MiB of UTF-8 JSON. The JSON
Pointer uses `~0` and `~1` escapes and zero-based array indices. Each
record and pointer pair can appear once.

A Git-tracked `.py` record can contain up to 16 MiB of UTF-8 Python source.
Use `/ASSIGNMENT/literal-key` for a key in a single top-level assignment
such as `DIGESTS = {"token_config.json": "…"}`. Use a separate tracked
payload path or a bounded gzip payload table. The assignment uses one ASCII
identifier and a dictionary of unique, unescaped string literal keys and values. The selected
value must be one single- or double-quoted lowercase digest on the scanner's
reported line. A bare carriage return or a syntax warning rules out the
Python proof. Each dictionary key and value must occupy a single physical line.
The gate parses the source without executing it and compares
the literal's byte span against the scanner's match. The proof covers that
literal occurrence. Findings on later dictionary mutations follow standard
enforcement.

For a Git-tracked `.json.gz` record, add `compressed_sha256` for the exact
captured gzip bytes and `decoded_sha256` for the exact UTF-8 JSON bytes. Both
fields require 64 lowercase hex digits and belong only on `.json.gz` rows.
Compressed and decoded bytes each have a 16 MiB limit. The record must have
one complete gzip member with a valid checksum and no trailing bytes.

Use the exact bytes the producer hashed. For example, when a producer hashes
the contents of a tensor, a serialized tensor container with a header is a
different payload. Both the policy pin and the selected scalar must equal the
recomputed digest.

The pinned scanner scans every selected input under its standard rules.
Betterleaks v1.10.1 can report columns relative to a fragment that starts
mid-line. The gate requires exactly one location on the reported line at or
after the reported start column with the same byte width and redacted match
template. It then checks that the location identifies the declared lowercase
digest string. A verified finding counts in
`measurement.verified_sha256_provenance`. For gzip and Python proof
candidates, the gate reruns the pinned scanner on the same captured file
with secondary decoding disabled. The replay reads one archive layer for
gzip and zero for Python. The original scan and this replay must each
report exactly one identical finding at that coordinate. Python requires a
unique matching shape across the entire physical line.
The standard scan retains its usual archive and decoding settings. Other
findings, including adjacent credentials and findings in secondary decoded
content, retain their normal enforcement.

A check without `--policy-from` scans without applying these declarations.
Missing payloads, changed bytes, duplicate JSON member names, and findings
whose location cannot be verified leave the scanner finding in place. A
failed, incomplete, or invalid replay leaves the original finding in
place. The check rejects a failed standard scan or an incomplete or invalid
standard scanner report.

## Tool lock: `tools.lock.toml`

Each top-level table names a pinned tool:

```toml
[jscpd]
version = "5.4.1"
url = "https://example.invalid/jscpd.tar.gz"
sha256 = "f2017a17..."          # archive SHA-256
payload_sha256 = "b44982df..."  # install-tree payload digest
binary = "jscpd"                # safe relative path inside the tree
format = "tar"                  # optional; tar or wheel
```

`version`, `url`, `sha256`, `payload_sha256` and `binary` are required;
`format` defaults to `tar`. Unknown keys are configuration errors, as is a
missing, non-string or non-hexadecimal `payload_sha256`. `sha256` is the
SHA-256 of the downloaded archive; `payload_sha256` is the digest of the
installed tree, computed from a fresh install of that archive.

### Payload digest encoding

The payload digest is the SHA-256 of a byte string built from every entry
under the install directory, excluding the directory itself. Relative paths
are POSIX paths relative to the install directory; there is no leading slash
and no `.` component. Entries are sorted by relative-path string (Unicode code
point order), independent of directory traversal order. Symbolic links are
recorded, never followed.

For each entry, in sorted order, append one line: the compact JSON encoding of
an array (separators `,` and `:`, standard JSON escaping) followed by one
line feed. The arrays are:

* regular file: `["file", PATH, EXECUTABLE, CONTENT_SHA256]`
* directory: `["directory", PATH]`
* symbolic link: `["symlink", PATH, TARGET]`

`EXECUTABLE` is the string `"1"` when any execute bit (mode `0o111`) is set
and `"0"` otherwise. `CONTENT_SHA256` is the lowercase hexadecimal SHA-256 of
the file's bytes. `TARGET` is the link target text exactly as stored on the
filesystem. The resulting digest is lowercase hexadecimal. A tree containing
any other entry type (for example a FIFO, socket or device) is invalid and has
no payload digest.

## Baseline files

Baseline entries and findings use the same direction for each subject: the adapter descriptor's
`entry_direction(subject, configured)` rule, then its `default_direction`, then the policy's
configured `direction`. Loading, merging, evaluation and pruning all use this rule. Verification's
executed-test subjects remain minimum floors even under a maximum default.

A baseline is a TOML file with an identity header and zero or more entries:

```toml
check = "clones"
metric_version = "jscpd-clone-occurrences/1"

[[entry]]
subject = "76c7cbddc2677be2"
bound = 1
files = ["src/a.el", "src/b.el"]   # adapter metadata; preserved by prune
reason = "the two front ends deliberately mirror each other"
accepted = true
expires = 2026-12-31
```

* `check` and `metric_version` are mandatory and must match the policy's
  check id and metric version. A missing or mismatched header is a
  configuration error; migration is a hand edit of the baseline.
* `--record` and `--prune` write exactly this layout: the two header keys, one
  blank line, then the entries. The writer adds no comment lines.
* `subject` is the measured thing. Adapters use clone fingerprints, Python
  function identities such as `PATH:Qualified.name`, `PATH:<lambda@LINE>`
  for a lambda outside every function, or `PATH:<module>` for code outside
  every function.
* `bound` must be finite and is compared unrounded. For a `max` metric it
  is the largest accepted value; for a `min` metric it is the smallest. Exactly
  at the bound passes.
* Omitting `accepted` records debt. Its `reason` is an optional string and may be empty.
* `accepted = true` records a deliberate bound, such as an achieved minimum floor.
  It requires a `reason` containing non-whitespace text. A missing or empty reason
  is a configuration error naming the file, entry and subject. The only allowed
  value for `accepted` is the TOML boolean `true`. Both entry kinds bound their
  subjects in the same way.
* The writer emits `reason` only when non-empty and `accepted` only when true.
  `--prune` preserves the reason and kind of surviving entries.
* `expires` is an optional TOML date. A date equal to today still covers
  today; only a date before today expires.
* Each extra metadata key declared by the adapter descriptor (for example clone
  `files`) is a list of strings and is preserved by `--prune`. Empty-reason
  diagnostics list present, nonempty extras in the descriptor's declared order.
* An absent baseline means no exception is accepted. An existing file with
  only the header is allowed. A `max` metric without an entry passes at or
  below its threshold. A `min` metric needs an entry: without one it is
  unmeasured and fails.

Resolution requires a complete scan. An adapter reports the subject domain it
measured completely (the selected files for CRAP; for clones, the selected
files each entry's `files` metadata names). A `max` entry in that domain
resolves when its subject was not found above the threshold; prune drops it. A
measured `min` entry never resolves by itself; prune raises its floor to the
measured value. Any subject absent from a completely measured domain resolves
and is pruned, whatever its direction. An entry outside the domain whose files
still exist is reported as `unmeasured` and kept. An entry naming a file that
no longer exists produces a blocking finding with `error: "stale baseline entry"`.
The diagnostic names the baseline file, subject and `python3 -I qg.py check --prune <check id>`.
That command and `--prune all` drop stale entries in any layer if the check otherwise passes.
A baseline whose entries all resolve keeps its header and no entries, and
prune reports that it is now empty. Delete the policy's `baseline` key and the
file by hand.

### Recording a debt layer

With the gate and policy available in the consumer repository, run:

```sh
python3 -I qg.py check --full --record detail --reason "Seed existing detail debt"
python3 -I qg.py check --full
```

Supply `--full` and a non-empty `--reason`. Use one of `elimination`, `architecture`,
`interface`, `shape` or `detail`. Combining `--record` with `--base`, `--only`,
`--policy-from` or `--prune` is a usage error.

The full gate measures every check. Recording appends each uncovered finding in the named
layer to its configured baseline file, with the measured value as the bound and the supplied
text as the reason. Clone entries include the measured file paths. A conflicting existing
entry, an unmeasured subject, a missing required field, or a check with findings and no
`baseline` key refuses the entire recording. Every baseline file must already exist.
The command validates the layer before replacing files and rolls back earlier replacements if
publication fails. Existing entries and policy are preserved.

Successful recording exits 0 and prints each updated check and its entry count in layer
order, with checks within the layer in policy order. JSON uses `scope: "record"` and includes a
`record` object with `layer`, `entries` (check IDs mapped to new-entry counts), and
`reason` (the refusal message or null). Checks and the gate decision describe the
pre-write measurement. Run the second command to verify the resulting baselines.

### Fixed debt burn-down order

The five layers are `elimination`, `architecture`, `interface`, `shape`, then `detail`.
Each adapter declares its layer and measures the checked-out tree. The `python_tests`,
`elisp_tests` and `secrets` adapters are correctness checks, and either a baseline or advisory
enforcement on one of them is a configuration error. A `command` check with a baseline or advisory
enforcement requires a `layer` key set to one of the five layer names.

`check --json`, `debt --json` and the default `worklist --json` report `active_layer` and `layers`.
Each layer has the following fields.

| Field | Meaning |
| --- | --- |
| `name` | Fixed layer name. |
| `checks` | Configured check IDs in this layer. |
| `baseline_entries` | Count of stored debt entries by check ID, including debt entries at or below a check's threshold and minimum bounds recorded as debt. |
| `accepted` | Count of accepted entries by check ID. |
| `advisory_findings` | Count of measured findings by advisory check ID, excluding findings covered by accepted entries. A completed opaque check failure counts as one finding. |
| `unmeasured_advisory` | Advisory check IDs whose findings were unavailable, including checks omitted by a partial run. |
| `debt` | Sum of the counts in `baseline_entries` and `advisory_findings`. |
| `failing` | Check IDs with findings that failed the gate in this run. |

`active_layer` names the first layer whose `debt` is positive, or null when none is recorded.
The ledger uses the current inputs, or the requested revision for `debt --revision`.
By default, `worklist` ranks the active layer's debt.
Pass explicit check IDs to see their ranked entries.

Layer order ranks work. A baseline entry can be removed or its bound tightened in any layer.
Prune applies measured improvements across the selected layers.

`check --json` includes the following fields under `layer_order`.

| Field | Meaning |
| --- | --- |
| `status` | `fail` when `growth` has entries, `not_measured` when the base policy or its baselines cannot be loaded, and `pass` otherwise. |
| `base` | The judged `commit` and `source`, or null when there is no comparison base. |
| `growth` | Messages naming the check, subject and layer of each existing entry with a loosened bound or changed bound direction. |
| `reason` | A diagnostic when comparison is skipped or inputs cannot be read, or null. |
| `removed_checks` | Historical checks with unregistered adapters, as `ID (adapter NAME no longer registered)`. |
| `metric_changes` | Skipped checks with different metric versions, as objects with string fields `id`, `base_version`, and `head_version`. |

The comparison uses `--diff-base`, then HEAD on a dirty tree. A base commit without a policy
permits the candidate baselines. A clean tree with debt checks and no supplied base reports the
reason for skipping comparison. A policy without debt checks passes silently when no base is
available. Base policy and baseline read errors reject the run, and an invalid explicit base is
a usage error when the comparison needs a base. These diagnostics appear in `reason`.

The gate reads common historical check fields and stored baselines without parsing adapter specs
or measuring advisory findings at the base. The baseline header supplies the base metric version.
When both checks have baselines and their versions differ, the comparison skips the entire check.
When versions match, the gate compares the base's existing entries. New entries follow the
baseline trust and authorization rules. The gate recognizes a path change for an
unambiguous fingerprint in `untyped_interior` or `variant_dispatch` when the adapter, reason,
expiry and evidence match. A protected baseline replacement still goes through the growth
comparison after authorization. Normal policy loading, including `--policy-from`, validates the
entire policy.

For `comments`, `swallowed_errors`, `compat_shims`, `untyped_interior`,
`env_surface` and tree-scoped `variant_dispatch`, an optional baseline uses the
ordinary reasoned format with a fixed threshold of zero. Subjects bind a path
and a fingerprint of stable finding data. The bound is the count of matching occurrences.
Moving an occurrence within its file leaves its identity intact.

### Variant dispatch

The `variant_dispatch` adapter reports `variant-dispatch/3` with `static` evidence and a
threshold of zero. Its registered readers cover Python via `ast`, Emacs Lisp via batch Emacs,
and shell via the pinned shfmt Bash parser. `VSD` can group function and table owners across
any of these languages. Its `measurement.literals` lists the shared literals and
`measurement.owners` gives each owner's `path`, `line`, `name`, `kind` (`function` or `table`)
and sorted `literals`. `locations` contains each owner's span. `TRIAL` remains Python-only and
gives the `caller`, `first` and `second` reader, and `argument` in its measurement.
The Emacs Lisp reader treats non-symbol binding names as data and continues through the
initializers and body.

A `vocabulary-literal` finding reports a declared member used outside its table as a
comparison operand, match or case pattern, parameter, `defcustom` or `.get` default, dict
or alist key, or call argument. Shell also checks parameter expansion defaults and associative
array keys. A literal must contain at least two characters and a letter to form or match a
vocabulary. Emacs Lisp keyword symbols and the symbols `t` and `nil` are excluded. Cross-file
uses require a path from the using module to the table's module through the import, `require`,
or sourcing dependencies resolved by `module_graph`. Direct call arguments are exempt when
the called function's own body reads the owning table by name. Test files, docstrings, and
text inside a larger string or f-string are excluded. The [fixed operand positions](../README.md#variant-dispatch)
also exempt module and feature names, message arguments, command programs, Emacs Lisp process
keyword values, and Emacs Lisp tabulated-list labels. The readers still inspect computed
expressions in those positions for independent vocabulary uses. Its measurement contains `code`
(`vocabulary-literal`), `literal` (string), `owner` (`path`, `line`, `name`), and `message`
(string). Its locations are the use lines. The message format is:

    vocabulary-literal variant-dispatch: FILE:LINE uses "a" outside its owning table TABLE_FILE:TABLE_LINE TABLE_NAME. Read this value through its owning table.

For a tree baseline, the subject binds the use path, finding code, literal, and table path
and name. Its value counts matching occurrences and its message names the first one. In
changed scope, the adapter reports a use when its line or the owning declaration is touched.
For shared spellings among Python and Emacs Lisp declarations, ownership follows path and line
order. Bash prefers a same-file declaration and uses the same order for reachable Bash tables.

### Parallel variants

The `parallel_variants` adapter runs in the interface layer, uses the metric
version `parallel-variants/1` and has a threshold of zero. Classes select its
source corpus. It takes the following keys in addition to the common check keys.

| Key | Type | Meaning |
| --- | --- | --- |
| `min_family` | Required positive integer | Minimum number of production functions with an equal shape. |
| `min_nodes` | Required positive integer | Minimum syntax nodes in the function body. |
| `baseline` | Optional repository-relative path | Reasoned baseline whose bounds are family sizes. |

A missing minimum is a configuration error naming the missing key. The reader
keeps the definition kind, parameter syntax and body. It omits the declaration
name and replaces strings, numbers, and docstrings with a shared placeholder.
Python counts AST nodes in the body, including operators and expression contexts
where present. Emacs Lisp counts the body forms and their constituent lists,
vectors and atoms. Python functions and methods are read with `ast`. Emacs Lisp
`defun` and `cl-defun` forms are read in batch Emacs. Test paths and configured
native test suites are excluded. Selected shell paths appear in
`measurement.not_measured` with the reason `bash: parallel variants not measured`.

Each family is one finding whose subject is `LANGUAGE/SHA256`, using the digest
of the normalized shape. The value is the number of members. Changing literal
values or moving a member leaves its subject intact. The finding's
`measurement.members` lists the `path`, `line` and `name` in path and line
order, and `locations` contains each definition line. The finding's
`measurement.nodes` is the body size and `measurement.literal_positions` lists
the one-based positions of differing literals in syntax traversal order,
starting with parameter syntax. The report uses the following message format.

    FILE:LINE, FILE:LINE, .... Differing literal positions: POSITION, .... Use one function that takes these values from a table.

When every literal has the same value, the position list is empty and the
message gives `none`.

### Module tree baselines

A module-tree baseline identifies each cyclic file edge with the compact ASCII-escaped JSON
array `["file-cycle",null,source,target,kind]`. The second element is reserved and always
JSON `null`. Each subject has value `1`. Line moves, repeated occurrences, changes in
the legacy cycle witness, and directory rollup depth leave the subject unchanged.

```toml
check = "module-tree"
metric_version = "module-tree/1"

[[entry]]
subject = '["file-cycle",null,"pkg/a.py","pkg/b.py","import"]'
bound = 1
reason = "These modules share initialization during the migration"
```

A complete extraction measures the entire subject domain, so absent subjects resolve
and are eligible for prune. A reader refusal limits the domain to observed subjects.
Observed cycles still use the ordinary baseline rules. Absent entries appear as
unmeasured in the result and worklist and are retained by prune. Hard errors evaluate no
baseline. Directory cycles have no baseline subjects.

### Folder interface baselines

`tree-edges/1` uses compact ASCII-escaped JSON arrays as baseline subjects. A bypass is
`[rule,folder,source,target,kind]`. A folder cycle is `["folder-cycle",folder,...]` with sorted
folder paths. Colons within paths are escaped as `\u003a`. Each subject has a value of 1.
Line moves and repeated occurrences preserve the subject.

```toml
check = "tree-edges"
metric_version = "tree-edges/1"

[[entry]]
subject = '["subtree-internal","b","a/x.py","b/internal/z.py","import"]'
bound = 1
reason = "Existing dependency accepted during the migration"
```

Complete extraction resolves absent subjects. A reader refusal limits the measured baseline
domain to observed subjects, so absent entries remain unmeasured and prune retains them.
Hard extraction failures evaluate no baseline.

### Module contracts and consumer cutover

`module-contracts` assigns each inventoried code file exactly one module. It uses present tracked
and staged files and nonignored untracked files, excluding gitlinks and non-code files. Each
pattern must match code. Patterns within one module may overlap. A match in multiple modules is
an ownership error. The optional residual module owns exactly the code files that match no module
pattern. A file with no matching pattern or residual module is an ownership error. An empty
`[modules]` requires a code-free tree.

```toml
[modules.application]
files = ["app/*.py"]
entry_points = ["app/api.py"]
allowed_dependencies = []

[modules.remaining]
residual = true
entry_points = []
allowed_dependencies = ["application"]
```

Entry points must be present, uniquely owned code files of the declaring module. The residual
module uses the same entry point, dependency, capability and protected path rules as other modules.
Capability entry points are validated during the same ownership pass, including in a single-module
map. Each must be an inventoried code file uniquely owned by the capability's `owner`. The file
can be private to that module, and multiple capabilities can name the same file with that owner.

A cross-module direct edge must satisfy both requirements. The source must list the destination
in `allowed_dependencies`, and the target must appear in the destination's `entry_points`. The
enabled check runs after inventory and hygiene and before the other configured checks in full,
`--only` and `--base` runs, including an empty diff.
With successful inventory and a valid map declaring at least two modules, it extracts the full
owned-code graph using the existing Python, Emacs Lisp and shell extractors. Required extraction
failures, including Emacs preparation and reader errors, reject with exit 1, as do ownership,
interface and capability violations. Ordinary outside-extractor records are nonblocking. A valid zero- or
one-module map requires no extraction. `worklist` omits the built-in.

Only the declared owner can invoke a capability entry point. The `capability-owner` rule matches
the exact resolved target on `path-load` edges from Python `runpy.run_path` and
`importlib.util.spec_from_file_location`, `require` edges from Emacs Lisp, and `source` and
`execute` edges from the shell. Python `import` edges follow the module interface rule. The rule
uses only resolved graph edges, so an unresolved operand produces no capability finding. Capability
violations are checked across the full graph, regardless of the diff, `shared_base`, allowed
dependencies or module entry points. A call can violate both the interface and capability rules.

With `shared_base` enabled, the check uses the run's resolved `--diff-base` override. When no override is supplied it uses the policy's `shared_base`.
Use `shared_base = "HEAD"` to judge staged and unstaged edits. The path union includes
committed, staged, and unstaged tracked changes, both names of a rename, and untracked
paths visible to inventory. Invalid judged bases and failed Git enumeration are command
errors even when inventory reports violations.

For opted-in policies, Git must report each declared protected path as a regular file in the
selected base commit's tree. Directories, symlinks, gitlinks and missing entries in that tree
are configuration errors. The candidate worktree does not determine whether a declaration is valid.
Policies without `shared_base` skip the base tree validation and both shared entry point rules.

The `shared-entry-point` rule blocks each pair of a changed protected path and a changed,
present, uniquely owned code file outside the declared protected paths. A content edit, deletion,
rename away or replacement by a directory or symlink counts when Git reports the protected path
in the diff. The rule can report these pairs even when inventory enumeration succeeds with
violations. Put the registration or documentation beside the feature file in its owning module.

The `multi-module-file` rule blocks each present, index-tracked code file with direct
dependents in at least two declared modules in the full extracted graph, even with an
empty diff. Callers in the target's own module count, and each caller module counts once.
Both rules block with exit 1 and use the effective policy, including trusted policy.

Land policy support before enabling module contracts. When the harness enables the check,
cut over its gate pin and trusted policy snapshot together. Include the check declaration,
a valid map and any required shfmt pin in the `--policy-from` snapshot. The trusted lane
validates the snapshot before considering an authorized candidate policy. An enabled
snapshot must therefore supply its own map. Cut over the editor's gate pin and local policy
together. Either consumer can start with one explicit module with `files = ["*"]` and both
other arrays empty.

When either consumer adds a second module, every enabled check run with successful inventory
and a valid map extracts the full owned-code graph. Allow for three shfmt calls per selected shell
file and one Emacs batch when Lisp is selected. Trusted runs use the effective policy and tool lock.
Measure the incremental runtime when each consumer introduces its split.

## Result: `check --json`

The example shows the configured tests result from the `checks` array.

```json
{
  "schema": 3,
  "gate_version": "f1d0810...",
  "revision": "8dbb703...",
  "dirty": false,
  "policy_sha256": "5a3781...",
  "decision": "accepted_with_exceptions",
  "state": "accepted_with_exceptions",
  "checks": [
    {
      "id": "tests",
      "kind": "check",
      "tier": 1,
      "enforcement": "enforced",
      "adapter": "python_tests",
      "evidence": ["tests"],
      "metric_version": "test-count/1",
      "execution": "completed",
      "outcome": "pass",
      "satisfied": true,
      "caused_by": null,
      "duration_seconds": 12.5,
      "budget_seconds": 900,
      "diagnostics": {
        "argv": ["python3", "-I", "...", "-m", "unittest"],
        "exit_code": 0,
        "signal": null,
        "output_bytes": 412,
        "output_tail": "Ran 12 tests in 0.42s\n",
        "output_truncated": false
      },
      "findings": [],
      "resolved_baseline_entries": [],
      "unmeasured_baseline_entries": [],
      "reason": null,
      "location_coverage": "none",
      "measurement": {"tests": 12}
    }
  ],
  "obligations": [
    {
      "class": "python",
      "tier": 1,
      "status": "satisfied",
      "required": ["tests"],
      "checks": ["tests"],
      "caused_by": null,
      "reason": null
    }
  ],
  "prune": {
    "requested": [],
    "performed": false,
    "reason": null
  }
}
```

Top-level keys:

* `schema` - `3`, or `4` when a `trust` object is present.
* `gate_version` - the gate's own revision, or `unknown: ...`.
* `revision`, `dirty` - the consumer's HEAD (or null) and worktree state.
  CLI error documents can report null for both fields.
* `policy_sha256` - the effective policy file's SHA-256, or null. With
  `--policy-from` and an unauthorized candidate policy, this is the trusted
  directory's policy; an authorized replacement is the candidate's.
* `decision` - the landing decision, `accepted`, `accepted_with_exceptions`, `partial`,
  `rejected`, `blocked` or `error`.
* `state` - the tree compliance decision, `accepted`, `accepted_with_exceptions`,
  `partial`, `rejected` or `error`. The same decision rule evaluates built-in results,
  checks without the adapter's change-check designation, and the tier obligations using those results.
  Change checks and layer order are excluded. This field is required, including in error
  documents. A result reader refuses an input with missing `state`.
* `checks` - `inventory`, `hygiene`, `module-contracts` if enabled, and the remaining
  configured checks that ran, in that order.
* `obligations` - one entry per effective policy code class and required tier.
  In finalized partial runs, every pair, including each configured exemption,
  has `status: "not_evaluated"`, the tier's evidence names in `required`,
  `checks: []`, `caused_by: null`, and `reason: "partial run"`.
  Preflight error documents have an empty array.
* `selected` - present only on a `check --only` result. Lists the requested check IDs and
  prerequisites in policy order, with `module-contracts` first when requested by ID.
* `scope` - `targeted` for bare `check` or `--base`, `full` for explicit full
  verification, `prune` for pruning (including with `--full`), `record` for baseline recording,
  and `partial` for `--only`.
  The requested scope survives widening and errors.
* `base`, `resolved_base`, `changed_paths` - the selected scope reference spelling,
  its resolved merge base with HEAD, and the sorted path union against that merge base.
  The default reference for targeted runs is `main`. The union includes committed, staged,
  and unstaged changes, both names of a rename, and inventory-visible untracked paths.
  The gate inspects live files whose index flags hide unstaged changes. Unavailable or
  inapplicable values are null.
* `diff_base`, `policy_diff_bases` - the caller's resolved judged-diff override with
  `commit` and `source`, or null. Policy base spellings and their resolved commits are
  reported separately.
* `change_cost` - additions and removals against a resolved base. See [change cost](#change-cost).
* `history` - Git churn and change coupling for the measured revision. See [history measurement](#history-measurement).
* `worklist_churn` - saved ranking input for the repository map. `files` maps each
  rankable finding's path to its complete rename-following Git revision count, or null when
  Git reports zero revisions. `errors` maps paths whose churn could not be read to their
  Git diagnostics.
* `layers`, `active_layer`, `layer_order` - the [fixed burn-down ledger and current order result](#fixed-debt-burn-down-order).
  They appear on finalized checks.
* `evaluation_date` - the local date used to evaluate ratchets for this invocation.
  It is null before evaluation begins.
* `widening_reasons` - reasons why targeted measurement uses wider work. Each
  invocation measures current inputs, including when the scope path union is empty.
* `prune` - the prune request, whether it was performed and its refusal reason.
* `trust` - present only on a `--policy-from` result; see below.
* `error` - present only on a `decision = "error"` document.

### Change cost

A finalized check compares the candidate revision with the resolved `diff_base` override,
the single resolved policy diff commit if the policy bases agree, or the scope's resolved
merge base, in that order. The field is absent when none is available. Git supplies the
changed paths and both versions of each changed blob. Staged, unstaged, and untracked
worktree changes are outside this commit-to-commit measurement.

`change_cost` has an `_added` and a `_removed` count for each of these measures.

| Measure | Counted items |
| --- | --- |
| `lines` | Git numstat additions and deletions. Replacements count in both directions. Binary content makes the line counts unavailable. |
| `definitions` | Changed named Python and Emacs Lisp definitions identified by the language registry's CRAP readers. Identity includes the file and qualified name. |
| `files` | Paths in the two commit trees, including gitlinks. A move removes the old path and adds the new path. |
| `modules` | Module names that gain their first owned file or lose their last owned file under the policy map. Ownership uses Git path metadata and policy rules. |
| `import_edges` | Distinct outgoing dependency references from changed source files. The registry reads declared targets locally, including external targets, with no target-file measurements. |
| `policy_keys` | Declared TOML key paths in `quality-gate.toml`, including tables and keys within indexed table arrays. |
| `cli_options` | Unavailable because there is no language-neutral driver. |
| `environment_reads` | Named read occurrences per file and name from the Python, Emacs Lisp, and shell `env_surface` readers. A changed computed access with uncertain direction makes the count unavailable. |
| `tool_pins` | Complete pin records in `tools.lock.toml`. A repin removes the previous record and adds its replacement. |

Each count is a nonnegative integer or an object such as
`{"status": "not measured", "reason": "a.py: expected a regular source file"}`.
Measurement failure leaves the other available counts intact. The single
`check: change cost:` line shows only nonzero measured counts and uses stderr
with `--json`. The field is informational, including for rejected checks.

### Trust object

A `--policy-from` result adds one `trust` object and declares schema 4:

```json
{
  "schema": 4,
  "trust": {
    "path": "/trusted/tree",
    "digest": "9e12...",
    "protected": [
      {
        "path": "quality-gate-clones.toml",
        "rev_sha256": "c2a2...",
        "candidate_sha256": "d29f...",
        "status": "tightened",
        "ignored_entries": []
      }
    ],
    "identity_before": {
      "revision": "/trusted/tree",
      "protected": {
        "quality-gate-clones.toml": {
          "rev_sha256": "c2a2...",
          "candidate_sha256": "d29f..."
        }
      },
      "effective_inputs": {
        "policy quality-gate.toml": "5a37...",
        "tool lock tools.lock.toml": "8c51...",
        "tool pins": "a43d...",
        "baseline quality-gate-clones.toml": "e137..."
      },
      "tools": {
        "ruff": {"version": "0.17.0", "payload_sha256": "720b..."}
      },
      "gate": {
        "digest": "a1b2...",
        "files": {"qg.py": "9c40...", "quality_gate/checks.py": "6842..."}
      }
    },
    "identity_after": {}
  }
}
```

* `path` is the trusted directory and `digest` is a SHA-256 over the trusted
  files the gate read, in sorted path order.
* `protected` has one entry per protected input. `path` is
  repository-relative; `rev_sha256` and `candidate_sha256` are lowercase
  SHA-256 hex or null when the file is absent (in `identity_after`, `refused`
  means the candidate file could not be read safely). `status` is `unchanged`,
  `tightened`, `authorized` or `blocked`; an unauthorized changed protected
  input reports `blocked` and blocks the decision. Every baseline carries
  `ignored_entries`, the subjects whose candidate entry the run did not apply;
  it is empty for an unchanged or authorized baseline and for a blocked
  baseline whose bytes changed while its entries did not.
* `identity_before` and `identity_after` record `DIR`'s path as `revision`,
  each protected input's file SHA-256 values, the effective policy, tool lock,
  tool pins and each in-memory baseline under `effective_inputs`, every pinned
  tool's `payload_sha256` (or null when not installed, or `invalid` when the
  tree has no digest), and the gate program's own per-file SHA-256 values plus
  one combined `digest`. The protected scope is enumerated again for
  `identity_after`, including ignored untracked files, and an added or removed
  path is a difference; a refused candidate path is recorded as `refused`.
  `identity_after` is captured after the checks. A difference in any protected
  or effective input, tool payload or gate file makes the decision `error`
  (exit 2) naming the changed input. In a trusted prune this snapshot is taken
  before authorized baseline writes, so trust records the exact measurement
  inputs. See [prune under the trust root](TRUST.md#prune-under---policy-from).

Check keys:

* `id`, `kind` (`inventory`, `hygiene`, `module-contracts` or `check`), `tier` (null for
  built-ins), `enforcement`, `adapter`, `evidence` (array),
  `metric_version`.
* `execution` - `completed`, `budget` (a budget expired),
  `signal`, `error` or `not_run` (the check could not measure). It says how the
  attempt to produce evidence ended, independently of its verdict. A run that exceeds its overall limit (the sum
  of selected check budgets plus a 300-second allowance) produces a
  decision error instead of a check result. The run limit adds 600 seconds
  when module contracts are enabled, inventory succeeds and the policy declares at least two modules.
* `outcome` - the adapter's raw verdict: `pass`, `fail`, `not_applicable`,
  `unsupported` or `error`. Tier 3 adapters later add `proved`, `no_counterexample`
  and `unknown`.
* `satisfied` - whether the policy obligation is met after baselines and
  enforcement. A baseline-covered violation keeps `outcome = "fail"` and sets
  `satisfied = true`. An advisory check that runs may report findings without
  blocking the whole-tree judgement. A `not_applicable` check has
  `satisfied = true` and contributes no evidence to tier obligations.
  When no `--diff-base` was requested, a change check reports `not_applicable`
  with the reason `no diff base: there is no change to judge`. Its result satisfies
  the landing decision. Fails-first is marked as a change check by its adapter.
* `caused_by` - the root check ids this failure follows from, or null for a
  root and for a satisfied entry; see [Roots and consequences](#roots-and-consequences).
* `duration_seconds`, `budget_seconds`. The module contract reports 600 seconds when it attempts
  extraction, covering extraction and edge evaluation. Built-ins otherwise report a null budget.
* `diagnostics` - `argv` (array or null), `exit_code` (integer or null),
  `signal` (integer or null), `output_bytes`, `output_tail` (at most 4 KiB),
  `output_truncated`, and `error` when execution failed. Check subprocess
  output is captured up to 1 MiB; later bytes are counted and discarded.
* `findings`, `resolved_baseline_entries`, `unmeasured_baseline_entries`.
  Numeric findings for minimum metrics include `direction: "min"`.
* `location_coverage` - `complete`, `partial` or `none` for the check's
  violations. Verification is partial because test counts have no location;
  a clone finding without complete ranges makes its check partial.
* `reason` - a structured explanation of a non-passing adapter verdict
  (for example `no completed jscpd run`), or null when the adapter passed.
* `measurement` - optional adapter facts, for example `{"tests": 12}`.
  The inventory check requires `measurement.inventory`, an array with one row per inventoried
  path. Each row has `path`, `class`, `lines`, and `kind`. `class` is the inventory class name, or null
  when classification fails for that path. The required `kind` determines the value of `lines`.

  | `kind` | Entry | `lines` |
  | --- | --- | --- |
  | `text` | Regular file whose bytes contain no NUL. | Nonnegative integer counting newline bytes. |
  | `binary` | Regular file containing a NUL byte. | Null. |
  | `gitlink` | Git submodule entry. | Null. |
  | `not_regular` | Path that could not be read as a regular file, including a symlink. | Null. |

  A read error also produces an inventory violation.
* `tool` - optional measured tool identity supplied by any adapter: an object with string
  `name` and `version` fields, for example `{"name": "Emacs", "version": "30.1"}` for an
  Emacs Lisp test, compile or checkdoc measurement. It is absent when no identity has been
  reported, such as when Emacs is missing. This replaces `emacs_version`.
* `definitions` - an optional report entry supplied by the Emacs Lisp test adapter: an array of objects
  with `symbol`, repository-relative `file`,
  one-based character `position`, `stop_points` and `reached`. Lambda definitions have generated symbols.
  These counts are also retained as evidence for later checks.
* `test_results` - optional native test results in ascending position order. Each row has a
  zero-based `position`, an `id`, a native `outcome`, and `duration_seconds`.
  `cpu_seconds` is present when the driver can measure the combined user and system time
  of the worker and the children it reaped during the case. The wall duration is a finite,
  nonnegative number for an invoked test
  (including a skip) and null for a unittest occurrence prevented from starting by a fixture.
  Unittest outcomes are `passed`, `skipped`, `expected failure`, `unexpected success`,
  `failure`, `error`, `blocked`, and `fixture skipped`. ERT outcomes are `ert-test-passed`,
  `ert-test-failed`, `ert-test-skipped`, `ert-test-quit`, or `ert-test-aborted-with-non-local-exit`.
  Pytest outcomes are `passed`, `failed`, `errored`, `skipped`, and `not run`.
  ERT rows also have boolean `expected` and include a string `condition` for unexpected results.
  Native ERT totals exclude quits and non-local exits from the completed and skipped counts.
  Positions distinguish repeated unittest IDs. The built-in unittest shard runner
  accounts for every occurrence and uses the configured worker count with `--only --base`.
  An empty array represents a validated report with zero terminal occurrences. The field is
  absent if evidence is unavailable or the adapter cannot supply native per-test evidence.

  Python and ERT rows also carry `worker_pid` (a positive integer) and `started_at` and
  `ended_at` (finite Unix seconds with `0 <= started_at <= ended_at` for an invoked test).
  All three fields are required in native test records. A unittest occurrence
  prevented from starting by a fixture or a pytest occurrence that was not run has null start
  and end times. `peak_rss_mib` is the
  highest sampled sum of RSS for the worker and its live descendants inside that test interval.
  `samples` counts those observations. `memory_reason` is null for a measured peak and
  a string when `peak_rss_mib` is null. A test shorter than 100 ms with no observation
  reports that reason and has zero samples.
* `test_resources` - run-level resource evidence for each attempted Python or ERT test check.
  The parent samples the suite subprocess and its live descendants every 100 ms. It sums
  `Pss` from `/proc/PID/smaps_rollup` and `VmRSS` from `/proc/PID/status` at each sample.
  The object has numeric `peak_pss_mib` and `peak_rss_mib` and integer
  `processes_at_peak_pss` and `processes_at_peak_rss`. Each process count comes from the
  sample at the corresponding peak. `workers` is an array ordered by numeric `worker_pid`.
  Each worker has `worker_pid`, `peak_rss_mib` including its descendants, and `memory_reason`.
  `slowest_tests` and `highest_memory_tests` have up to ten `test_results` rows each, ordered
  by descending duration or RSS respectively, with ties broken by position. A ranking
  includes only rows with a measured value for its metric. When the sampler cannot read
  its memory inputs, all memory peaks and associated process counts are null, and
  `memory_reason` explains why. A suite without any live samples also has null peaks.
  `cpu_reason` is null when case CPU evidence is available and gives a reason otherwise.
  Check evidence contains `test-resources.json`, an array of the validated per-test rows,
  empty when per-test evidence is unavailable. The measurements have no verdict thresholds.
  A write failure is reported as a check failure with the evidence path and operating-system error.

A test check reports its `outcome` and `reason` and keeps the command's output tail in
`diagnostics`. The shared suite judge defines the outcome classes, counts, verdicts, findings and
report fields for `python_tests` and `elisp_tests`. Both adapters translate native records into
passed, failed, skipped, errored or not run and retain the native outcome for reporting. Zero
executed tests, including an entirely skipped suite, fail with
`no test executed: N ran, M skipped; zero tests is not a pass`. A nonzero Python command exit is
included when applicable. The executed count is in `measurement`. Verification reports the executed
and skipped counts as `tests:ID:executed` and `tests:ID:skipped`.
Configured summary patterns supply the aggregate counts for Python and command suites.

A ratchet finding has `subject`, its raw `value`, `bound` (or null), `threshold`,
`baseline_reason` (or null), `covered_by_baseline`, `blocking`, `location`,
`locations` and `expired`. `locations` is an array of objects with `path`,
`start_line` and `end_line`, or null when the source locations are incomplete.
Baseline errors carry `error`.

#### Failing-first test evidence

`fails_first` is an enforced adapter with no layer or baseline. Its metric
version is `fails-first/1`. Its check table requires `test_classes`, a non-empty
list of names declared in `[classes]`. The optional `preserving_subjects`
array contains non-empty commit-subject prefixes, for example
`["refactor ("]`. The rule is preserving when the resolved `BASE..HEAD`
range contains at least one commit, every subject starts with a listed prefix,
and the index and working tree have no uncommitted changes. All other changes
use the strict rule, including when the array is absent or empty.
It uses the run's resolved `--diff-base`. For each language
the registry discovers native test IDs from the candidate and base suite
declarations. Python supports the bundled sharder, `python -m unittest`,
`python -m pytest`, the pytest executable, and `python -m doctest FILE...`.
Doctest IDs use `PATH::INDEX` for text files and `PATH::DOCTEST_NAME::INDEX`
for Python files, with a one-based example index within each doctest. An
unsupported Python launcher leaves the check unmeasured with the configured
command and supported kinds in the reason. Emacs Lisp uses ERT symbol names.
Aggregate command and shell reports have no native IDs for this check.

Discovery counts new and altered IDs. An ID present only in the candidate is
new. A shared ID is altered when its assertion digest differs. Python hashes
the parsed `assert` statements, `self.assert*` calls and `pytest.raises`
calls of the unwrapped function in source order. ERT hashes the printed
`should`, `should-not` and `should-error` forms before macro expansion.
Formatting whitespace does not change either digest. Doctest assertions
include the parsed input, expected output or exception, and option
overrides for examples with output or exception expectations. A changed test
definition with the same assertion digest yields a non-blocking
`setup_changed` finding with `kind = "setup"` and is excluded from replay.
A missing test definition or assertion digest for a shared ID leaves the
check unmeasured.

If the diff from the base changes at least one file in `test_classes` and every
class matched by a changed path is in `test_classes`, the result records
`test_only = true`. Unclassified paths count as neither side.
Classification uses the current rules with the base rules as a fallback.
For a strict change, after successful discovery, the check skips replay and passes with the reason
`test-only change: no production file changed, nothing to prove red`. The
human output also gives the new and altered test counts. Other strict changes
replay each new or altered ID once, grouped by suite, subject to trailer
exemptions. Preserving changes replay new and altered IDs regardless of
`test_only`.

The replay checkout combines base production files with the candidate's inventory
files from `test_classes`. Declare classes containing defining files, support
files, suite runners, and fixtures so all test dependencies come from the same
revision. Replay removes deleted files in those classes. It classifies deleted
paths with the current inventory rules and falls back to the base rules when
the current rules have no match. Replay measures only selected IDs. Doctest
replay also runs preceding examples in the same doctest to preserve shared state.

Under the strict rule, a failed or errored selected test is red evidence. When a suite with the same
check ID and adapter starts on the unmodified base, a replay startup or load
failure is red evidence for the tests it prevents. The report names each such
test and quotes the overlay error. If the base suite also fails to start, the
reason includes both failures. Skips, missing results, and an explicitly requested
base that cannot be resolved leave the check not measured, with `execution = "not_run"`,
`outcome = "unsupported"` and `satisfied = false`. When the replay requirement applies, a measured
change with zero new and zero altered IDs passes and reports `no new tests`.

Under the preserving rule, a passing test is allowed. An assertion failure
is reported as `hidden_behaviour_change` and blocks the change. A test that
cannot run due to a Python import, attribute or name error, or an ERT
`void-function` or `void-variable`, is reported as `not_runnable_on_base`
and allowed only if replay identifies the missing name and the changed
production sources define it in the candidate alone. Python definitions include
functions, classes and module or class assignments. Elisp definitions include
`defun`, `defmacro`, `defvar`, `defconst`, `defcustom` and `cl-defun`. A Python
attribute error for a name defined on both sides or in a different scope on the
candidate side yields `hidden_behaviour_change`. Other replay errors leave the
check unmeasured.

Under the strict rule, a Git commit in `BASE..HEAD` can exempt an exact ID with the trailer
`Characterization-Test: <test id>`. The finding has `subject`, `file`, `kind`
(`new` or `altered`),
`status = "exempted"`, `blocking = false` and the commit SHA in `commit`.
An ID passing on the base has `status = "passed_on_base"` and blocks only
strict changes. Replay findings have `subject`, `file`, `kind` (`new` or
`altered`), `status` and `blocking`. A `not_runnable_on_base` finding also lists
the verified `missing_definitions`. The result's `measurement` records
`commit_kind` (`strict` or `preserving`) and counts in `new_tests`,
`altered_tests`, and `proved_red`. It also records the IDs in `red_tests`,
rows with `subject`, `file`, and `kind` in `red_test_details`, the overlay errors by test ID in
`startup_proofs`, and the check IDs in `unmeasured_suites` that have no native
driver. `duration_seconds` includes
checkout, discovery and replay.

#### Module contract evidence

`module-contracts` uses matching `id`, `kind` and `adapter`, `enforcement = "enforced"`,
and `metric_version = "module-contracts/1"`. Failed inventory makes the contract unsatisfied
with `caused_by = ["inventory"]`. Its `findings` array retains ownership, extraction,
interface, capability and shared entry point diagnostics. Reader errors include `file`, `stage`,
`line` and `message`.
`measurement.owners` maps file paths to their resolved module names. It is present whenever
ownership resolution ran, including when dependency extraction was skipped or failed. An empty
object records that no files received owners.
Each distinct violating edge produces a `module-interface` finding ordered by source path, line,
target path and edge kind. It has `rule`, `edge` (`source`, `line`, `target`, `kind`),
`source_module`, `target_module`, `failed_conditions` and `permitted_entry_points`.
`failed_conditions` lists each applicable condition, `dependency-not-allowed` and
`target-not-entry-point`. `permitted_entry_points` is sorted and can be empty.
Invalid capability paths report `invalid-entry-point` with `key` set to
`capabilities.NAME.entry_points[INDEX]`, `file`, `module` (the declared owner), `reason` and
`message`. Each `capability-owner` finding has the caller `file` and one-based `line`, `capability`,
`owner`, `source_module`, `edge` (`source`, `line`, `target`, `kind`), and `message` naming the
capability and owner. Findings are unique and sorted by caller path, line, target path, edge kind
and capability name. Stderr includes the caller location.
Each `shared-entry-point` finding has the feature `file`, its `module`, the
`protected_path` and a diagnostic `message`. Findings are ordered by feature path,
then protected path. Each `multi-module-file` finding has the target `file`, sorted
dependent `modules` and a diagnostic `message`. Findings are ordered by target path.

Graph, tree, folder interface checks, and module contracts share these fields in `measurement` when extraction
is available.

| Field | Contents |
|---|---|
| `modules` | Sorted repository-relative measured paths. |
| `edges` | One row per resolved occurrence with `source`, `target`, one-based `line`, and `kind`. A `sourcer-call` also has one-based `target_line`. Sorted by source, target, line and kind, with identical rows retained. |
| `unresolved` | Rows with `file`, one-based `line`, `kind`, `operand`, `reason`, and `message`; a missing shell operand is null. Sorted by file and line, in occurrence order within a line. |
| `reader_refusals` | Located Emacs refusals with `file`, `line`, `message`, `kind = "reader-error"`, and `stage` (`preparation` or `reader`). |
| `providers` | Accepted one-argument `provide` occurrences with `file`, `line`, and `feature`, in file and reader order. Accepted declarations with subfeatures still participate in lookup. |
| `python_import_roots` | Non-default effective roots in policy order, or an empty array for the implicit root. |
| `outside_extractor` | The located `file`, `line`, and `message` projection of unresolved rows and refusals. Omitted when empty. |

A hard failure after a validated refusal can report refusal evidence without a completed
edge report. Graph and tree emit ordinary diagnostics once per completed extraction
per reuse segment, including repeats within that emission. Contract findings keep their
own diagnostics. Targeted graph, tree, and contract measurements report `module_count`, `edge_count` and
`provider_count`, preserve the findings and diagnostics, and omit the full path and edge lists.
Where applicable they also report `fan_in_total`, `fan_out_total`, and directory rollup counts
and cycle evidence.

Graph and tree also report `fan_in` and `fan_out` as counts of distinct source and
target neighbors, along with `value` and `threshold`. Graph `value` counts legacy
findings. Those findings use one edge per source, target and line, preferring `import`
or `require` over a coincident `path-load`. Cycle findings contain their sorted
`component` and the shortest witness `cycle`, with lexicographically first edge
sequence breaking ties. A component with a sourcer cycle chooses among cycles with
a `sourcer-call` edge. Cycle findings apply to components with at least two files. Suite and
program findings include their offending `edge`.

#### Module tree measurement

`tree` is rooted at `.`. Each directory node has `path`, `directories`, and `files`.
Each file node has `path` and the inventory `language` (`python`, `lisp`, or `bash`).
Sibling arrays sort by path and only directories needed by measured files appear.

For a nonempty inventory, `directory_rollups` contains one row at each `depth` from zero
through the deepest file parent. Each file maps to its ancestor at that depth, or to its
own parent if shallower. A row lists sorted `directories` and `edges` grouped by ordered
directory `source` and `target`, including same-directory groups. Each group's `edges`
array preserves the file-edge ordering and occurrence count. The row's `cycles` array
lists sorted strongly connected `component` arrays in component order. Each cycle's
`edges` includes all its internal cross-directory occurrences in file-edge order.
An empty inventory gives an empty root and no rollups.

A file edge is cyclic when the target can reach the source. Tree findings group all
such occurrences by source, target and kind, including self-loops, chords and parallel
kinds. Findings sort by that key. Each has `value = 1`, a
[module-tree baseline subject](#module-tree-baselines), and `measurement` with
`rule = "file-cycle"`, `boundary = null`, and the full `occurrences` array.
There is one source line range per occurrence, in the same order. The tree's
`measurement.value` counts groups before the baseline is applied.

Tree `selection` lists all measured supported inventory paths with the run reason and
an empty `left_out`. Extraction errors after input selection retain that selection.
On inventory failure the result is unsupported with empty selection and no measurement.

An `env_surface` check reports `measurement.findings`, an array sorted by
repository-relative `path` and one-based `line`. Each row has `name`, `path`,
`line`, and `access`. Access is `read`, `write`, or `computed`. A computed row
has a null `name` because the source provides no literal name. The check fails
on any computed row, any name outside the allowlist, or any file the drivers
cannot read. The inventory includes allowed rows and retains rows from files
that were read successfully when other files fail.

A `names` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row includes `name`, `rule`, and `message`.
Rules are `banned`, `min_length`, `file_prefix`, and `private_prefix`.
Prefix findings identify the expected prefix in `message`.
`measurement.not_measured` lists the `path` and `reason` for each selected
file without a driver.

An `untyped_interior` check reports `measurement.findings` sorted by
repository-relative `path` and one-based `line`, with a `code`, the annotation
or call `expression`, and a `message` naming the applicable policy keys.
`measurement.not_measured` lists the `path` and `reason` for each selected file
without a driver.

A `comments` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row has `path`, `line`, and `text`. The text
contains the first 60 characters of the forbidden comment. Findings from
successfully parsed files remain in the result when another file fails to parse.

A `swallowed_errors` check reports `measurement.findings` in path and line
order. Each row gives the repository-relative `path`, one-based `line`,
inventory `language`, and `construct`. Baseline subjects include the path and
a fingerprint of the language, construct, and measured code. A bound covers
the number of matching occurrences, so additional occurrences can fail the
check even when their subject is already present in the baseline.

A `compat_shims` check reports `measurement.findings` in path and line
order. Each entry has a repository-relative `path`, one-based `line`,
`alias`, and `target`. Baseline subjects bind the path and a fingerprint of
the two names. A bound covers the count of matching pairs. Moving an alias
within its file preserves its identity. An unresolved target fails even when
the file has a baseline entry.

The CRAP adapters supply measurements to `quality_gate/crap.py`, which defines the score and
builds findings from the subject identity, source span, cyclomatic complexity and coverage counts.
When a subject has zero measurable points, the shared scorer emits no finding and uses the
measurement's reason in the diagnostic. Python supplies `no coverage statements in the measured span`,
Emacs Lisp supplies `no Edebug stop point in this definition`, and Bash supplies
`no Bash traceable statements`.

Python CRAP findings carry `measurement` with `cc`, `statements`, `executed` and `excluded_lines`.
Emacs Lisp CRAP findings carry `measurement` with `cc` (cyclomatic complexity), `points` (Edebug
stop points) and `hits` (reached stop points); their metric version is `elisp-edebug/1`.
Shell CRAP findings carry `measurement` with `cc`, `statements` and `executed`.
Their metric version is `shell-xtrace/1`. `measurement.unmeasured` records
`path` and `reason` for each selected file with no Bash trace. These files
are outside the measured baseline domain.
All three checks retain the numeric `measurement.functions` count and add
`measurement.function_measurements`, an array with one row per scored subject, including
subjects within threshold. Each row includes `subject`, `path`, one-based inclusive
`start_line` and `end_line`, the unrounded CRAP `value` and the language's `measurement` counts
with `coverage` as the fraction of points executed. Python and shell include scored module
subjects, and Python also includes scored lambda subjects. A partially completed check can
report scored rows alongside its failure reason.

Obligation status is `satisfied`, `exempted` (with `reason`) or
`unsatisfied`. `required` names the evidence the tier needs; `checks` names
the checks that counted. `caused_by` is the root check ids of an unsatisfied
obligation's consequence, or null for a root and for a satisfied entry.

### Roots and consequences

A failed check is a **consequence** when the gate itself can name its cause: its
`requires` check is unsatisfied, or, without `requires`, a check it measures tests
from is unsatisfied (a test-measuring check depends on every earlier check that
produces `tests` evidence). A chain resolves to its roots, deduplicated in summary
order, which is the order of the checks in the policy. An unsatisfied obligation is a
consequence when at least one of the class's checks declares the tier's required
evidence and every such candidate check is unsatisfied; its `caused_by` is the roots
of every candidate, in the same policy order. An obligation with no candidate
check is a root, because that is a policy gap. Every other failure is a root.
The rule is decided from the policy and the results' `satisfied` status, never
from message text.

The stderr summary's `check: failed (...)` line lists only root failures, in
the existing order. When consequences exist, the line before the verdict is
`check: consequences (ENTRY because CAUSE[, CAUSE...]; ...)`, where each entry
is spelled as the summary spells it: a check id or `obligation CLASS tier
TIER`. A consequence still rejects and still exits 1.

The decision is `rejected` when inventory, hygiene or module contracts fail, when an enforced
check is not satisfied, when a check reports `execution: "not_run"`, or when any evaluated
obligation is `unsatisfied`. Full and targeted
runs apply the same obligations. A run scoped by `--only` reports each obligation as unevaluated.
Its result is `rejected` when a built-in or an enforced check is unsatisfied or a check reports
`execution: "not_run"`, and
`partial` (exit 0) otherwise. The text summary
lists the unevaluated class and tier pairs for both decisions. `accepted_with_exceptions` means
every obligation and enforced check is satisfied, but a baseline exception or a non-passing
advisory check exists. Consumers requiring full verification require `scope: full` and a
`decision` of `accepted` or `accepted_with_exceptions`.
`blocked` (exit 1, trust runs only) means an unauthorized protected input
differs from the trusted directory: the policy, the tools lock or another
protected path, or a baseline whose candidate entries are not all at least as
strict as the trusted ones, or whose bytes changed while its entries did not.
For the policy and a baseline the run reports the trusted version it applied; a
check that reads another protected path reads the candidate's file. The checks
still ran and are reported. `error` (exit 2) is invalid policy, usage,
configuration, a run that exceeds its limit, or a protected input, effective input, tool payload
or gate file that changed during the run.

A budget or signal makes the raw outcome fail, and policy satisfaction then decides
acceptance. A prune that is
refused or fails makes the command exit 1 while `decision` still reports the
gate evaluation.

## Check ledger file

With `check --ledger PATH`, the gate attempts one append of a compact JSON
record with `schema: 1` when a check invocation returns or unwinds after engine
preflight. Relative paths use the invocation's working directory, independently
of `--repo`. The parent directory must exist. An existing destination must be a
regular file. Without `--ledger`, the gate skips ledger collection, destination
inspection, and endpoint sampling.

The gate decides the verdict and exit status, writes the ledger, and flushes
pending progress and forwarded tool output. It writes the JSON result when
requested, prints final notices for unevaluated obligations and consequences
when applicable, and prints the verdict as its last line. A trust block ends
with `check: blocked: ...` after the protected-input details. A trust identity
error ends with `check: error: ...` describing the drift. Text stdout and the
schema-3 and schema-4 result documents keep their existing formats.

| Field | Evidence recorded |
|---|---|
| `run_id` | A new UUID for each invocation that passes engine preflight. |
| `start`, `end` | Consumer Git samples with `revision` (HEAD resolved as a commit) and `dirty` (a boolean), each nullable when unknown. |
| `attribution_revision` | The common commit when both samples resolve to that commit and explicitly report clean. Otherwise null. |
| `gate_version`, `policy_sha256` | The gate revision and the SHA-256 of the policy bytes decoded for this run. |
| `scope`, `selected` | The requested scope and the IDs from `--only` with their prerequisites, or null. |
| `base`, `resolved_base`, `changed_paths` | The scope reference, its resolved merge base, and the scope path set. Unavailable or inapplicable values are null. |
| `diff_base`, `policy_diff_bases` | The caller's judged-diff override and the resolved policy diff bases. |
| `evaluation_date`, `widening_reasons` | The ratchet evaluation date and reasons for widening targeted measurement. |
| `decision`, `exit_status` | The final decision and command status, including overrides from trusted-input checks. An unwind records `error` and the status when handled by the CLI, or null if no command status has been selected. |
| `complete`, `termination` | A normal engine return has `complete: true`, including rejected, blocked, and errored decisions. An unwind has `complete: false` and the exception class in `termination`. Otherwise `termination` is null. |
| `checks` | Rows in scheduler order, including inventory, hygiene, enabled module contracts, and any configured result or explicit skip. |
| `exemptions` | Evaluated policy exemptions identified by `class` and `tier`, from the finalized obligations. |

Each returned check contributes exactly one row with `id`, `adapter`,
`metric_version`, `execution`, raw `outcome`, `duration_seconds`, and
`satisfied`. Duration is the result's wall time with six decimal places
of precision, including time spent on adapter discovery when its result is
`not_run`. A scheduler skip without adapter work contributes zero seconds.
Returned rows also retain the enforcement setting, the result's
`location_coverage` and baseline resolution lists, and a per-check
`resolved_base` when available.
`selection` carries the `selected` and `left_out` input or test identifiers
when the check reports them, and is null otherwise.
When check JSON includes `test_resources`, its ledger row includes the same run peaks,
worker peaks and ranked test rows. When check JSON includes `test_results`, its ledger
row includes the same array with the
same ordering and time precision. A `test_cost` ledger row includes the check's `measurement`.

The `findings` array carries reported subjects and structured evidence,
including the paths and line ranges available from the result. A finding
with a path and no line has null line bounds. A finding without structured
ranges has `locations: null` and retains any available result location
label, such as the known spans of a partially located clone. Ratchet findings
retain `covered_by_baseline`, `blocking`, `expired` and the baseline expiry
date in `baseline_expires` when available. Tree `file-cycle` findings retain the reserved
`measurement.boundary` and each occurrence's `source`, `target`, `line`, and `kind`.
Their locations and occurrences preserve duplicates and result ordering. The ledger leaves out command
output, diagnostic arguments, free-form reasons, and comment text.

If a dispatched check raises before producing its result, the last row
has `execution: "interrupted"`, null outcome and satisfaction, the exception
class in `termination`, and monotonic elapsed time from dispatch until the
attempt unwound. Earlier results survive a failed run-directory cleanup.
Checks the scheduler never reached have no row. A preflight refusal
produces no ledger record. A process killed without unwinding may leave the
file without one. A new destination receives its first complete record only when
the gate publishes it without replacement. A dangling final symlink is refused.
For an existing file, the gate validates the open descriptor and checks that any
existing content ends in a newline before appending. A refusal before writing
preserves existing records and leaves an absent destination absent. A failed
write to an existing file can leave a partial tail. Later appends refuse that
file until the incomplete tail is removed.

A failed ledger append on normal return is a command error with exit status 2.
The error names the supplied path and the underlying OS error and takes the
place of the verdict. JSON mode emits one error document. When the command is
already unwinding, the original exception and status take precedence, and the
append failure is attached as an exception note.

Pruning validates the ledger destination before writing baselines. A change
to baseline bytes records a dirty ledger end. If ledger publication fails
after a baseline was written, the error result reports `prune.performed: true`
and exits 2.

The two Git samples describe Git-visible state at the endpoints. Porcelain
status includes untracked files and disables submodule ignore settings.
Visible changes report `dirty: true`. An apparently clean worktree with a
change-hiding index flag, such as assume-unchanged or skip-worktree, reports
`dirty: null`. An unexpected Git failure during either endpoint sample fails
the run with Git's diagnostic and records an incomplete error with an unknown
end identity. Changes reverted between samples can escape detection.
Ignored untracked files, external inputs,
and recursive content verification are outside the scope of the endpoint
claim. The effective policy digest is recorded separately. The schema-4 stdout
document carries the trusted-input evidence for trusted runs.

## Result: `worklist --json`

Selected checks and their prerequisites run in the repository itself, as with `check`, and may
write what `check` writes. The worklist no longer runs its checks in a temporary copy.

`worklist --json` writes exactly one JSON document to stdout. Its schema is 1:

```json
{
  "schema": 1,
  "active_layer": "detail",
  "layers": [
    {"name": "elimination", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "architecture", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "interface", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "shape", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "detail", "checks": ["crap", "verification"], "debt": 7, "baseline_entries": {"crap": 5, "verification": 2}, "accepted": {"crap": 0, "verification": 0}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []}
  ],
  "accepted": {"crap": 0, "verification": 0},
  "advisory_findings": [],
  "rows": [
    {
      "check": "crap",
      "subject": "pkg/alpha.py:alpha",
      "churn": 2,
      "bound": 25,
      "value": 20.0,
      "churn_x_value": 40.0,
      "location": "pkg/alpha.py:1-6"
    }
  ],
  "slack": [
    {
      "check": "verification",
      "subject": "tests:tests:executed",
      "bound": 1,
      "value": 3,
      "slack": 2
    }
  ],
  "notes": [
    {"check": "crap", "subject": "other/existing.py:ghost", "reason": "unmeasured"},
    {"check": "verification", "subject": "tests:missing:executed", "reason": "not measured"},
    {"check": "crap", "subject": "pkg/alpha.py:removed", "reason": "no longer exists"},
    {
      "check": "crap",
      "subject": "pkg/ghost.py:ghost",
      "reason": "churn not measured",
      "file": "pkg/ghost.py"
    }
  ]
}
```

`schema` is the integer version `1`. The required arrays `rows`, `slack`, `notes` and
`advisory_findings` are empty when there are no entries to report. Each advisory finding includes
its `check` ID. The `accepted` object gives accepted entry counts by check ID for the requested
checks, or across the full ledger in the default worklist. The default worklist also reports
`active_layer` and the ordered `layers` ledger.
The ledger marks any later tree advisory checks skipped after the active layer was found.

`rows` holds only `max` debt entries whose bound is strictly above the check's threshold, whose
subject is measured and whose finding's file has Git history. Rows are ranked by `churn_x_value`
descending, with ties ordered by check ID and subject. Maximum bounds at or below the threshold
do not appear in rows or notes.

| Row field | JSON type | Meaning |
| --- | --- | --- |
| `check` | string | Selected check id. |
| `subject` | string | Baseline subject identifier. |
| `churn` | integer | Complete number of commits `git log --follow` reports for the finding's file, treating its path literally. |
| `bound` | number | Baseline maximum allowed value. |
| `value` | number | Current measured value. |
| `churn_x_value` | number | `churn * value`, used for ranking. |
| `location` | string | Finding's display location, such as a file and line range. |

`slack` holds every measured `min` debt entry, independently of the check's threshold. Minimum
bounds do not appear in `rows` and need neither a source location nor churn. Maximum bounds have no
`slack` field or entry; their rows report the current value and maximum bound instead.

| Slack entry field | JSON type | Meaning |
| --- | --- | --- |
| `check` | string | Selected check id. |
| `subject` | string | Baseline subject identifier. |
| `bound` | number | Baseline minimum required value. |
| `value` | number | Current measured value. |
| `slack` | number | `value - bound`: the measured room above the minimum floor. |

Numeric values are unrounded. The human report displays bounds, values, products and slack to one
decimal.

`notes` holds eligible maximum entries and minimum entries that cannot be reported in `rows` or
`slack`. Every note has `check` (string check id), `subject` (string baseline subject identifier) and
`reason` (string from the table below). The optional `file` is a string present only for
`churn not measured`, naming the finding's file.

| Note reason | Meaning |
| --- | --- |
| `unmeasured` | A missing `max` subject lies outside the adapter's completed measurement domain; its absence is not evidence of deletion. |
| `not measured` | A missing `min` subject lies outside the adapter's completed measurement domain; no slack is fabricated. |
| `no longer exists` | A missing subject, for either bound direction, is absent within the adapter's completed measurement domain and is classified as resolved. |
| `churn not measured` | A current maximum-bound finding exists, but Git reports no commits for its file. |

A missing current finding alone does not mean a subject no longer exists: the ratchet's measurement
domain determines which of the first three states applies. A Git command that fails makes the command
exit 1 and write no document.

## Result: `debt --json`

`debt --json` reads the policy and its baselines and measures advisory checks and their
prerequisites. It writes exactly one JSON document to stdout. Its schema is 1:

```json
{
  "schema": 1,
  "revision": "0123456789abcdef0123456789abcdef01234567",
  "checks": [
    {
      "id": "crap",
      "baseline": "quality-gate-crap.toml",
      "entries": 2,
      "debt": 1,
      "accepted": 1,
      "rows": [
        {
          "subject": "pkg/alpha.py:alpha",
          "bound": 8,
          "threshold": 6,
          "reason": "measured above the threshold"
        }
      ]
    }
  ],
  "debt": 1,
  "active_layer": "detail",
  "layers": [
    {"name": "elimination", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "architecture", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "interface", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "shape", "checks": [], "debt": 0, "baseline_entries": {}, "accepted": {}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []},
    {"name": "detail", "checks": ["crap"], "debt": 1, "baseline_entries": {"crap": 1}, "accepted": {"crap": 1}, "advisory_findings": {}, "unmeasured_advisory": [], "failing": []}
  ]
}
```

`revision` is the resolved commit SHA read by `--revision`, or null when the policy and baselines come
from the working tree. With `--revision`, the report depends only on files committed at that revision:
no adapter reads a candidate input from the working tree. `checks` follows policy order and holds one
object per check with a baseline, including a check with no debt. A policy with no baseline has an empty
`checks` array and `debt` 0. `debt` is the sum of every check's `debt`.

| Check field | JSON type | Meaning |
| --- | --- | --- |
| `id` | string | Check id. |
| `baseline` | string | Baseline path as the policy names it. |
| `entries` | integer | Number of baseline entries. |
| `debt` | integer | Number of debt entries eligible for the baseline summary. |
| `accepted` | integer | Number of accepted entries. |
| `rows` | array | One object per debt entry, in baseline order. |

The baseline summary lists debt entries with direction `max` when the check has no threshold or
the bound is strictly above the threshold. The layer ledger counts all stored debt entries.
Every row has `subject` (string), `bound` (number), `threshold` (number, or null when the check
has no threshold) and `reason` (string, empty if absent from the entry).

An unreadable revision, a policy or baseline that cannot be read or parsed, or a baseline the policy
names that is missing at that revision exits 2 with a message naming the revision and path. A baseline
path with an embedded NUL is rejected the same way in either mode. It never reports zero for an error.

## History measurement

The optional top-level `[history]` policy table configures the `history` report in the gate result.
The report is independent of enforcement and the debt layers.

| Key | Type and default | Meaning |
| --- | --- | --- |
| `commits` | Positive integer, required | Maximum number of first-parent commits ending at the measured revision. |
| `min_revs` | Positive integer, 5 | Minimum eligible revisions for each file in a coupling pair. |
| `min_shared_revs` | Positive integer, 5 | Minimum eligible revisions shared by the pair. |
| `min_coupling` | Integer from 0 to 100, 30 | Minimum coupling degree for a reported pair. |
| `max_changeset_size` | Positive integer, 30 | Maximum number of files touched by an eligible commit. |
| `reasons` | Table of non-empty strings | Reason for each explicitly set nonzero history key. |

The report uses one `git log --numstat --no-renames` over locally available first-parent commits.
Git presents a shallow boundary as a root diff. The first-parent diff of a merge accounts
for changes brought in by that merge. A separate zero-context diff walk maps the function spans
provided by the selected CRAP checks.

`history.status` is `"measured"` when the report contains the fields below. When it reads
`"not measured"`, the report contains a string `reason` and, for a failed Git command or invalid
output, `command` with the Git argument array. The reason for an omitted policy table is
`the policy declares no [history]`. An error that prevents evaluation also supplies its reason.

| Measurement field | Contents |
| --- | --- |
| `range` | `newest` and `oldest` are inclusive commit IDs. `commits` is the actual number read, including empty commits. |
| `follow_renames` | Always `false`. Churn follows literal paths. |
| `files` | Object keyed by Git path. Each row has `revisions` (commits touching the path), `added` and `deleted` (totals from numstat). A binary change increments revisions and contributes zero lines. |
| `functions` | Array keyed by each CRAP row's `path`, `subject`, `start_line` and `end_line`, including module subjects if scored. The inclusive line span is in the same coordinates as CRAP. |
| `functions[].revisions` | Number of commits with a zero-context diff hunk touching the mapped span. Multiple hunks in one commit count once. A whole span that was removed and reinserted with a unique exact match is mapped to its prior location. |
| `functions[].added`, `functions[].deleted` | Number of added lines in the span and deleted lines in the touching hunks. For a deletion-only hunk, its boundary must be inside the span. |
| `functions[].stopped` | Null when mapping can continue through the window. Otherwise an object with `commit` and `reason`. A deletion, whole-range replacement or binary change can end mapping. The stopping commit counts when a hunk touches the span. A null `commit` marks a stop in the uncommitted changes used to align CRAP to the measured revision. |
| `coupling` | Array of pairs meeting all thresholds, sorted by the `left` and `right` paths. `shared_revisions` counts eligible commits touching both paths. `degree` is `floor(100 × shared revisions / mean(revisions of left, revisions of right))`. |
| `skipped_large_changesets` | Number of commits touching more than `max_changeset_size` files, excluded from both the numerator and denominator of coupling. Churn includes them. |

## Repository map

`check --map PATH` writes the repository map for the run that just executed. It uses the same
projection as `map` and can be combined with `--json`. Without `--map`, `check` writes no snapshot.
An output write failure exits 2 and names `PATH`.

`map RESULT.json [--output PATH]` projects a saved schema-3 or schema-4 check result.
It writes one JSON document to stdout or to `PATH`. Invalid and missing inputs are usage
errors that name the input. The projection uses the saved evidence and reads no checkout.

| Field | Contents |
| --- | --- |
| `schema` | The string `repo-map/1`. |
| `revision`, `dirty`, `policy_sha256`, `decision`, `state` | The corresponding gate result fields. |
| `scope` | `full` for full, prune or record runs, and `targeted` for targeted or partial runs. |
| `result_scope` | The original scope spelling from the gate. |
| `base`, `resolved_base`, `diff_base`, `policy_diff_bases`, `widening_reasons` | Original base and widening fields, with null for missing values. |
| `failed_checks` | Ordered IDs of checks whose `satisfied` field is false. |
| `checks` | Rows with the result's `id`, `adapter`, `execution`, `outcome`, `satisfied` and `reason`. |
| `not_run` | Rows with `check` and `reason` for checks whose execution was `not_run` and checks named in the layer ledger but absent from the result. |
| `not_measured` | Rows with `check` and `reason` for applicable checks whose execution or outcome indicates unavailable measurement, and for applicable graph checks that lack an `edges` measurement. A partial measurement can still have measured nodes and edges. |
| `unresolved_edges` | Rows with `check` and the unchanged unresolved `edge` record from that check. |
| `edges` | Combined list of recorded edge rows. History coupling pairs carry `source: "history"`, `left`, `right`, `shared_revisions` and `degree`. Measured module graph pairs also appear in this list. |
| `module_graph_edges` | An array of pairs with `source: "module_graph"`, `from`, `to` and `count` when at least one saved contracts, graph or tree check recorded `measurement.edges`. The array is empty when those measurements found zero edges. When no check recorded that field, an object has `status: "not measured"` and a `reason` naming any graph checks in the result and their execution and outcome. Each graph occurrence is identified by endpoints, line and kind. Across reports, the greatest count for each occurrence contributes to its pair's total. |
| `hotspot_formula` | The formulas by node kind. `file` is `revisions * sum(function complexity)` and `function` is `revisions * complexity`. |
| `active_layer`, `layers` | The active layer and repository-wide layer ledger from the result. |
| `finding_totals` | Check IDs mapped to `total`, `blocking`, `baselined`, and `measurement` counts. Totals include every row of the check's `findings` array. |
| `unlocated_findings` | Findings without a file location, each with `check`, `kind`, the original `finding`, and an empty `locations` array. |
| `plan` | The ordered [clean-up plan](#repository-map-plan) and its ranking evidence. |
| `clone_groups` | Reported clone groups, each with `check`, `kind`, and the original `finding`. |
| `baseline_entries` | Reported baseline evidence. Each row has `check` and `status`. A `reported` entry has its original `finding` and `kind`. A `resolved` or `not measured` entry has its `subject`. |
| `inventory` | The inventory check's `measurement.inventory` array. An error result without an inventory check has an empty array. |
| `unreported_findings` | The unavailable-overlay object that applies to a check missing from a node's `findings` object. |
| `modules` | Module nodes sorted by name, followed by an `unassigned` node if needed. Module names and members come from `module-contracts` ownership evidence. Files without an owner go under `unassigned`. |

Every unavailable-overlay object has `status: "not measured"` and a string `reason`.
File and function churn and hotspot overlays use the unavailable `history` report's reason.
An older result without the field gives the reason `no history measurement in result`.
Omitted check IDs can only be recovered from the recorded layer ledger, and only baseline
evidence serialized by the check is available to the projection. An empty evidence array
reports zero recorded rows, with availability indicated by the corresponding check and overlay.
Adapter descriptors declare the measurement fields read by the map.

A finding with `blocking: true` has kind `blocking`. Otherwise, `covered_by_baseline: true`
gives it kind `baselined`. For raw findings without a `blocking` flag, a check's `fail`
outcome gives its findings kind `blocking`, including advisory findings whose check is
satisfied. Remaining findings have kind `measurement`.

| Node | Field | Contents |
| --- | --- | --- |
| Module | `name` | Module name or the fallback bucket `unassigned`. |
| Module | `ownership` | An object with `status: "measured"` when the result carries an ownership record. Without that record, all files go under `unassigned` and `ownership` and `layer_debt` have `status: "not measured"` and reason `module-contracts did not record ownership`. |
| Module | `layer_debt` | An object with `status: "measured"` and `counts` keyed by layer when ownership is available. Each finding contributes once to its check's layer for each module owning one of its recorded paths. Counts cover the saved findings, and layers without attributed findings are omitted. |
| Module | `size` | Required report-only object with `status: "measured"` and integer `files`, `text_files`, and `lines`. Counts cover every file in the node, including `unassigned`. All files count toward `files`. Only inventory rows with `kind: "text"` contribute to `text_files` and the sum of `lines`. |
| Module | `fan_in` | Required report-only object with `status: "measured"` and `modules`, the sorted, distinct owners of source files with a `module_graph_edges` edge into a file owned by this module. Edges between files in the same module, edges without two owners, and history coupling are excluded. If `module_graph_edges` has `status: "not measured"`, this object carries the same status and `reason`. |
| File or module | `finding_counts` | Counts keyed by `blocking`, `baselined`, and `measurement`. A finding contributes once per distinct file and once per distinct module it touches, including the `unassigned` bucket. |
| Module | `files` | File nodes sorted by path. Includes all inventoried paths and paths evidenced by ownership, graph measurements and selections, the change scope, findings, or CRAP measurements. History overlays apply to those paths. |
| File | `path` | Literal path from the result. |
| File | `class`, `lines`, `kind` | Class, line count and kind from the inventory row. These fields come from recorded inventory evidence. |
| File | `functions` | Scored subject nodes sorted by start line, end line and subject. |
| Function | `subject`, `start_line`, `end_line` | Literal subject identifier and its inclusive source span. |
| File or function | `crap` | Object keyed by measured or attempted CRAP check ID. A file with a scored subject has `status: "measured"`. A scored subject has that status and the original measurement row. Missing evidence has `status: "not measured"` and a reason. The map requires `measurement.function_measurements` on every recorded CRAP check. The array is empty when no scores were recorded. |
| File or function | `churn` | `status: "measured"` with integer `revisions`, `added` and `deleted`. A function also has `stopped` from its history row. An evidenced file untouched during a measured history window has zero counts. A function with no matching history row has an unavailable overlay. |
| File or function | `hotspot` | `status: "measured"` with the integer `score` from the formula when both churn and measured complexity are available. A file sums complexity once per distinct subject and span. An unavailable overlay explains missing churn or complexity. |
| File or function | `findings` | Object keyed by check ID. Each entry has `status: "measured"` and `items`. Each item contains `kind`, the original `finding`, all `locations` for the node and the first of those locations in `location`. Each location gives `path`, `start_line`, and `end_line`. A function receives each finding with at least one overlapping span once. A missing key means `not measured` for this overlay. |
| File or function | `clone_groups`, `baseline_entries` | An object containing `status: "measured"` and `items` when located evidence exists for that node, or the unavailable-overlay object. Items include the finding fields above and `check`. |

Paths, subjects and diagnostic text are literal strings. Locations use structured path and line
fields from the result.

### Repository map plan

| Field | Contents |
| --- | --- |
| `active_layer` | The gate result's active layer, or null. |
| `layers` | Entries in gate order with `name`, `status`, and `checks`. The recorded active layer is `active`. Subsequent layers and earlier layers with issues are `waiting`. Earlier layers without issues are `done`. When the active layer is null, layers with issues are `waiting`, and the others are `done`. |
| `layers[].checks` | Check entries in the layer's declared check order. Includes failed checks, checks with baseline entries or advisory findings, and checks with recorded unmeasured advisory obligations. |
| `layers[].worklist` | Ranked entries for the checks in the active layer. Only the active layer has this field. |
| `unlayered_checks` | Check entries for failures or debt among checks with no layer assignment. |
| `churn` | `source: "worklist"` with `errors` when the result supplies complete counts. Older results can give `source: "history"` with the saved `range` of windowed churn, or a null source with a `reason` when churn is unavailable. |

Each check entry gives the check ID in `check`, the sum of its reason counts in
`count`, a `reasons` array, and up to five ranked `top_items`. Each reason has
`kind`, `count`, and `reason`. Kinds are `blocking`, `baseline`, `advisory`,
`not measured`, and `check failure`. Baseline counts use the layer ledger when
available and include unmeasured or resolved entries still stored in the baseline.
A check that fails without findings or could not measure can have a count of zero.
For unavailable measurements the reason preserves the gate's diagnostic, which can
name required inputs such as `--diff-base`.

Ranked items use the [worklist row fields](#result-worklist---json) and its descending
churn × current value sort. Rows cover measured maximum baseline entries above threshold
and blocking findings with numeric values and file churn. An unbaselined item has a null
`bound`. Items whose value or churn is unavailable are represented in the check's reason
counts. For older results, windowed churn supports ranking for paths in the saved history.

## Versions and superseded proposals

* Policy: `schema = 2`.
* Result: `schema = 3`; `schema = 4` when `--policy-from` adds `trust`.
* Baseline: the `check`/`metric_version` header above; no separate baseline
  schema number.
* Worklist result: `schema = 1`.
* Debt result: `schema = 1`.
* Repository map: `schema = "repo-map/1"`.
* Metric versions: `command-exit/1`, `test-count/1`,
  `jscpd-clone-occurrences/1`, `python-lines/1`, `elisp-edebug/1`, `shell-xtrace/1`,
  `elisp-lint/1`, `verification/1`,
  `inventory/1`, `hygiene/1`, `module-contracts/1`.

The following proposals in the historical plans are superseded and are not part
of the version-2 contract:

* mandatory tier 3 for every module;
* a separate `[[waiver]]` table;
* MCP and SARIF result surfaces before a consumer exists;
* the `python-lines-branches/1` metric (line coverage only is version 2).

The plans remain as design history. Use this document when implementing or
consuming the gate.
