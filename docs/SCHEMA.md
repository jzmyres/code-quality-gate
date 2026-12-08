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

Emacs Lisp checks run the `emacs` found on PATH, and only when the selection contains Emacs Lisp files.

## Process memory budget

Each `qg.py` command measures the budget once, before any subprocess starts. It takes the
minimum of `MemAvailable` from `/proc/meminfo` and the readable cgroup v2 headroom values along
its membership path through the cgroup root. Headroom is `memory.max` minus `memory.current`,
with a floor of zero. The gate skips levels with an unlimited `memory.max` or unreadable memory
files. An unreadable `/proc/meminfo` or a missing `MemAvailable` line stops the command with a
diagnostic naming the file and expected field.

The gate divides the budget in bytes by `runner.default_workers()` and rounds down. It lowers the
process's soft and hard `RLIMIT_DATA` to that share or its smaller inherited limit. Every
descendant inherits the cap on private writable memory. In a Python `tests` check or a `command` check's
`run` list, the standalone argument `{workers}` expands to that worker count; embedding `{workers}`
inside a longer argument is a usage error. The `check --cpu-unit` flag selects how the gate sizes
the worker count. With `logical` (the default), it counts logical CPUs in the process's affinity
mask. With `physical`, it counts the distinct CPU sibling groups represented in the mask.
Both units cap the count at the effective cgroup CPU quota. Physical mode reports an error for
unreadable or inconsistent sibling masks.

The startup log on stderr contains one line,
`memory: <N> MiB per process (<A> MiB available / <W> <unit> workers)`. When the inherited limit is
smaller, the line reads `memory: kept inherited limit of <N> MiB per process (<W> <unit> workers)`.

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

[classes.test]
code = true
test = true                   # optional boolean; true when the class holds test files
description = "Python tests"
checks = ["tests", "fails-first"]

[classes.config]
code = false
description = "Configuration"

[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["python"]

[checks.lint]
adapter = "lint"
tier = 1
enforcement = "enforced"
# baseline = "quality-gate-lint.toml"
# load_path = ["lisp", "emacs/lisp"]  # optional repository-relative directories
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
adapter = "tests"
tier = 1
enforcement = "enforced"

[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = "^Ran (\\d+) tests? in"   # required; one capture group
skipped_pattern = "skipped=(\\d+)"        # optional; one capture group
budget_seconds = 900          # optional
reasons.budget_seconds = "allow up to 15 minutes for the configured command"
coverage = "line"             # optional; "line" (default) or "branch"

[checks.legacy-tests]
adapter = "tests"
tier = 1
enforcement = "enforced"

[checks.legacy-tests.lisp]
suite = "tests/config-tests.el"     # required repository-relative regular file
load_path = ["lisp", "emacs/lisp"]  # optional repository-relative directories
budget_seconds = 900                # optional
reasons.budget_seconds = "allow up to 15 minutes for the configured command"

[checks.crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "tests"            # an earlier tests check with a Python runner
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
baseline = "quality-gate-crap.toml"

[checks.crap.python]

[checks.legacy-crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "legacy-tests"     # an earlier tests check with a Lisp runner
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
baseline = "quality-gate-crap-legacy.toml"

[checks.legacy-crap.lisp]

[checks.shell-crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "tests"            # an earlier tests check with a Python runner
threshold = 6                 # optional; finite
reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"

[checks.shell-crap.bash]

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

Each `tests` check requires exactly one runner table. Use `[checks.<id>.python]` for
Python or `[checks.<id>.lisp]` for Emacs Lisp. Keep runner settings and their numeric
reasons inside that table. See [Test suites](checks/tests.md) for the runner contracts.

Rules:

* `schema = 2` is mandatory. Unknown keys are configuration errors.
* Optional top-level `python_import_roots` configures Python import analysis. See
  [Python import roots](#python-import-roots).
* `[modules]` requires `[checks.module-graph]` with `adapter = "module_graph"` and
  `enforcement = "enforced"`. Its `classes` selection must include each owned code file.
  A `[checks.module-contracts]` table is a configuration error.
* Each `[modules.NAME]` requires `entry_points` and `allowed_dependencies` arrays of unique
  strings. It also requires a nonempty `files` array of unique patterns unless the module
  declares `residual = true`. `files` uses case-sensitive `fnmatchcase` over the full
  repository-relative path. A wildcard can span slashes. A policy may declare at most one
  residual module. Its `files` array must be omitted or empty. `residual` is a boolean and
  defaults to `false`. `entry_points` names exact repository-relative files. Both path arrays reject
  empty, `.` and `..` components and NUL characters. `allowed_dependencies` names modules anywhere
  in the table. Invalid declarations exit 2.
* Optional `[capabilities.NAME]` tables declare a nonblank capability name and exactly two
  required fields. `owner` is a nonblank string naming a declared module. `entry_points` is a
  nonempty array of distinct, exact, case-sensitive repository-relative paths. The paths reject
  glob syntax, empty, `.` and `..` components, and NUL characters. Declaring any capability
  requires `[modules]` and the enforced graph check. An omitted or empty `[capabilities]` declares none.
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
coverage requirement means a check for the adapter must select, with enforcement set to `enforced`,
every file of each applicable detected language that the adapter judges. The adapter's descriptor
states whether it judges test-flagged files and whether it judges files of `code = false` classes;
a file of a class it does not judge is not required. A coverage error names the adapter, the
language, the file and its class.
Ordinary check selection comes from `[classes.NAME].checks`. The module graph uses
`[checks.ID].classes`. Whether a file is a test is the boolean `test` flag of its class
(`[classes.NAME].test`, default `false`); path-scope, fails-first, the native test runners
and verification all read that one flag.
Consumer behaviour changes from this flag, taking effect at each consumer's pin bump:
safe-agent-harness's Python suite files are its test-flagged files instead of unittest discovery
(this adds `tests/support.py`), and its preflight `--files` selection is the reached test-flagged
files; emacs-config's two Lisp test checks each see every test-flagged Lisp file instead of their
one declared suite; emacs-config's doctest `shell-tests` check has no test-flagged Python file, so
its `scripts/*.sh` count as production files for shape and module depth.
The per-file requirement changes two more consumers at their pin bumps: safe-agent-harness (pin
876acee) loads unchanged; emacs-config (pin 5adb939) fails until `emacs/straight-lockfile.el`
(Lisp, class `data`, `code = false`) is selected by `comments`, which judges non-code files, and
`emacs/early-init.el`, `emacs/init.el` and `emacs/local.example.el` (class `startup`) are selected
by its Lisp tests and CRAP checks (`emacs-tests`, `emacs-crap`). Those class edits and the checks'
results on those files are emacs-config's work at its pin bump.
Each profile rule declares exactly one scope. A language rule names the evidence driver it
reads from the language record. A repository-wide rule applies to every consumer.
The adapter descriptor determines which languages a check reads. By default, these are
the languages of its selected files. The `tests` and `crap` adapters use their policy
sub-table language, `fails_first` uses the runner languages of the tests checks it replays,
and `module_depth` uses the languages of the files owned by declared modules.
Inventory assigns `make` to `Makefile`, `GNUmakefile`, and `*.mk`, `toml` to `*.toml`,
and `yaml` to `*.yaml` and `*.yml` when a configured interpreter does not supply the language.
For each language the check reads that lacks the named driver, the runner prints
`{prefix}: {language}: not measured (no {driver} reader)` once and adds a row with
`language`, `driver`, and `paths` to `measurement.missing_readers`. The `paths` array
lists every selected path for that language in path order and is empty when the check
reads the language by policy. If any files the check reads have no detected language,
the runner prints `{prefix}: unknown language: not measured (3 files: a.x, b.y, c.z)`
once and adds a row with `language: null`, the named `driver`, and all unknown-language
paths. For more than 10 files, the printed line lists the first 10 in path order and
ends the list with `and <n> more`. The runner is the sole
reporter of missing language readers, and `measurement.missing_readers` is the only result
field for these gaps. The field is absent when there are no reader gaps.
File-level `measurement.not_measured` rows use `path` and `reason` when a
driver reports that it has no measurement for a file, such as Bash speculative
generality.

When a Python-reading check cannot read, decode, or parse a selected source file,
it reports an `error` outcome and exits 1 with `cannot read <path>: <reason>` in
`diagnostics.error`. `module-graph` and `module-depth` retain their recorded reader
refusals and partial measurements. `secrets` withholds digest proof for content
it cannot parse and continues scanning it.

Each [check document](checks/) states its standard profile rule.

The `secrets` check targets the private snapshot directory and scans
root `.betterleaksignore` and `.gitleaksignore` separately as explicit file targets when present.
The check reports repository-relative paths.
Its measurement always has `verified_sha256_provenance` and `verified_tracked_file_digests`, the
counts of findings verified by a declared payload digest and by the digest of a tracked regular
file. Both proofs are recomputed, so they apply in every run. `verified_digest_fields` and
`digest_field_locations` appear only when `digest_fields` take effect, which requires a policy
from the `--policy-from` directory. See [Public digests](checks/secrets.md#public-digests).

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
the pinned Betterleaks scanner.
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

The module graph searches those directories
in order for absolute imports and then search the importing file's directory. A relative import
starts from the package containing the importing file under its most specific configured root.
When no configured root contains the file, relative imports resolve from the file's own directory.
Python mutation uses names relative to the same roots to associate test imports with changed
production functions. This setting controls static analysis. Test imports at run time use the
suite's own setup.

A package initializer has its package's dotted name and its explicit `.__init__` import name.
A file can also have multiple dotted names when configured roots overlap. Graph extraction and
mutation fail when two files in their inputs provide the same dotted name.

### Test cost measurement

The `test_cost` adapter reports `metric_version = "test-cost/4"`. It uses the pooled
`measurement.median_cpu_seconds` of the original suite runs as the denominator for all readings.
The general `max_test_cost_medians` ceiling uses in-run CPU for unchanged tests. The optional
`max_changed_test_cost_medians` applies to new, assertion-altered and setup-changed native test
IDs as classified by fails-first. Changed tests use the general ceiling when the changed-test
ceiling is unset. `measurement.changed_test_scope` gives the base or the reason the scope could
not be measured. Without a judged diff base the general ceiling applies.

Only changed tests that exceed their applicable in-run limit are candidates. Re-runs execute one
native ID at a time in subject order, in a fresh process with the suite's command, environment and
coverage instrumentation. The temporary evidence is removed after each result is read.
The alone CPU divided by the original check median determines the candidate's verdict.
A failing alone run, missing adapter support, unusable evidence or an exhausted test-cost budget
leaves the candidate and check `not measured`. Both unittest entry points and pytest support
re-runs. A pytest re-run selects a single native node ID with the suite's configured xdist options.

`measurement.slowest_tests` ranks up to ten test rows and `measurement.changed_tests` lists
measured changed tests in subject order. Test rows and finding measurements carry
`cost_medians`, `cpu_seconds`, `wall_seconds`, and `reading` (`in-run` or `alone`).
Changed-test rows include `in_run_cost_medians`, `in_run_cpu_seconds` and `confirmed`.
`alone_cost_medians` appears when a re-run yields usable evidence. `confirmed` is true when
the alone cost exceeds the applicable limit. When a candidate cannot be judged, its `alone`
object carries a `status` of `not measured` and a reason.

| `measurement.confirmation` field | Count |
|---|---|
| `candidates` | Changed tests that exceed their in-run limit |
| `rerun` | Candidates re-run alone |
| `confirmed` | Candidates whose alone reading confirms a violation |
| `not_measured` | Candidates whose alone reading could not be judged |

See [test_cost policy and reporting](checks/test_cost.md).

### Evidence and obligations

Each adapter's parser declares the evidence for the configured check.
The same `tests` evidence identifies producers for verification and its
`requires` validation, and for evidence obligations:

| Adapter | Evidence |
|---|---|
| `command` without `tests_pattern` | `static` |
| `command` with `tests_pattern` | `tests` |
| `tests` | `tests` |
| `test_cost` | `static` |
| `lint` | `static` |
| `types` | `static` |
| `untyped_interior` | `static` |
| `names` | `static` |
| `clones` | `duplication` |
| `crap` | `crap` |
| `shape` | `duplication` |
| `path_scope` | `static` |
| `module_graph` | `static` |
| `module_depth` | `static` |
| `surface_owner` | `static` |
| `env_surface` | `static` |
| `comments` | `static` |
| `swallowed_errors` | `static` |
| `compat_shims` | `static` |
| `speculative_generality` | `static` |
| `mutation` | `static` |
| `fails_first` | `static` |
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

Coverage is pinned once per supported interpreter as `coverage_cp312` and
`coverage_cp313`, each a Linux x86_64 platform wheel that contains coverage's
C tracer. The Python adapters use `coverage_cp{major}{minor}` for the running
interpreter and refuse any other interpreter as `unsupported`, naming the
running version and the pinned names.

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
configured `direction`. Loading, merging, evaluation and pruning all use this rule.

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
  An accepted bound looser than its subject's threshold requires an `expires` date.
* The writer emits `reason` only when non-empty and `accepted` only when true.
  `--prune` preserves the reason and kind of surviving entries.
* Otherwise, `expires` is an optional TOML date. A date equal to today still covers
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
Each adapter declares its layer and measurement source. The `test_only` adapter belongs to
`elimination` and checks the current tree. Configure it as `[checks.test-only]` and assign it to
the production classes it should measure. It uses the common tier and enforcement keys and has
a fixed threshold of zero. Each finding reports the definition's location and a test file that
uses it. [Test-only check](checks/test_only.md)

The `tests` and `secrets` adapters are correctness checks, and either a
baseline or advisory enforcement on one of them is a configuration error. A `command` check with a
baseline or advisory enforcement requires a `layer` key set to one of the five layer names.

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
A base policy's keys that the current gate does not read are ignored; the working tree and
`--policy-from` policies reject them.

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

The `comments`, `swallowed_errors`, `compat_shims` and `env_surface` checks
report violations in `findings` with or without a baseline. A finding groups
matching occurrences by subject and reports their count, location ranges, and
measurement details. For non-Python sources, a reader failure produces an `error`
outcome with the reader's diagnostic.

## Progress events

`check --progress` and `survey --progress` write one flushed stderr line per event. Each line starts with the literal
prefix `qg-progress `, including the trailing space, followed by one JSON object. Human-readable
output can appear between events. Progress lines are emitted only with `--progress`.

| Event | Fields | Timing |
| --- | --- | --- |
| `plan` | `total` is the number of planned checks and `checks` lists their IDs in run order. | Once, before any check runs. A `check` plan begins with `inventory` and `hygiene` and includes selected policy checks and their prerequisites. A `survey` plan lists `inventory` and `module-graph`. |
| `start` | `check` is the check ID. | Once per planned check, at dispatch. A work unit containing several checks emits a start for each one. |
| `done` | `check` is the check ID, `state` is the check state string, and `seconds` is the numeric elapsed wall time since its start. | Once per planned check, on result delivery. A skipped check has state `not measured`. |
| `end` | `decision` is the run decision string. | Once, after all checks in the plan have been accounted for. |

The `event` field identifies the event type. The parent emits all four event types, including
when checks run in worker processes. In a concurrent run, several `start` events can precede
the next `done` event. A retry keeps the original start time. A completed check reports `pass`
or `fail`, and a check that does not apply reports `not applicable`. Incomplete measurements
report `not measured`. If a handled error interrupts a plan, checks without results finish as
`not measured`. The parent emits a start for each check it skips before dispatch and ends the
stream with decision `error`.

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
  "classes": {
    "python": {"code": true, "checks": ["tests"], "description": "Python source"}
  },
  "checks": [
    {
      "id": "tests",
      "kind": "check",
      "tier": 1,
      "enforcement": "enforced",
      "adapter": "tests",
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
* `repository` - the consumer root's directory basename, when the run captures consumer identity.
* `revision`, `dirty` - the consumer's HEAD (or null) and worktree state.
  CLI error documents can report null for both fields.
* `policy_sha256` - the effective policy file's SHA-256, or null. With
  `--policy-from` and an unauthorized candidate policy, this is the trusted
  directory's policy; an authorized replacement is the candidate's.
* `decision` - the landing decision, `accepted`, `accepted_with_exceptions`, `partial`,
  `preflight`, `rejected`, `blocked` or `error`.
* `state` - the tree compliance decision, `accepted`, `accepted_with_exceptions`,
  `partial`, `preflight`, `rejected` or `error`. The same decision rule evaluates built-in results,
  checks without the adapter's change-check designation, and the tier obligations using those results.
  Change checks and layer order are excluded. This field is required, including in error
  documents. A result reader refuses an input with missing `state`.
* `classes` - the effective policy's class table, keyed by class name. Each entry has a boolean
  `code` flag, an array of configured check IDs in policy order, and a string `description`.
  Preflight error documents can omit the table.
* `checks` - `inventory`, `hygiene`, and the configured checks that ran, in that order.
* `guidance` - required except when `decision` is `error`, when it may be absent.
  `general` contains the bundled `order`, `principles`, and `refused` arrays of strings.
  `adapters` maps every adapter in `checks` to its `principle`, ordered `fixes`, and
  `refused` array, regardless of the check's outcome. It includes the guidance for
  baselined findings used in the cleanup plan.
* `obligations` - one entry per effective policy code class and required tier.
  In finalized partial and preflight runs, every pair, including each configured exemption,
  has `status: "not_evaluated"`, the tier's evidence names in `required`,
  `checks: []`, `caused_by: null`, and `reason: "partial run"` or `"preflight run"`.
  Preflight error documents have an empty array.
* `selected` - present only on a `check --only` result (including with `--policy-from`). Lists the requested check IDs and
  prerequisites in policy order.
* `preflight` - present only on a finalized `check --preflight` result (including with
  `--policy-from`). It has four keys, each in policy order. `not_covered` lists one `{id, reason}`
  object per configured check the run did not run, or `[]`. The reason is `runs a test suite`,
  `requires suite evidence`, or `requires uncovered check A, B` naming the checks in its
  requirement closure that did not run. A check skipped because inventory failed keeps its own
  check row and is not listed. `changed_only` lists the ids of the file-local checks measured on
  the changed paths alone, or `[]`. `widened` lists one `{id, reason}` object per file-local check
  that ran on every file, or `[]`. Its reason joins with `; ` one clause per cause:
  `the policy file PATH changed`, `the tool lock PATH changed`, `the gate source PATH changed`,
  `the gate checkout PATH changed`, `its baseline PATH changed` (for the declared path or the
  file it links to), `its baseline entry SUBJECT expired on DATE`, or
  `its baseline could not be read: ERROR`. Both keys describe the plan: a check that an inventory
  failure skipped reports that in its own check row. `widened` also lists each suite check that a
  preflight could run on selected files but ran whole. Its reason joins the changed policy,
  tool lock, gate source and gate checkout clauses above with the policy-order clause
  `the policy has no module graph check that a preflight runs` or
  `the policy orders the module graph check ID after CHECK`. When none of these apply, it names the
  measured graph's gap, `the module graph check ID did not extract the graph: REASON`,
  `the module graph check ID has unresolved imports or reader refusals`, or one
  `changed path PATH no longer exists` or `changed path PATH is not a module in the graph` clause
  per changed path outside the graph. Otherwise it is the suite adapter's own reason, such as
  `the suite command COMMAND (KIND) cannot select files`. `selected` lists one `{id, files}`
  object per suite check that ran on selected files, or `[]`: the sorted file paths handed to its
  runner. The test count is the check result's own.
* `scope` - `targeted` for bare `check` or `--base`, `full` for explicit full
  verification, `prune` for pruning (including with `--full`), `record` for baseline recording,
  `partial` for `--only`, and `preflight` for `--preflight`.
  The requested scope survives widening and errors.
* `base`, `resolved_base`, `changed_paths` - the selected scope reference spelling,
  its resolved merge base with HEAD, and the sorted path union against that merge base.
  The default reference for targeted runs is `main`. The union includes committed, staged,
  and unstaged changes, both names of a rename, and inventory-visible untracked paths.
  The gate inspects live files whose index flags hide unstaged changes. Unavailable or
  inapplicable values are null. A preflight has a null `base`; its `resolved_base` is the
  `--diff-base` commit and its `changed_paths` the path union against that commit.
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
  tool pins and each in-memory baseline under `effective_inputs`, and the gate
  program's own per-file SHA-256 values plus one combined `digest`. The `tools`
  section records each tool the run resolves, with its version and
  `payload_sha256` at first resolution in `identity_before` and at the end of
  the run in `identity_after`. An end-of-run tool digest is null when the install
  is missing or `invalid` when the tree has no digest. The protected scope is
  enumerated again for `identity_after`, including ignored untracked files,
  and an added or removed path is a difference; a refused candidate path is
  recorded as `refused`.
  `identity_after` is captured after the checks. A difference in any protected
  or effective input, tool payload or gate file makes the decision `error`
  (exit 2) naming the changed input. In a trusted prune this snapshot is taken
  before authorized baseline writes, so trust records the exact measurement
  inputs. See [prune under the trust root](TRUST.md#prune-under---policy-from).

Check keys:

* `id`, `kind` (`inventory`, `hygiene` or `check`), `tier` (null for
  built-ins), `enforcement`, `adapter`, `evidence` (array),
  `metric_version`.
* `execution` - `completed`, `budget` (a budget expired),
  `signal`, `error` or `not_run` (the check could not measure). It says how the
  attempt to produce evidence ended, independently of its verdict. A run that exceeds its overall limit (the sum
  of selected check budgets plus a 300-second allowance) produces a
  decision error instead of a check result. The module graph shares its 600-second budget
  across extraction and all its rules.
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
  `output_truncated`, and `error` when execution failed. The gate reads the tool
  reports it parses in full (Ruff JSON, mypy JSON and Emacs byte-compile output).
  For other check subprocess output, it captures up to 1 MiB and counts and
  discards any later bytes.
* `findings`, `resolved_baseline_entries`, `unmeasured_baseline_entries`.
  Numeric findings for minimum metrics include `direction: "min"`.
  Findings from `tests` include `measurement.failure` (the failure
  text or null) and `measurement.outcome` (the native outcome) from the first failing record
  for the subject in run order.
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
report fields for the `tests` adapter. Both runners translate native records into
passed, failed, skipped, errored or not run and retain the native outcome for reporting. Zero
executed tests, including an entirely skipped suite, fail with
`no test executed: N ran, M skipped; zero tests is not a pass`. A nonzero Python command exit is
included when applicable. The executed count is in `measurement`; a Python suite measurement and
the measurement of a Python `crap` check that requires it also carry `coverage_mode` (`line` or `branch`). Verification reports the skipped
count as `tests:ID:skipped`, which carries the original `ran` and `skipped` counts in its
`measurement`, and each suite test file that no executed test accounts for as `tests:ID:not-run:FILE`.
Configured summary patterns supply the aggregate counts for Python and command suites.
The Python runner reports `location_coverage = "partial"`. Failed or errored pytest
items supply a `locations` range at their definition in the repository, or at line 1 of the
item's collecting test file when the defining file lies outside the repository. A pytest row that
ran without a valid `path` and `line` makes the report invalid.
Each row of the pytest recorder's `data/pytest-results.json` carries `xdist_worker`: the
pytest-xdist worker ID that ran the test, or null when the controller ran it or it did not run.
A row naming a worker that saved no `.coverage.WORKER_ID` dataset in the data directory fails
the check with a reason naming the worker and the directory.

A ratchet finding has `subject`, its raw `value`, `bound` (or null), `threshold`,
`baseline_reason` (or null), `covered_by_baseline`, `blocking`, `location`,
`locations` and `expired`. `locations` is an array of objects with `path`,
`start_line` and `end_line`, or null when the source locations are incomplete.
Baseline errors carry `error`.

#### Failing-first test evidence

`fails_first` is an enforced adapter with no layer or baseline. Its metric
version is `fails-first/1`. Its test classes are the classes whose `test` flag is
`true`; the policy must declare at least one, or the check is a configuration
error. The optional `preserving_subjects`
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

If the diff from the base changes at least one file in a test-flagged class and every
class matched by a changed path is test-flagged, the result records
`test_only = true`. Unclassified paths count as neither side.
Classification uses the current rules with the base rules as a fallback.
For a strict change, after successful discovery, the check skips replay and passes with the reason
`test-only change: no production file changed, nothing to prove red`. The
human output also gives the new and altered test counts. Other strict changes
replay each new or altered ID once, grouped by suite, subject to trailer
exemptions. Preserving changes replay new and altered IDs regardless of
`test_only`.

The replay checkout combines base production files with the candidate's inventory
files of test-flagged classes. Declare classes containing defining files, support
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

#### Module depth measurement

The advisory `module_depth` adapter records static evidence with metric version
`module-depth/1`. Without a split module its check result has the outcome `pass` and the reason
`no limits set; measurement only`. Each module whose production files form two or more parts,
at least two of them used by another module, adds one finding with `subject` (the module name),
`parts` (the part count) and `message`. The message lists each used part's sorted files, at most
five followed by `and <n> more`, then the unused parts, and names the fix. With such findings the
outcome is `fail` and the reason is `<n> modules split into parts`.
The `measurement.modules` array contains one object per declared module, ordered by
descending interface width and then module name. Unmeasured modules appear last.

| Key | Meaning |
|---|---|
| `module` | Declared module name. |
| `files` | Number of owned production source files. |
| `lines` | Total physical lines across those files. |
| `definitions` | Number of callable definitions plus value definitions where measured. |
| `interface` | Number of those definitions with at least one call or value reference from production source in another declared module that has a resolved dependency edge to the defining file. Matches names within each language. |
| `values` | Number of value definitions, or null when any production file lacks value-use evidence. |
| `depth` | `lines / interface`, or null for an interface of zero. |
| `parts` | Number of connected groups of those files, joined by resolved dependency edges between two files of the module in either direction. |

The Python reader supplies classes and names bound by assignment or annotated assignment in
module scope. Emacs Lisp and Bash supply callable evidence only. When any production file lacks
value-use evidence, `definitions` and `interface` count only functions across the module, and
the check prints `module <name>: values not measured: <language> reads no value uses` once for
the module.

The runner records languages without a `shape_facts` reader in `measurement.missing_readers`.
A module with source in an unmeasured language has null values for all seven measurements.
A module has null values for all seven measurements and yields no split finding if the graph
extraction lists one of its files in its reader refusals, the `shape_facts` reader refuses a file,
or loading a file for that reader raises a filesystem error. Other modules are still measured.
A file in the graph reader refusals contributes no
dependency edge in either direction to any module's interface or parts. The check prints
`module <name> not measured: <file>: <reason>` for each such file, with `<file>:<line>` for a graph
refusal.

#### Verification measurement

When a selected language lacks a suppression reader, the runner records
its `language` and `driver: "suppressions"` in `measurement.missing_readers` and
prints `<language>: not measured (no suppressions reader)` with the check prefix.
When a test check's executed tests do not all name their defining file, the runner records the
suite's `language`, `driver: "test source"` and test files in `measurement.missing_readers` and
prints `<check>: not measured (no test source)` with the check prefix.
A passing test check whose recorded
sources name no suite file prints `<check>: not measured (no suite file)` and records
`driver: "suite file"` with an empty `paths` list. The two gaps are decided in this
order: test source, suite file.

#### Module contract evidence

The configured `module-graph` check uses `adapter = "module_graph"` and
`metric_version = "module-graph/4"`. With `[modules]` declared, failed inventory makes it
unsatisfied with `caused_by = ["inventory"]`. Its `findings` array retains ownership, extraction,
interface and capability diagnostics. Reader errors include `file`, `stage`,
`line` and `message`.
`measurement.owners` maps file paths to their resolved module names. It is present whenever
ownership resolution ran, including when dependency extraction was skipped or failed. An empty
object records that no files received owners.
Each distinct violating edge produces a `module-interface` finding ordered by source path, line,
target path and edge kind. It has `rule`, `edge` (`source`, `line`, `target`, `kind` and `via`
for a re-routed import),
`source_module`, `target_module`, `failed_conditions` and `permitted_entry_points`.
`failed_conditions` lists each applicable condition, `dependency-not-allowed` and
`target-not-entry-point`. `permitted_entry_points` is sorted and can be empty.
Invalid capability paths report `invalid-entry-point` with `key` set to
`capabilities.NAME.entry_points[INDEX]`, `file`, `module` (the declared owner), `reason` and
`message`. Each `capability-owner` finding has the caller `file` and one-based `line`, `capability`,
`owner`, `source_module`, `edge` (`source`, `line`, `target`, `kind`), and `message` naming the
capability and owner. Findings are unique and sorted by caller path, line, target path, edge kind
and capability name. Stderr includes the caller location.

The module graph reports these fields in `measurement` when extraction is available.

| Field | Contents |
|---|---|
| `modules` | Sorted repository-relative measured paths. |
| `edges` | One row per resolved occurrence with `source`, `target`, one-based `line`, and `kind`. A `sourcer-call` also has one-based `target_line`. A re-routed Python import also has `via`, the re-exporting files in traversal order. Sorted by source, target, line and kind, with identical rows retained. |
| `unresolved` | Rows with `file`, one-based `line`, `kind`, `operand`, `reason`, and `message`; a missing shell operand is null. Sorted by file and line, in occurrence order within a line. |
| `reader_refusals` | Located Emacs refusals with `file`, `line`, `message`, `kind = "reader-error"`, and `stage` (`preparation` or `reader`). |
| `providers` | Accepted one-argument `provide` occurrences with `file`, `line`, and `feature`, in file and reader order. Accepted declarations with subfeatures still participate in lookup. |
| `python_import_roots` | Non-default effective roots in policy order, or an empty array for the implicit root. |
| `outside_extractor` | The located `file`, `line`, and `message` projection of unresolved rows and refusals. Omitted when empty. |

A hard failure after a validated refusal can report refusal evidence without a completed
edge report. The module graph emits ordinary diagnostics once per completed extraction
per reuse segment, including repeats within that emission. Contract findings keep their
own diagnostics. Targeted graph measurements report `module_count`, `edge_count` and
`provider_count`, preserve the findings and diagnostics, and omit the full path and edge lists.
Where applicable they also report `fan_in_total`, `fan_out_total`, and directory rollup counts
and cycle evidence.

The graph also reports `fan_in` and `fan_out` as counts of distinct source and
target neighbors, along with `value` and `threshold`. File rules use one edge per source, target and line, preferring `import`
or `require` over a coincident `path-load`. Cycle findings contain their sorted
`component` and the shortest witness `cycle`, with lexicographically first edge
sequence breaking ties. A component with a sourcer cycle chooses among cycles with
a `sourcer-call` edge. Cycle findings cover components with at least two files and
each self-dependency. Suite and program findings include their offending `edge`.
The reported structural rule IDs are `ancestor-internal`, `cycle`, `folder-cycle`,
`module-cycle`, `program-dependency`, `subtree-internal`, and
`suite-import`. When `[modules]` is declared, `rules` also lists the contract rule IDs.

After successful ownership validation, `module-cycle` reports one finding per strongly
connected component of at least two declared modules. Its edges come from the same resolved
file dependencies as `module-interface`, mapped through the ownership record. The finding's
`measurement` includes `rule`, the sorted `component`, and a `cycle` containing one witness
file edge for each step of a cycle within that component. `locations` holds the source line
of each witness.

When ownership is measured, `measurement.module_interfaces` maps each declared module
name to integer counts `files` for owned code files and `entry_files` for declared entry
points among those files.

#### Directory measurement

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

Graph `selection` lists the measured supported paths from the configured classes.

An `env_surface` check reports `measurement.findings`, an array sorted by
repository-relative `path` and one-based `line`. Each row has `name`, `path`,
`line`, and `access`. Access is `read`, `write`, or `computed`. A computed row
has a null `name` because the source provides no literal name. Accesses outside
the allowlist and computed accesses disallowed by policy count toward the
threshold or baseline bound. The inventory includes allowed rows. Without a
baseline it retains rows from files read successfully when other files cause
an error.

A `names` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row includes `name`, `rule`, and `message`.
Rules are `banned`, `min_length`, `file_prefix`, and `private_prefix`.
Prefix findings identify the expected prefix in `message`.
`measurement.missing_readers` records language reader gaps. `measurement.not_measured`
is empty for the naming check.

An `untyped_interior` check reports `measurement.findings` sorted by
repository-relative `path` and one-based `line`, with a `code`, the annotation
or call `expression`, and a `message` naming the applicable policy keys.
`measurement.missing_readers` records language reader gaps. `measurement.not_measured`
is empty for the untyped interior check.

A `comments` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row has `path`, `line`, and `text`. The text
contains the first 60 characters of the forbidden comment. Without a baseline,
measurement rows from successfully parsed files remain when another file fails
to parse.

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
within its file preserves its identity. An unresolved target produces an
`error` outcome even when the file has a baseline entry.

A `path_scope` check groups violations in `findings` by repository-relative file
path and a fingerprint of the offending literal under the `path-scope` family.
Each finding's `value` counts distinct scanned lines containing the literal,
and `threshold` is `0`. `location` gives the first matching line, and `locations`
contains a point range for each matching line. `measurement` contains `path`, the
first one-based `line`, and the offending `literal`. With `--diff-base`, only
added lines count, including every line of a new file.

A `source_chars` character finding has a `subject` of `PATH:U+XXXX` and a
`value` that counts every occurrence of the code point in that file. `location`
gives the first occurrence as `PATH:LINE:COLUMN`, and `measurement` contains
its `path`, `line`, `column`, and `codepoint`. `locations` contains one inclusive
range per run of consecutive lines containing the code point. The metric version
is `source-chars/1`.

A `speculative_generality` check reports one row per violation in
`measurement.findings`. Each row gives the repository-relative `path`,
one-based `line`, `definition` name, `kind`, and `subject` when present.
The check's `findings` group occurrences by path and a fingerprint of the
definition name, kind, and subject under the `speculative-generality` family.
Finding locations point to definition lines, and each finding's `measurement`
contains its first occurrence's row.

The CRAP adapters supply measurements to `quality_gate/crap.py`, which defines the score and
builds findings from the subject identity, source span, cyclomatic complexity and coverage counts.
When a subject has zero measurable points, the shared scorer emits no finding and uses the
measurement's reason in the diagnostic. Python supplies `no coverage statements in the measured span`,
Emacs Lisp supplies `no Edebug stop point in this definition`, and Bash supplies
`no Bash traceable statements`.

Python CRAP findings carry `measurement` with `cc`, `statements`, `executed` and `excluded_lines`;
in branch mode they also carry `branches` and `covered_branches`, and `coverage` is the smaller of
statement and branch coverage. The metric version is `python-lines/1` in line mode and
`python-lines-branches/1` in branch mode.
Branch mode has two refusals. Branch collection runs on coverage's C tracer, and the pinned
coverage exits nonzero with `can't import CTracer` when the tracer is missing, so the suite fails
instead of falling back to the pure-Python tracer. Branch scoring of combined data with no arcs
is a CRAP error naming the dataset.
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
with `coverage` as the fraction of points executed; for Python in branch mode, `coverage` also
counts untaken branches, as the smaller of statement and branch coverage. Python and shell include
scored module subjects, and Python also includes scored lambda subjects. A partially completed check can
report scored rows alongside its failure reason; a partial Python report carries `coverage_mode` too.
Python and Emacs Lisp CRAP rows include a boolean `public` flag in complete and partial reports.
Python counts a row public only when each dot-separated name component is a Python identifier and
none is underscore-private, preserving double-underscore special names; module and lambda rows are
never public. Emacs Lisp treats names containing `--` as private.
Shell CRAP omits `public`.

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

The decision is `rejected` when inventory or hygiene fails, when an enforced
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
      "check": "floor",
      "subject": "floor-subject",
      "bound": 1,
      "value": 3,
      "slack": 2
    }
  ],
  "notes": [
    {"check": "crap", "subject": "other/existing.py:ghost", "reason": "unmeasured"},
    {"check": "floor", "subject": "floor-missing", "reason": "not measured"},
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
The report is independent of enforcement and the debt layers. A survey measures
history over up to 500 first-parent commits and uses the defaults below for the
remaining measurement settings.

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
| `skipped_large_changesets` | Number of commits touching more than `max_changeset_size` files. Coupling excludes these commits. Churn includes them. |

## Repository map

`check --map PATH` writes the repository map for the run that just executed. It can be
combined with `--json`. `check` writes a snapshot only when `--map` is supplied.
A map projection or write failure exits 2, even if the check also failed. A write failure names `PATH`.

`qg.py --repo DIR survey --map PATH` builds an in-memory policy from tracked
files using supported language suffixes. It runs the enforced module graph
with its structural rules and declares no modules. The map assigns every tracked
file to its top-level folder and uses `root` for top-level files. It records
the derived policy digest and reports graph findings with the usual evidence.
Survey exits 0 whenever it writes the snapshot.

The schema string changes whenever the map structure fingerprint changes. The
`test_map_schema_names_its_structure` test checks the sorted top-level keys,
the set of row kinds, the row layout table, and the ordered section titles for
the fixture snapshot against the fingerprint recorded for its schema.

| Field | Contents |
| --- | --- |
| `schema` | The string `repo-map/3`. |
| `survey` | Boolean. True for `survey --map` and false for `check --map`. |
| `classes` | `{"status": "measured", "items": {...}}` with the saved policy class table. Surveys report `{"status": "not measured", "reason": "survey has no policy"}`. Older results without a class table report `not measured` with reason `no class table in result`. |
| `repository` | The consumer root's directory basename from the run document, or null when absent in the result. |
| `revision`, `dirty`, `policy_sha256`, `decision`, `state` | The corresponding gate result fields. |
| `scope` | `full` for full, prune or record runs, and `targeted` for targeted, partial or preflight runs. |
| `result_scope` | The original scope spelling from the gate. |
| `base`, `resolved_base`, `diff_base`, `policy_diff_bases`, `widening_reasons` | Original base and widening fields, with null for missing values. |
| `failed_checks` | Ordered IDs of checks whose `satisfied` field is false. |
| `checks` | Rows with the result's `id`, `adapter`, `execution`, `outcome`, `satisfied` and `reason`. |
| `guidance` | The run's general fix order, principles and refusals, and the adapter guidance for every adapter in `checks`. May be absent when `decision` is `error`. |
| `not_run` | Rows with `check` and `reason` for checks whose execution was `not_run` and checks named in the layer ledger but absent from the result. |
| `not_measured` | Rows with `check` and `reason` for applicable checks whose execution or outcome indicates unavailable measurement, and for applicable graph checks that lack an `edges` measurement. A partial measurement can still have measured nodes and edges. |
| `check_states` | An object keyed by every check ID in `checks`, `failed_checks`, `finding_totals`, `baseline_entries`, `not_run`, `not_measured`, or `layers[].checks`. Each entry has `state` and the gate's `reason` when available. When a check has a report, its adapter declares `change_check`, and a diff base is recorded, `judged_from` contains `diff_base.commit`. The report supplies `pass` or its outcome with underscores replaced by spaces. `failed_checks` supplies `fail` for a passing or absent outcome. A `not_run` row overrides those states, and a `not_measured` row takes precedence over all other sources. With no report or state row, the state is `not measured` and the reason is `no check report in result`. |
| `check_groups` | One entry per `plan.layers` entry in plan order, with `layer`, the plan's `status`, and the layer ledger's `debt` and `checks`. `clean` is true when debt is zero and all member checks pass. If layer debt is unavailable in a saved result, `debt` and `clean` carry `status: "not measured"` and its reason. Checks absent from the layer ledger form a final group with `layer: null`, `checks` in check report order, and `clean` true when they all pass. |
| `unresolved_edges` | Rows with `check` and the unchanged unresolved `edge` record from that check. |
| `edges` | Combined list of recorded edge rows. History coupling pairs carry `source: "history"`, `left`, `right`, `shared_revisions` and `degree`. Measured module graph pairs also appear in this list. |
| `module_graph_edges` | An array of pairs with `source: "module_graph"`, `from`, `to` and `count` when at least one saved contracts, graph or tree check recorded `measurement.edges`. The array is empty when those measurements found zero edges. When no check recorded that field, an object has `status: "not measured"` and a `reason` naming any graph checks in the result and their execution and outcome. Each graph occurrence is identified by endpoints, line and kind. Across reports, the greatest count for each occurrence contributes to its pair's total. |
| `module_rows` | `status: "measured"` with `rows` in descending row order and a sorted `isolated` list of modules with no cross-module edge. Each row has `row` and `components`. Each strongly connected component is a sorted list of module names, and components in a row are ordered by their first name. A component with no dependencies on another component is in row 0. Every other component is one row above its highest dependency. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| `coupling` | `status: "measured"` with `pairs`, the rows of `edges` with `source: "history"`, sorted by descending `degree` then descending `shared_revisions`. When history is unavailable, this overlay carries the history report's status and reason. |
| `hotspot_formula` | The formulas by node kind. `file` is `revisions * sum(function complexity)` and `function` is `revisions * complexity`. |
| `active_layer`, `layers` | The active layer and repository-wide layer ledger from the result. |
| `finding_totals` | Check IDs mapped to `total`, `blocking`, `baselined`, and `measurement` counts. Totals include every row of the check's `findings` array. |
| `check_findings` | Check IDs mapped to located findings in result order. Each finding appears once as an object with `kind`, the original `finding`, and all its structured `locations`. Findings without a file location appear only in `unlocated_findings`. |
| `unlocated_findings` | Findings without a file location, each with `check`, `kind`, the original `finding`, and an empty `locations` array. |
| `plan` | The ordered [clean-up plan](#repository-map-plan) and its ranking evidence. |
| `clone_groups` | Reported clone groups, each with `check`, `kind`, and the original `finding`. |
| `baseline_entries` | Reported baseline evidence. Each row has `check` and `status`. A `reported` entry has its original `finding` and `kind`. A `resolved` or `not measured` entry has its `subject`. |
| `inventory` | The inventory check's `measurement.inventory` array. An error result without an inventory check has an empty array. |
| `unreported_findings` | The unavailable-overlay object that applies to a check missing from a node's `findings` object. |
| `modules` | Module nodes sorted by name, followed by an `unassigned` node if needed. Survey maps assign every tracked file to its top-level folder and use `root` for top-level files. A check map uses recorded `module-graph` ownership when present. Otherwise, it derives owners from top-level folders for code paths identified by the check result's code-class obligations and graph module paths, using `root` for top-level code files. Files without an owner go under `unassigned`. |
| `board_columns` | Ordered descriptions of the board's 12 columns. Each entry has a `key` matching a module board cell, a display `label`, and a plain-language `meaning` also shown in the Status glossary. |
| `rows` | The five ordered section trees described under [Repository map outline](#repository-map-outline), built by the gate when it writes the snapshot. |
| `row_layouts` | Layout names mapped to the ordered arrays of column roles used by `rows`. |

Overlay statuses include `measured`, `not measured`, and `not applicable`.
The `not measured` and `not applicable` statuses carry a string `reason`.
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
| Module | `name` | Module name or the fallback bucket `unassigned`. In surveys, a tracked file's module is its top-level folder or `root` for a top-level file. |
| Module | `assigned` | Boolean. True for a module with assigned files. False for the fallback bucket of files without an owner. |
| Module | `ownership` | Exactly `{"status": "measured"}` when a check result carries an ownership record, or `{"status": "derived", "rule": "top-level folder"}` when the map derives ownership. Survey maps derive ownership for every tracked file, including Gitlinks. |
| Module | `size` | Required report-only object with `status: "measured"` and integer `files`, `text_files`, and `lines`. Counts cover every file in the node, including `unassigned`. All files count toward `files`. Only inventory rows with `kind: "text"` contribute to `text_files` and the sum of `lines`. |
| Module | `fan_in` | Required report-only object with `status: "measured"` and `modules`, the sorted, distinct owners of source files with a `module_graph_edges` edge into a file owned by this module. Edges between files in the same module, edges without two owners, and history coupling are excluded. A survey module with no source files selected for graph measurement reports an empty `modules` list. Otherwise, if `module_graph_edges` has `status: "not measured"`, this object carries the same status and `reason`. |
| Module | `uses` | `status: "measured"` with `modules`, rows of `module` and summed `count` for outgoing cross-module edges with two owners. Rows are ordered by descending count then by module name. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| Module | `used_by` | `status: "measured"` with `modules`, rows of `module` and summed `count` for incoming cross-module edges with two owners. Rows are ordered by descending count then by module name. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| Module | `interface` | Required report-only object with `status: "measured"`, integer `entry_files`, and integer `files` from `measurement.module_interfaces`. The counts satisfy `0 <= entry_files <= files`. Derived modules, including all survey modules, report `status: "not measured"` with reason `no declared entry points` when module ownership is not declared. If the graph check did not run, a check map reports the run's reason. Older saved results with declared ownership and no width measurement report `no interface width in the saved result`. |
| Module | `public_definitions` | Required report-only object with `status: "measured"`, `names` and an integer `count` when every function row in the module has a `public` flag. `names` is the sorted list of the module's unique public definition names, each the definition's name within its file: the CRAP subject with its `PATH:` prefix removed, the same form in Python and Emacs Lisp. Several rows for one definition, such as one function measured by two checks, contribute one name. `count` is always `len(names)`. A module with no function rows reports empty `names` and zero. If any row lacks the flag, including in older saved results, the object has `status: "not measured"` and reason `no public-name rule for CHECK`, listing each affected check ID once in sorted order. Survey names source definitions by the language's public-name rule and reports `not measured` when a source has no public-name rule or the definitions could not be read. |
| Module, folder, or file | `finding_counts` | Counts keyed by `blocking`, `baselined`, and `measurement`. A finding contributes once per distinct file, folder, and module it touches, including the `unassigned` bucket. |
| Module, folder, file, or function | `headroom` | Object with integer `at` and `near` counts and `untested`. Every finding present on the node counts, whatever its kind; a finding without a numeric `value` and `threshold` counts in neither. `at` counts findings whose value equals their threshold. `near` counts findings within 20% of the threshold on the allowed side: for `max`, `0.8 * threshold <= value < threshold`; for `min`, `threshold < value <= threshold / 0.8`. A finding's direction is `min` when its saved record carries `direction: "min"`. The writer records no direction for `max`, so an absent key means `max`; any other value is a projection error. A folder, file or module counts each distinct finding once, as `finding_counts` does. `untested` counts the node's functions whose measured `coverage` is 0. A function counts itself, and a folder, file or module sums over its functions. Each scored subject is a function, including `PATH:<module>`. A node with no function of measured coverage reports `untested` as `{"status": "not measured", "reason": ...}`, never 0. |
| Module | `files` | File nodes sorted by path. Includes all inventoried paths and paths evidenced by ownership, graph measurements and selections, the change scope, findings, or CRAP measurements. History overlays apply to those paths. |
| Module | `tree` | File and folder children in name order. A chain of folders with only one folder child is collapsed into a single entry. |
| Folder or file tree entry | `kind` | `folder` or `file`. |
| Folder or file tree entry | `path` | The repository-relative path. Folder paths end in `/`. |
| Folder or file tree entry | `name` | The path relative to its parent, including any collapsed folder components. |
| Folder | `children` | File and folder children in name order, using the same shape as `tree`. |
| File | `path` | Literal path from the result. |
| File | `class`, `lines`, `kind` | Class, line count and kind from the inventory row. In survey maps, `kind: "unmeasured"` and null `lines` mark the checkout policy and unreadable content. |
| File | `functions` | Scored subject nodes sorted by start line, end line and subject. |
| File | `imports` | `status: "measured"` with `files`, rows of `path` and `count` for outgoing graph edges with two owners. Rows are ordered by descending count then by path. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| File | `imported_by` | `status: "measured"` with `files`, rows of `path` and `count` for incoming graph edges with two owners. Rows are ordered by descending count then by path. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| File | `changes_with` | `status: "measured"` with `files`, rows of `path`, `degree`, and `shared_revisions` for history coupling pairs with two owners that include this file. Rows are ordered by descending degree then descending shared revisions. When the file's churn is unavailable, this overlay carries the churn overlay's status and reason. |
| Function | `subject`, `start_line`, `end_line` | Literal subject identifier and its inclusive source span. |
| Function | `name` | The subject with the leading file path and `:` removed when present. |
| File or function | `crap` | Object keyed by recorded check IDs whose adapters declare function measurements. A file whose policy class omits the check and all its functions have `status: "not applicable"` with reason `class CLASS does not take check CHECK`. A file with a scored subject has `status: "measured"`. A scored subject has that status and the original measurement row. Missing evidence has `status: "not measured"` and a reason, including when the file has no known policy class. The map requires `measurement.function_measurements` on every recorded CRAP check. The array is empty when no scores were recorded. |
| File or function | `churn` | `status: "measured"` with integer `revisions`, `added` and `deleted`. A function also has `stopped` from its history row. An evidenced file untouched during a measured history window has zero counts. A function with no matching history row has an unavailable overlay. |
| File or function | `hotspot` | `status: "measured"` with the integer `score` from the formula when both churn and measured complexity are available. A file sums complexity once per distinct subject and span. An unavailable overlay explains missing churn or complexity. |
| Module, file, or function | `findings` | Object keyed by check ID. Each entry has `status: "measured"` and `items`. Each item contains `kind`, the original `finding`, all `locations` for the node and the first of those locations in `location`. Each location gives `path`, `start_line`, and `end_line`. A module receives each finding that touches one of its files once, with locations restricted to its files. A function receives each finding with at least one overlapping span once. A missing key means `not measured` for this overlay. |
| File or function | `clone_groups`, `baseline_entries` | An object containing `status: "measured"` and `items` when located evidence exists for that node, or the unavailable-overlay object. Items include the finding fields above and `check`. |
| Module, folder, file, or function | `metrics` | The seven summary overlays below. Each measured overlay has a numeric `value`. An unavailable overlay carries an input reason or names the missing input. |
| `metrics` | `crap` | The maximum measured CRAP score over a function's CRAP overlays, a file's functions, or a module or folder's files. |
| `metrics` | `complexity` | The maximum measured `cc` over a function's CRAP overlays, or the sum of measured values over a file's functions or a module or folder's files. |
| `metrics` | `coverage` | The minimum measured coverage over a function's CRAP overlays, a file's functions, or a module or folder's files. |
| `metrics` | `churn` | `revisions` from a file or function's `churn` overlay. For a module or folder, `not applicable` with reason `churn is measured per file and function`. |
| `metrics` | `hotspot` | `score` from a file or function's `hotspot` overlay. Modules and folders sum the measured scores of their files. |
| `metrics` | `findings` | The sum of blocking and baselined findings. Modules, folders, and files use `finding_counts`. Functions count their own `findings` items. |
| `metrics` | `lines` | A function's inclusive span length, a file's inventory `lines`, a module's `size.lines`, or the sum of a folder's text file line counts. A folder with unavailable inventory reports a reason. |

When a function or file has no measured CRAP, complexity, or coverage value for a metric,
it uses the first applicable entry in its own `crap` overlay, or the first entry if they
are all inapplicable. Module and folder rollups for CRAP, complexity, coverage, and
hotspot omit inapplicable files. If all files are inapplicable, the overlay gives
`not applicable` with a reason naming the node. If no eligible file has a value,
the first eligible file supplies the unavailable reason.

Paths, subjects and diagnostic text are literal strings. Locations use structured path and line
fields from the result.

### Repository map plan

| Field | Contents |
| --- | --- |
| `active_layer` | The gate result's active layer, or null. |
| `layers` | Entries in gate order with `name`, `status`, and `checks`. The recorded active layer is `active`. Subsequent layers and earlier layers with issues are `waiting`. Earlier layers without issues are `done`. When the active layer is null, layers with issues are `waiting`, and the others are `done`. |
| `layers[].checks` | Check entries in the layer's declared check order. Includes failed checks, checks with baseline entries or advisory findings, and checks with recorded unmeasured advisory obligations. |
| `layers[].worklist` | Ranked entries for the checks in the active layer. Only the active layer has this field. |
| `plan.layers[].worklist[].findings`, `plan.layers[].checks[].top_items[].findings` | Items from the row's check in `check_findings` whose `subject` and `value` match the row and whose finding `location` or structured location path equals the row's `location`. The array follows result order and is empty when there are zero matches. |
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

### Repository map outline

`qg.py outline SNAPSHOT` prints the saved `rows` in order and works outside a checkout.
Each row has `open` for its default fold state and a `kind` for styling.
A row with descendants has an ordered `children` array.

Each row other than `graph` has `columns`, an ordered array of strings, and `layout`,
the name of its layout. Look up the name in the snapshot's `row_layouts` table to
get the role at each column index. A layout can repeat a role, such as `value` for
each displayed metric. The roles are:

| Role | Contents |
| --- | --- |
| `status` | A result or state, such as `pass`, `fail`, or `not measured`. |
| `name` | A check, module, file, function, or label. |
| `count` | A number or formatted counts. |
| `value` | A measured value, metric, or other scalar field. |
| `detail` | Free text such as a reason, guidance, message, or evidence path. |

Rows with `columns` omit the row-level `text` field. Join the column texts with
two spaces to render or copy the row without tree indentation. A check heading
(a row with `preview`) uses ` — ` before its reason. Empty optional columns reserve
positions for alignment and contribute neither text nor a separator. These
positions are the check reason, absent finding fields, and the status and debt
of the `Not layered` group. Each layout has at most one `detail`, in the last position.
Sibling rows of the same type share a layout. Check headings use `status`,
`name`, `count`, `detail`. Finding headings use `status`, `name`, `detail`. Module
headings use `name`, `count`, one `value` per board cell in the order of the 2 Modules table, and one `value` per metric in the displayed order.

| Kind | Use |
| --- | --- |
| `heading` | A section, tree item, group, or collection heading. |
| `detail` | A value or explanatory line. |
| `pass` | A passing check. |
| `fail` | A failing check. |
| `not measured` | A missing value or unavailable measurement. |
| `not applicable` | A check or measurement outside its applicable scope. |
| `not run` | A check that did not run. |
| `error` | A check with an execution error. |
| `unsupported` | A check that reports an unsupported outcome. |
| `finding` | A blocking, baselined, or measurement finding. |
| `graph` | The graph's position in Design. This row omits `columns` and `layout` and prints no line. |

Addressable rows have one of these `node` objects.

| Row | Node |
| --- | --- |
| Section | `{"section": N}` |
| Module | `{"module": NAME}` |
| File | `{"file": PATH}` |
| Function | `{"function": SUBJECT, "file": PATH}` |
| Located finding or ranked item | `{"file": PATH, "line": N}` with a start line, `{"file": PATH}` otherwise |

A finding row uses its first recorded location. A ranked item uses its saved
location, taking the line from the matched finding when available. Rows without
a location omit `node`.

Relation lines for Uses, Used by, Imports, Imported by, Changes with, Rows,
and history coupling pairs have a `links` array when they name a module or file.
Each entry has a `node` of `{"module": NAME}` or `{"file": PATH}` and zero-based
`start` and exclusive `end` offsets measured in Unicode code points of the
joined column text. The span covers the displayed name. Each occurrence has its
own entry, in text order.

Module, folder, file, and function rows have a `label` with the displayed name at
the start of the joined column text. A module label includes the file count, as
in `pkg  (2 files)`.

Module, folder, file, and function rows also have `cells` for metrics, keyed by
`crap`, `complexity`, `coverage`, `churn`, `hotspot`, `findings`, and `lines`. Measured
cells have formatted `text` and a numeric `value`. Unavailable cells have a null
`value`, a short status in `text` (such as `not measured` or `not applicable`),
and the explanation in `reason`. The row's `value` columns include the metric
labels and retain the full status and reason for unavailable metrics.

On an assigned module row, `cells` also holds the board values under `lines`, `api`, `uses`,
`used_by`, `elimination`, `architecture`, `interface`, `shape`, `detail`, `at`,
`near`, and `untested`. Each board column uses its cell's `text` verbatim. The
module's `lines` cell represents the board's `size.lines` and the separate `Lines`
metric column comes from `metrics.lines`. The `api` cell includes `public` and
`functions` counts. Its `value` divides `public` by `functions` with a minimum
denominator of 1, or is null when `public` is unavailable. Unmeasured board cells
have a null `value` and carry a `reason`. When any contributing check has a
`check_states` state other than `pass` or `fail`, the board cell has a null `value`,
displays `–`, and gives the first such check's ID and reason in `reason`. Each layer
uses its own list of checks. The `at` and `near` cells use all checks because any
check can contribute a finding with a threshold. Lines depend on inventory, and
`uses` and `used_by` depend on the module graph checks. `untested` and the API
share in a check map depend on the function checks recorded in file `crap`
overlays. A survey obtains its API count from source definitions.

A file may supply `addressed_text` for its heading when opened directly. A group
may supply a `folded_suffix` for its folded heading. An `inline: true` row indents
its children without increasing the folding depth. A check with a `preview`
shows that many initial children when folded in the default view.
Outline also reads older snapshots that supply row-level `text` in place of `columns`.

The editor keeps its History section locally. The saved Design section still
includes the recorded history coupling measurements.

| Section | Rows and snapshot fields |
| --- | --- |
| 1 Status | `Repository` gives the repository name, `revision <first 12 characters>`, `clean` or `uncommitted changes`, and `whole repository` or `changed files only`. Missing values display `not measured`. Each summary group has its own `value` column. |
| | `Result` gives `failed` for `rejected`, `blocked`, and `error`, `not measured` when there is no decision, and `passed` for every other decision. For decisions other than `accepted`, the second group names the decision with underscores replaced by spaces. A failed result then gives `<f> of <n> checks failed`. An `accepted` result gives `all <n> checks passed` in its second group. The row appends `<k> not measured` when applicable. A survey gives `survey only (no project policy)`. |
| | `Next` gives `fix <layer> first` for `plan.active_layer`, followed by up to three of its `top_items` across checks in descending churn × current value order, breaking ties by check and subject. Each item displays `<check> at <location>` and uses its subject when no location is available. With no active layer the value is `nothing measured to fix`. |
| | If any check is unmeasured, `Not measured` follows Next using the `nv` layout. Its single value is `<k> of <n> checks, most often: <reason>`. The reason is the first line of the most frequent reason, with ties broken by check order. |
| | `Checks by layer` gives one group per `LAYER_ORDER` layer as `<layer> <passed> of <n> passed`. A layer that lists zero checks displays `<layer> no checks`. A missing layer or missing check list displays `<layer> not measured`. It appends `, <k> not measured` when any layer member has a state other than `pass` or `fail`. |
| | `Problems by layer` gives `<layer> <count>` in the same order. The count adds the `blocking` and `baselined` counts from `finding_totals` for measured checks. It displays `<n>` when all checks are measured, `at least <n> (<k> not measured)` when only some are measured, and `–` when none are measured or the layer has no checks. |
| | `Limits` gives `<a> at a limit` and `<n> near a limit` from `modules[].headroom`. Each total uses the same three forms as `Problems by layer`, with `<k>` counting the same unmeasured repository checks used for the board's `At` and `Near` cells, including inventory and hygiene. A missing module count displays `–` for that total. The `untested functions` total uses the same three forms with counts from file `headroom` and `<k>` counting files without a measurement. |
| | `Meaning` reads `a pass means no measured violation; it does not prove the design is good`. The final row, `How to read this map`, folds by default. It explains what checks look for in each layer and why higher layers come first. It then explains each board column in `board_columns` order (`Lines`, `API`, `Uses`, `By`, `E`, `A`, `I`, `S`, `D`, `At`, `Near`, `Unt`) and the `–` marker. |
| 2 Modules | One ranked row per assigned module. The name and file count are followed by `size.lines`, `API` as `public_definitions.count` over the module's function rows, `uses` and `used by` counts, one count of `blocking` plus `baselined` findings per layer, and `at`, `near`, and `untested` from `headroom`. The seven metric values from `metrics` follow. The fallback bucket appears after the ranked rows under `Not in a module (N files, L lines)`, with the same type of subtree as an assigned module. |
| | Board order compares, most significant first: the layer counts in gate order, more first; the API share, public over function rows, higher first; uses plus used-by modules, more first; lines, more first; `at`, `untested`, then `near`, more first; then name ascending. Unmeasured values rank as 0. A layer with an empty `checks` list has a null `value` and displays `no check`. Missing values from sources other than check states display `not measured`. |
| | Module bodies show `uses`, `used_by`, the tree, and `findings`. File bodies show `imports`, `imported_by`, `changes_with`, functions, the class's checks from `classes.items` and `check_states`, and `findings`. Function bodies show their `findings`. Node evidence shows saved structural and measurement fields, and Details shows remaining module and file fields. |
| 3 Design | Rows uses `module_rows.rows` and `isolated`, with each member's `size` and `uses`. A component with multiple members is marked `cycle`. History coupling lists `coupling.pairs`. Clone groups uses `clone_groups`. Then one entry per assigned module in board order, with its name, count and sorted `public_definitions.names` (`none` when empty), or its not-measured status and reason. |
| 4 Checks | Layer headings and member order come from `check_groups`, including the final Not layered group when present. Folded groups include their check IDs. Check headings use `check_states` and `finding_totals`. Check bodies use `checks`, `baseline_entries`, `check_findings`, and matching `unlocated_findings`. Non-passing checks show Why, Fix, and Do not after the heading, from `guidance.adapters`. Passing checks show that guidance in their bodies. |
| | Fix first lists the `top_items` from each check in the active plan layer in order. Order, Principles, and Never use `guidance.general`. |
| 5 Records | In order, Module graph edges uses `module_graph_edges`, Unresolved edges uses `unresolved_edges`, Inventory uses `inventory`, Baseline entries uses `baseline_entries`, Unlocated findings uses `unlocated_findings`, Fix guidance uses `guidance`, and Classes uses `classes`. Run details displays the revision, diff base, per-check `finding_totals`, scope and base fields, active layer, unreported findings, and hotspot formula. Layer ledger uses `layers`. Clean-up plan uses `plan` for its ordered layers, check reasons, top items, worklist, and churn evidence, and `check_groups` for layer debt. |

The addressed node opens at level 0. Without a node option the map root is level 0.
By default, sections 1–3, layer groups whose `clean` is false, Rows, finding
groups, and the active plan layer open. Other rows fold to their headings.
With `--depth N`, rows at levels 1 through N−1 open, rows at level N fold,
and deeper rows are hidden. Each indentation level uses two spaces. Control
characters print as spaces. Nested evidence folds as `LABEL  (N)`, and empty
collections print as `LABEL  0`. Decimal numbers round to one decimal place
with ties away from zero. Coverage is displayed as a percentage.

Absent and null values print `not measured`. Unavailable overlays also give
their reason as `not measured: REASON` or `not applicable: REASON`.

## Versions and superseded proposals

* Policy: `schema = 2`.
* Result: `schema = 3`; `schema = 4` when `--policy-from` adds `trust`.
* Baseline: the `check`/`metric_version` header above; no separate baseline
  schema number.
* Worklist result: `schema = 1`.
* Debt result: `schema = 1`.
* Repository map: `schema = "repo-map/3"`.
* Metric versions: `command-exit/1`, `test-count/1`,
  `jscpd-clone-occurrences/1`, `python-lines/1`, `python-lines-branches/1`, `elisp-edebug/1`, `shell-xtrace/1`,
  `elisp-lint/1`, `verification/1`,
  `inventory/1`, `hygiene/1`, `module-graph/4`.

The following proposals in the historical plans are superseded and are not part
of the version-2 contract:

* mandatory tier 3 for every module;
* a separate `[[waiver]]` table;
* MCP and SARIF result surfaces before a consumer exists.

The plans remain as design history. Use this document when implementing or
consuming the gate.
