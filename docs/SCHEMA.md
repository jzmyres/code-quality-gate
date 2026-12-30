# Schema reference (policy version 2, result version 3)

This is the authoritative contract for the gate's policy and result
formats. The gate judges the tree it checks using that tree's own policy and tool
configuration files.

Policy version 2 is a breaking change from version 1: policy files declare
`schema = 2`, and the result
separates execution, the adapter's raw outcome and policy satisfaction. Result
documents declare `schema = 3`, which adds `caused_by` to every check, naming the root check ids a failure follows from or null for a root
and for a satisfied entry.

A check with no applicable inputs reports `not_applicable` and contributes no passed work.
A check that selects nothing despite applicable inventory entries still fails.
Emacs Lisp checks use `emacs` on PATH when a file or a visible interpreter launch brings that
language into use. The lint check uses `shellcheck` on PATH when it selects Bash files.

## Worker count

The gate counts workers with `runner.Workers.default()`. In a Python `tests` check's `run` list,
the standalone argument `{workers}` expands to that count; embedding `{workers}` inside a longer
argument is a usage error. The `check --cpu-unit` flag selects how the gate sizes
the worker count. With `logical` (the default), it counts logical CPUs in the process's affinity
mask. With `physical`, it counts the distinct CPU sibling groups represented in the mask.
Both units cap the count at the effective cgroup CPU quota. Physical mode reports an error for
unreadable or inconsistent sibling masks.

Every program the gate starts receives the gate constant 4 GiB data limit before it runs, and its
descendants inherit the bound. The bound limits one process; the caller's control group limits the
sum. A program that meets the bound fails its check. Test processes and mutation copies start with
`OMP_NUM_THREADS=1`, which a suite may change before loading its libraries.

The startup log on stderr contains one line,
`workers: <W> <unit> workers; checks run up to <P> at once`.

## Policy: `quality-gate.toml`

The smallest policy that works supplies only what the gate cannot know: where a
suite starts and the package error root.

```toml
schema = 2

[api_shape]
error_root = "app.errors.AppError"

[checks.tests]
adapter = "tests"

[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = "^Ran (\\d+) tests? in"
```

Rules:

- Every standard check is in the standard profile at the standard settings over every detected
  language, with no policy edit.
- A policy declares only what the gate cannot know: test suites and their commands, time limits
  with a reason, import and load paths, the package error root, untyped-data sources beyond the
  gate's own for a language, and checks outside the standard (`module_depth`, `test_cost`).
- The standard profile fixes the gate's own values. A key that a check table does not accept is
  refused as an unknown key, naming the keys that are allowed; no policy key changes those fixed
  values. [profile](checks/profile.md) lists the fixed values and required checks.
- Test suites are declared as `[checks.<id>]` with one `[checks.<id>.python]` or
  `[checks.<id>.lisp]` table. Python runners require `run` and `tests_pattern`; Lisp runners require
  a repository-relative `suite`. `load_path`, `budget_seconds` with a reason and
  `skipped_pattern` are accepted where the runner supports them.
- `python_import_roots` and `module_dirs` keep their meanings. `lint` accepts `load_path`,
  `budget_seconds`, `ruff_config`; `untyped_interior` accepts additional `sources`. Policy `scope`
  and `base` keys are unknown keys and are refused.
- CRAP is not declared. Every production language is scored from the coverage of every suite that
  measures that language; a language with code and no such suite is refused by its name. CRAP,
  clones, shape and test-cost bounds and their reasons are gate data.
- An optional check outside the standard keeps its adapter keys except the gate-owned bounds.
- `reasons` gives each configured integer key in a check table a non-empty reason. A reason for an
  absent key is refused.
- File classes and the `refactor (` prefix are gate constants. `[classes]`, `[[rule]]`, `[code]`,
  `[modules]`, `[capabilities]`, `[protect]`, `[history]`, a check's `classes` key and a
  `preserving_subjects` key are refused by name.
- Each `tests` check uses its runner's language as evidence; its coverage languages are those its
  runner traces. A `tests` check with no executed test fails. See [test suites](checks/tests.md).
- `secrets` scans the snapshot and explicit root scanner ignore files. It reports every match,
  including tracked file digests. See [secrets](checks/secrets.md).
- A class-scoped check with zero selected files reports `not_applicable`. A required check with an
  empty selection while its language has applicable code fails and names the file inventory.

### Standard profile

The gate applies the standard profile to every repository, defined in
[`quality_gate/profile.py`](../quality_gate/profile.py). A required check reads every file its
adapter judges whose language it has a reader for; code in a language its adapter has no reader
for is outside the check, and the ledger lists that class as `excluded`. No policy key narrows a
check beyond its adapter's file kinds and readers. The profile asks for checks only of the languages
the gate can read. The inventory alone decides
which files are code: a file is code when its language, name or shebang names a programming
language; the fixed convention table places it in a code class and never hides code in another
class. A file that is not code, including an ordinary file of no known kind, is recorded without
failing inventory. The decision uses the file's content, mode, interpreter line and known language
suffixes. An unambiguous suffix for a supported language selects its reader. A TeX suffix shared with
a programming language selects TeX only when the opening content identifies a document. A suffix
shared with a format that is not code is decided by the first 4096 bytes: JSON, XML and content that
matches a github-linguist rule for such a format pass. Other content is refused, naming the shared
suffix and the kinds considered, unless the gate has a reader for the suffix.
Inventory names the file and suffix when it cannot classify text with a programming suffix.
An unknown interpreter or
malformed shebang, or an executable non-binary file, without a known code language fails as
unclassified and names its kind. The programming-language suffixes are the `programming` entries of
github-linguist's `languages.yml`, taken 2026-12-25, in lower case under the MIT licence, kept once
in `quality_gate/files.py`. The adapter's descriptor states whether it judges test-flagged files and whether it judges
files that are not code. Such an unclassified file stops no other check: they judge the files whose
class is known and the run fails.
The [convention table](checks/inventory.md#convention-table) assigns the test flag from the
test directory, the Python runner's discovery scope or the Emacs Lisp test filename. Path-scope,
fails-first, shape, module_graph, surface_owner, variant_dispatch, the native test
runners and verification all read that one flag, and no other module decides test-ness by path or
suffix.

Each profile rule declares exactly one scope. A language rule names the evidence driver it
reads from the language record. A repository-wide rule applies to every consumer.
The adapter descriptor determines which languages a check reads. By default, these are
the languages of its selected files. The `tests` and `crap` adapters use their policy
sub-table language, `fails_first` uses the runner languages of the tests checks it replays,
and `module_depth` uses the languages of the production files.
Inventory assigns `make` to `Makefile`, `GNUmakefile`, `*.mk`, `*.mak`, `*.make`, `*.makefile` and
`*.mkfile`, `toml` to `*.toml`,
`yaml` to `*.yaml` and `*.yml`, `lisp-data` to Emacs Lisp data files with suffix `.eld`,
`plain-data` to plain data files with suffixes `.txt`, `.patch`, `.diff`, `.env` and `.conf`, and
`tex` to recognized TeX documents. A recognized interpreter takes precedence.
The check summary counts missing readers by reason. For each language without the required
driver, the runner records `language`, `driver` and `paths` in `measurement.missing_readers`.
The paths list contains every selected path for that language in path order. Files without
a detected language have `language: null`. A language required by policy or reported by
an adapter without source paths has an empty list. The field is absent when there are no
reader gaps.

Each run records one ledger of what was measured, not measured or excluded. It has a row for
every check with a required rule or a language driver and every language with code of the kinds
that check judges, one more for each class the check leaves out, and one for each dynamic
evaluation in the files the check reads. The printed summary groups ledger counts by reason.
Checks also hand the report ledger rows for check-specific omissions. Their details stay in each
check's JSON measurement. The top-level `ledger` array publishes the language, exclusion and
dynamic evaluation rows with `check`, `rule` (the
adapter), `language` (null for code without a detected language), `status`, `reason` and `paths`.
Dynamic evaluation rows also carry `kind` and `subject` (`FILE:LINE`). The statuses are:

* `measured` - the check read the language. The reason also names the evidence the suite did
  not supply, such as `no test assertions reader` or a shell script without a Bash trace.
* `not measured` - the language has no reader, its tool is missing, the check could not run, or
  the reader found dynamic evaluation of data. The reason names the driver, the tool, the
  failure or the dynamic construct with its file and line. A check with such a row never
  passes: a `pass` or `not_applicable` outcome becomes `unsupported` with `satisfied = false`
  and the rows' causes as its `reason`. A source file the gate cannot read for the rows below
  has such a row.
* `excluded` - the check leaves the file out because its adapter does not judge that class or,
  for a required check, does not read that profiled code or known non-code language, or the check
  reports `not_applicable`. The reason names the class left out.

The gate never waives dynamic evaluation.

Dynamic evaluation of data is:

* Python: a call, read or import of the builtins `eval` and `exec`, also through `builtins` or a
  name the file imports it as. Where the file binds `eval` or `exec` itself, only calls count.
* Bash: `eval` with arguments, also behind `command` or `builtin`, and a shell interpreter whose `-c`
  code is not literal, also when another command such as `env` or `exec` runs it. A computed word
  before `-c` may be an option; write `bash -- "$script"` to mark a script path.
* Emacs Lisp: a call of `eval`, `#'eval`, and `'eval` as a first argument, where `funcall` takes it.
  Quoted data is not a call.

The `surface-owner` check records one more kind of row: a process launch whose program its source does
not spell out. The row belongs to that check alone, because the other checks do not read programs.
[Which launches it reads](checks/surface_owner.md)

Checks skipped because an inventory error prevented file enumeration have no rows, since no language
was detected. A file that inventory could not classify is left out of every check's selection while
the checks still judge the files whose class is known.

A source file its reader cannot read, decode or parse is an `error` in every check and
every language: the check exits 1 and names the file and the reason in `reason` and
`diagnostics.error`. It is a measurement gap rather than a finding, because no reader
established anything about the file. `module-graph` and `module-depth` report the same
error and also keep their partial measurements, with each refused file in
`reader_refusals` or the check's failure reason. `secrets` scans every snapshot input and
reports each match; its measurement is always `{}`.

Each [check document](checks/) states its adapter's standard profile rule and its catalog rules. The
built-in checks have catalog rules only.

The fixed settings, required checks and Ruff floor the standard profile owns are listed in
[profile](checks/profile.md). The comments adapter also reads selected Make, TOML, and YAML files.

### Hygiene path policy

Tracked ignored files fail hygiene. `[hygiene].forbidden_paths` lists optional path patterns
matched case-sensitively against the full path with `fnmatchcase`, so `*` spans subdirectories.
Patterns reject empty, `.` or `..` components and NUL characters. Forbidden paths fail for tracked
and stageable files. This setting comes from the candidate policy.

### Python import roots

Set the top-level key `python_import_roots = ["src"]` when `src/pkg/mod.py` is imported as
`pkg.mod`. It takes a nonempty ordered array of unique, canonical repository-relative directory
paths. Use `.` for the repository root. It defaults to `["."]`. Roots must exist as directories
without symlink components when the analysis runs.

The module graph searches those directories
in order for absolute imports and then search the importing file's directory. A relative import
starts from the package containing the importing file under its most specific configured root.
When no configured root contains the file, relative imports resolve from the file's own directory.
Python mutation uses names relative to the same roots to associate test imports with
production functions. The types check passes the same roots to mypy as
`--explicit-package-bases` with `MYPYPATH` set to those directories, so mypy derives
module names relative to the roots. Declare every package base a types-checked file
imports through, including test directories that provide top-level modules (for example
`tests` when tests import sibling helpers by name); an undeclared base surfaces as an
import error or a duplicate-module blocker. This setting controls static analysis. Test imports at run time use the
suite's own setup.

A package initializer has its package's dotted name and its explicit `.__init__` import name.
A file can also have multiple dotted names when configured roots overlap. Graph extraction fails
when two files in its inputs provide the same dotted name.

### Test cost measurement

The `test_cost` adapter reports `metric_version = "test-cost/4"`. It uses the pooled
`measurement.median_cpu_seconds` of the original suite runs as the denominator for all readings.
The gate allows 153 check medians for an unchanged test, and 38 for a new, assertion-altered or
setup-changed native test ID as classified by fails-first. Whether a test changed selects its ceiling and nothing else.
`measurement.changed_test_scope` gives the base or the reason the scope could not be measured.
Without a judged diff base the general ceiling applies.

Every test whose in-run reading exceeds its applicable limit is a candidate, changed or not, and so is
each part of a split test whose parts exceed the limit together. A `test_cost/split` finding's
`measurement` carries `origin`, `parts` and their total `cost_medians`.
Re-runs execute one native ID at a time in subject order, in a fresh process with the suite's
command, environment and coverage instrumentation. The temporary evidence is removed after each
result is read. The alone CPU divided by the original check median determines the candidate's
verdict. A failing alone run, missing adapter support, unusable evidence or an exhausted test-cost
budget leaves the candidate and check `not measured`. Both unittest entry points and pytest
support re-runs. A pytest re-run selects a single native node ID with the suite's configured xdist
options.

`measurement.slowest_tests` ranks up to ten test rows and `measurement.changed_tests` lists
measured changed tests in subject order. Test rows and finding measurements carry
`cost_medians`, `cpu_seconds`, `wall_seconds`, and `reading` (`in-run` or `alone`).
Changed-test rows include `in_run_cost_medians`, `in_run_cpu_seconds` and `confirmed`. Every
candidate, changed or not, includes its in-run reading in `in_run_cost_medians` and
`in_run_cpu_seconds`, and `alone_cost_medians` when a re-run yields usable evidence. `confirmed`
is true when the alone cost exceeds the applicable limit. When a candidate cannot be judged, its
`alone` object carries a `status` of `not measured` and a reason.

| `measurement.confirmation` field | Count |
|---|---|
| `candidates` | Tests, changed or not, that exceed their applicable in-run limit alone or as the parts of a split test |
| `rerun` | Candidates re-run alone |
| `confirmed` | Candidates whose alone reading confirms a violation |
| `not_measured` | Candidates whose alone reading could not be judged |

See [test_cost policy and reporting](checks/test_cost.md).

### Evidence

Each adapter's parser declares the evidence for the configured check.
The same `tests` evidence identifies producers for verification:

| Adapter | Evidence |
|---|---|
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
| `fails_first` | `static` |
| `verification` | none |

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

### Fixed debt burn-down order

The five layers are `elimination`, `architecture`, `interface`, `shape`, then `detail`.
Each adapter declares its layer and measurement source. The `unused` adapter belongs to
`elimination` and checks the current tree. Configure it as `[checks.unused]`; it measures every
production code file its readers cover. It has a fixed threshold of zero. Each finding reports
the definition's location, names a reaching test when one exists, and otherwise says that nothing
uses it. [Unused definitions](checks/unused.md)

The `tests` and `secrets` adapters are correctness checks with no layer.

`check --json` reports `active_layer` and `layers`.
Each layer has the following fields.

| Field | Meaning |
| --- | --- |
| `name` | Fixed layer name. |
| `checks` | Configured check IDs in this layer. |
| `findings` | Count of measured debt findings by check ID. A completed opaque check failure counts as one finding. |
| `accepted` | Count of measured findings covered by an accepted ceiling, by check ID. |
| `unmeasured` | Layered check IDs whose findings were unavailable, including checks omitted by a partial run. |
| `debt` | Sum of the finding counts. |
| `failing` | Check IDs with findings that failed the gate in this run. |

A finding is debt when its kind is `blocking`, by the rule under
[Repository map](#repository-map). The ledger and the map apply this rule.
A finding whose subject has its own ceiling above the check's threshold is accepted while its value is
above the threshold and within that ceiling. An accepted finding does not block, so it adds no debt
and no ranked map item. A value above its ceiling blocks and is debt.

`active_layer` names the first layer whose `debt` is positive, or null when none is recorded.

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
  "decision": "accepted",
  "state": "accepted",
  "classes": {
    "python": {"code": true, "checks": ["tests"], "description": "Python source"}
  },
  "checks": [
    {
      "id": "tests",
      "kind": "check",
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
      "reason": null,
      "location_coverage": "none",
      "measurement": {"tests": 12}
    }
  ]
}
```

Top-level keys:

* `schema` - `3`.
* `gate_version` - the gate's own revision, or `unknown: ...`.
* `repository` - the consumer root's directory basename, when the run captures consumer identity.
* `revision`, `dirty` - the consumer's HEAD (or null) and worktree state.
  CLI error documents can report null for both fields.
* `policy_sha256` - the SHA-256 of the policy bytes the run read. It is null when the
  run ended before reading them, or when the policy is missing or refused.
* `decision` - the landing decision, `accepted`, `partial`,
  `preflight`, `rejected` or `error`.
* `state` - the tree compliance decision, `accepted`,
  `partial`, `preflight`, `rejected` or `error`. The same decision rule evaluates built-in results
  and checks without the adapter's change-check designation.
  Change checks are excluded. This field is required, including in error
  documents. A result reader refuses an input with missing `state`.
* `classes` - the convention-table classes seen in the inventory, keyed by class name. Each entry
  has a boolean `code` flag, an array of configured check IDs that select the class in policy order,
  and a string `description`. Preflight error documents can omit the table.
* `checks` - `inventory`, `hygiene`, and the configured checks that ran, in that order. A
  `check --preflight` runs and lists its module graph checks ahead of the other configured checks.
* `ledger` - rows per check and language and per dynamic evaluation, described under
  [missing readers](#standard-profile).
* `guidance` - required except when `decision` is `error`, when it may be absent.
  `general` contains the gate's `order`, `principles`, and `refused` arrays of strings.
  `adapters` maps every adapter in `checks` to its `principle`, ordered `fixes`, and
  `refused` array, regardless of the check’s outcome. A rejected report ends with up to three
  `next_items` before the final `check: failed` line. Each item names its check, file and
  lines, what is wrong, its value and bound; findings of the same diagnostic in one file are one
  item with their count. Failed or unmeasured checks without a layer precede layer items. For each check
  among the items the report prints its principle, ordered fixes and refusals once. It prints
  one line naming `qg.py standard` instead of the general block. One line counts the findings
  outside the items by layer, with the instruction to run the check again before working on them;
  the advice of later layers is not printed. Where a ranked file has no churn, the value alone orders
  its layer, or its check without a layer, and one line says so. The final `check: failed` line names root failures in severity order; a consequence
  follows every root. Finding lines and finding JSON name the `kind`, `rule` and `subject`.
* `next_items` - present on a rejected result: the first fix items selected by the same ranking
  that fills the repository map's plan. Each item has `check`, `adapter`, `kind`, `subject`,
  `rule`, `location`, `value`, `threshold`, `count`, `churn`, `churn_x_value`, `reason`,
  `message`, `detail`, `command` and `standing`. A finding item covers `count` findings that share its
  diagnostic and file; `message` says what is wrong and `detail` gives the value and bound. Its
  `churn_x_value` is null without churn. A check item has kind `check`, with its reason and repeating
  command. A check with `caused_by` is no item. The first item is the one to start with.
* `rules` - the catalog rule ids that ran and the ones that did not, in catalog order. `ran` lists
  each rule that reads a language some check of its adapter has a `measured` [ledger](#standard-profile)
  row for, and each repository-wide rule whose check completed with a `pass` or `fail` outcome.
  `not_run` names the rest, including those of the optional
  adapters `module_depth` and `test_cost` when the policy does not enable them. The `check: passed` line gives the same two lists. A finding whose `rule` is outside its
  adapter's catalog makes the decision `error`. Every catalog rule id is `<adapter>/<rule>`; each adapter descriptor names its rules with
  the exact languages its evidence drivers read, and the built-in `inventory` and `hygiene`
  checks are catalog entries in the same form. A delegated analyser is one rule for its
  language: Ruff for Python, mypy for Python, ShellCheck for Bash, and the Emacs byte compiler
  and Checkdoc for Emacs Lisp; its upstream code stays in the finding's existing field. Each
  check document states its rule ids and languages on its one `Rules:` line.
* `selected` - present only on a `check --only` result. Lists the requested check IDs and
  prerequisites in policy order.
* `preflight` - present on a finalized `check --preflight` result and on a complete staged result. It has `changed_only`,
  `widened` and `selected`, each in policy order, and `graph`. `changed_only` lists the ids of the
  file-local, affected `shape` and suite-evidence checks measured on
  the changed paths alone, with suite-evidence checks judging the selected tests, and `shape`
  judging only findings the change can alter, or `[]`. `widened`
  lists one `{id, reason}` object per file-local or affected check that ran on every file, or `[]`. Its reason
  joins with `; ` one clause per cause:
  `the policy file PATH changed`, `the tool lock PATH changed`, `the gate source PATH changed`,
  or `the gate checkout PATH changed`. Both keys describe the plan. A check that an inventory
  failure skipped reports that in its own check row. `widened` also lists each suite check that a
  preflight could run on selected files but ran whole. Its reason joins the changed policy
  and tool lock clauses above with
  `the policy has no module graph check that a preflight runs` and
  `the suite's entry point PATH changed` when a changed path is the suite entry point. When none of
  these apply, it names the measured graph's gap, `the module graph check ID did not extract the graph: REASON`,
  `the module graph check ID has reader refusals`, `no path changed since the diff base`, one `changed path PATH no longer exists` or
  `changed path PATH is not a module in the graph` clause
  per changed path outside the graph, or `changed code path PATH is not reached by any test file`
  for a changed code file that no test file reaches. Unresolved rows do not widen the selection.
  Otherwise it is the suite adapter's own reason, such as
  `the suite command COMMAND (KIND) cannot select files`; when the suite cannot run a part of its
  tests it runs whole in the second stage and the reason says `the suite runs whole in the second
  stage`. `selected`
  lists one `{id, files}` object per suite check that ran on selected files, or `[]`: the sorted
  file paths handed to its runner. Python and Emacs Lisp share that rule; the Emacs Lisp runner
  loads its suite whole and runs only ERT tests defined in the selected files. The test count is the
  check result's own. `graph` has boolean
  `incomplete` and integer `unresolved`: whether the configured module graph is incomplete and the
  number of its unresolved rows. A CRAP finding whose measured points are not all covered records
  `the module graph is incomplete with N unresolved rows; a test outside the selection may cover the
  code` in its `message` when its required suite ran on selected tests under an incomplete graph.
* `scope` - `targeted` for bare `check`, `full` for explicit full
  verification,
  `partial` for `--only`, and `preflight` for `--preflight`.
  The requested scope survives widening and errors.
* `base`, `resolved_base`, `changed_paths` - the selected scope reference spelling,
  its resolved base, and the sorted path union against that base.
  Targeted runs share the resolved default branch comparison with full runs.
  With `--diff-base REV`, a targeted or partial run uses that commit as its resolved base and
  leaves `base` null. The union includes committed, staged,
  and unstaged changes, both names of a rename, and inventory-visible untracked paths.
  Only a repository `.gitignore` hides untracked paths; `.git/info/exclude` and
  `core.excludesFile` do not. The gate inspects live files whose index flags hide unstaged
  changes. Unavailable or inapplicable values are null. A preflight has a null `base`; its `resolved_base` is the
  `--diff-base` commit and its `changed_paths` the path union against that commit.
* `diff_base`, `policy_diff_bases` - the caller's resolved judged-diff override with
  `commit` and `source`, or null. Resolved policy diff references and their commits are
  reported separately.
* `change_cost` - additions and removals against a resolved base. See [change cost](#change-cost).
* `history` - Git churn and change coupling for the measured revision. See [history measurement](#history-measurement).
* `commands` - the run's command ledger, including repeated questions, their cost and the total command
  time. See [command ledger](#command-ledger).
* `worklist_churn` - saved ranking input for the repository map and next items. `files` maps
  each rankable finding's path to its complete rename-following Git revision count, or null
  when Git reports zero revisions. `errors` maps paths whose churn could not be read to their
  Git diagnostics. A failed run measures it even without `--json` or `--map`.
* `layers`, `active_layer` - the [layer ledger](#fixed-debt-burn-down-order).
  They appear on finalized checks.
* `widening_reasons` - reasons why targeted measurement uses wider work. Each
  invocation measures current inputs, including when the scope path union is empty.
* `error` - present only on a `decision = "error"` document.

### Catalog fixtures

`qg.py catalog` reads every `*.toml` file of `tests/fixtures/catalog/`, or of its `--fixtures` directory.
Unknown keys are refused. A fixture has these keys:

* `rule` - the catalog rule id, `<adapter>/<rule>`.
* `language` - a language the rule reads, or `any` for a rule that reads no particular language.
* `expect` - `flag` when the gate must report a blocking finding of the rule, `pass` when the rule's
  check must report no blocking finding.
* `files` - a table of exact repository-relative paths and their contents, `quality-gate.toml` included.
  They form the first commit. The policy configures exactly one check of the rule's adapter; `inventory`
  and `hygiene` need none.
* `commits` - optional array of tables with `message` and `files`. Each one writes its files over the
  tree and commits the result. When commits are present, the first commit is the base that a
  diff-sensitive check judges from, and the latest commit is the candidate.

`catalog --gate DIR` judges the document that `DIR/qg.py check --json` writes. It reads only `schema`, which
must be `3`, and from the row of the rule's check `id`, `execution`, `outcome`, and each finding's `rule` and
optional `blocking`; a raw finding without `blocking` is blocking when the check's outcome is `fail`. These
fields are a stable contract. A fixture is measured when `execution` is `completed` and `outcome` is
`pass` with no blocking finding, or `fail` with blocking findings. Every other document is `not measured`,
which fails the fixture.

`catalog --complete` names every missing fixture and, when the gate records why the fixture cannot be
built, that reason. A rule with an impossible fixture is therefore not proven and is never skipped
silently. The catalog also records the `profile/ruff-floor` refusal: its fixtures are judged by loading
the policy instead of by a check finding.

A passing run proves that each listed rule flags its fixtures and holds its bound. It does not prove that
the rule flags every instance of its defect kind.

### Change cost

A finalized check compares the candidate revision with the resolved `diff_base` commit. Git
supplies the changed paths and both versions of each changed blob. Staged, unstaged, and
untracked worktree changes are outside this commit-to-commit measurement.

`change_cost` has an `_added` and a `_removed` count for each of these measures.

| Measure | Counted items |
| --- | --- |
| `lines` | Git numstat additions and deletions. Replacements count in both directions. Binary content makes the line counts unavailable. Attributes files and repository diff settings do not change the counts. |
| `definitions` | Changed named Python and Emacs Lisp definitions identified by the language registry's CRAP readers. Identity includes the file and qualified name, with the defining line when a file repeats a name. |
| `files` | Paths in the two commit trees, including gitlinks. A move removes the old path and adds the new path. |
| `modules` | Top-level folder names that gain or lose their first regular file in the tree. Top-level files count under `root`. |
| `import_edges` | Distinct outgoing dependency references from changed source files. The registry reads declared targets locally, including external targets, with no target-file measurements. |
| `policy_keys` | Declared TOML key paths in `quality-gate.toml`, including tables and keys within indexed table arrays. |
| `cli_options` | Unavailable because there is no language-neutral driver. |
| `environment_reads` | Read occurrences per file and name from the Python, Emacs Lisp, and shell `env_surface` readers, including computed reads. Child environment data and writes are not counted. |
| `tool_pins` | Complete pin records in `tools.lock.toml`. A repin removes the previous record and adds its replacement. |

Each count is a nonnegative integer or an object such as
`{"status": "not measured", "reason": "a.py: expected a regular source file"}`.
Measurement failure leaves the other available counts intact. The single
`check: change cost:` line shows only nonzero measured counts and uses stderr
with `--json`. The field is informational, including for rejected checks.

### Run identity

The gate reads its tools lock once, when the run starts, and resolves every
tool from those pins. It captures the identity of its inputs, that lock,
the resolved tools and the gate program's own files before the checks run and
again after they finish. The inputs are the policy file and the Ruff
configuration file of each lint check (its `ruff_config`, or `ruff.toml` by
default, also when that file is absent). An input or lock that is not a regular
file, or that lies under a symlinked directory, is refused (exit 2) without
waiting on it or following it. A file that the gate's regular-file guard opened
and then could not read, an input, the lock or a file the inventory or a check
reads, makes the run an error (exit 2): `check --json` prints only the error
result and `survey` writes no map.
A file that is missing when the gate looks it up or opens it is absent, not
unreadable. No check runs when the policy file no
longer holds the bytes the run decoded.
A difference in any captured input, the tools lock, a tool payload or a gate file between the two
captures makes the decision `error` (exit 2) naming what changed.
The result does not publish the captures.

Check keys:

* `id`, `kind` (`inventory`, `hygiene` or `check`), `adapter`, `evidence` (array),
  `metric_version`.
* `execution` - `completed`, `budget` (a budget expired),
  `signal`, `error` or `not_run` (the check could not measure or the first stage ended before it
  started). A check that did not start has `execution = "not_run"`, `outcome = "unsupported"`,
  `satisfied = false` and a `reason` naming the failed first stage; it counts as neither passed,
  failed nor measured and rejects the run. It says how the
  attempt to produce evidence ended, independently of its verdict. A run that exceeds its overall limit (the sum
  of selected check budgets plus a 300-second allowance) produces a
  decision error instead of a check result. The module graph shares its 600-second budget
  across extraction and all its rules.
* `outcome` - the adapter's raw verdict: `pass`, `fail`, `not_applicable`,
  `unsupported` or `error`.
* `satisfied` - whether the policy requirement is met. A failed check has
  `satisfied = false`. A `not_applicable` check has
  `satisfied = true` and contributes no evidence.
  Every comparison uses the [shared revision](checks/change.md). Missing comparison
  history is a configuration error. A clean checkout at the base measures an empty change.
* `caused_by` - the root check ids this failure follows from, or null for a
  root and for a satisfied entry; see [Roots and consequences](#roots-and-consequences).
* `duration_seconds`, `budget_seconds`. The module graph reports 600 seconds when it attempts
  extraction. Built-ins otherwise report a null budget.
* `diagnostics` - `argv` (array or null), `exit_code` (integer or null),
  `signal` (integer or null), `output_bytes`, `output_tail` (at most 4 KiB),
  `output_truncated`, and `error` when execution failed. The gate reads the tool
  reports it parses in full (Ruff JSON, mypy JSON and Emacs byte-compile output).
  For other check subprocess output, it captures up to 1 MiB and counts and
  discards any later bytes.
* `findings` records each check's findings, each with its `rule`.
  An `inventory` or `hygiene` finding has `subject`, `rule`, `message` and `blocking`.
  A `secrets` finding has `subject`, `rule`, the scanner's own rule ID in `code`, `line`, `column`
  and `blocking`, never the value.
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
  path. Each row has `path`, `class`, `code`, `lines`, and `kind`. `class` is the inventory class name, or null
  when classification fails for that path. The required boolean `code` is the inventory's decision whether
  the file is code; a link without a known language is not code. The required `kind` determines the value of `lines`.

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
  `failure`, `error`, `leak`, `blocked`, and `fixture skipped`. ERT outcomes are `ert-test-passed`,
  `ert-test-failed`, `ert-test-skipped`, `ert-test-quit`, or `ert-test-aborted-with-non-local-exit`.
  Pytest outcomes are `passed`, `failed`, `errored`, `skipped`, and `not run`.
  ERT rows also have boolean `expected` and include a string `condition` for unexpected results.
  Native ERT totals exclude quits and non-local exits from the completed and skipped counts.
  Positions distinguish repeated unittest IDs. The built-in unittest shard runner
  accounts for every occurrence and uses the configured worker count with `--only` and the judged base.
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
* `running_tests` - set on a failed suite check whose process ended at its time budget or by a
  signal, as a process memory bound can end it. Each `{id, duration_seconds}` row names a test still running when the
  suite ended and its elapsed wall time in seconds. The array is empty when no test was running or
  the runner does not report which test is running; the reason states which case applied.
* `test_resources` - run-level resource evidence for each attempted Python or ERT test check.
  The parent samples the suite subprocess and its live descendants every 100 ms. It sums
  `Pss` from `/proc/PID/smaps_rollup` and `VmRSS` from `/proc/PID/status` at each sample.
  When the kernel denies `smaps_rollup` for a process, that process contributes the `VmRSS`
  from `status` as an upper bound on its PSS and still counts with the other live processes.
  The object has numeric `peak_pss_mib` and `peak_rss_mib` and integer
  `processes_at_peak_pss` and `processes_at_peak_rss`. Each process count comes from the
  sample at the corresponding peak. `peak_pss_upper_bound` is true when the PSS peak includes
  resident size standing in for an unreadable share, false otherwise, and null when no peak was measured.
  `workers` is an array ordered by numeric `worker_pid`.
  Each worker has `worker_pid`, `peak_rss_mib` including its descendants, and `memory_reason`.
  `slowest_tests` and `highest_memory_tests` have up to ten `test_results` rows each, ordered
  by descending duration or RSS respectively, with ties broken by position. A ranking
  includes only rows with a measured value for its metric. When the sampler cannot read
  its process tree, all memory peaks, associated process counts and
  `peak_pss_upper_bound` are null, and `memory_reason` explains why. A suite without any live
  samples also has null peaks. A process that ends while sampled is omitted without error.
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
the measurement of a Python `crap` check that requires it remain line-only. Verification reports the skipped
count as `tests:ID:skipped`, which carries the original `ran` and `skipped` counts in its
`measurement`, and each suite test file that no executed test accounts for as `tests:ID:not-run:FILE`.
Configured summary patterns supply the aggregate counts for Python suites.
A Python unittest case that changes `sys.argv`, `sys.path` or `os.environ` fails with a `tests/leak`
finding naming the changed variable and entries; `sys.argv` and `sys.path` are compared as lists and
`os.environ` as a mapping. After a passing run, every entry left in a suite's gate-owned temporary
directory is also a `tests/leak` finding naming the entry and the test run, with bound zero. A run
that failed reports its failure only and its leftovers are removed with the directory. A passing
suite without this measurement, an ERT, pytest or opaque Python suite, names the reader gap
`test leaks`. A case that fails otherwise keeps its own outcome.
The Python runner reports `location_coverage = "partial"`. Failed or errored pytest
items supply a `locations` range at their definition in the repository, or at line 1 of the
item's collecting test file when the inventory does not list the defining file. A pytest row that
ran without a valid `path` and `line` makes the report invalid.
Each row of the pytest recorder's `data/pytest-results.json` carries `xdist_worker`: the
pytest-xdist worker ID that ran the test, or null when the controller ran it or it did not run.
A row naming a worker that saved no `.coverage.WORKER_ID` dataset in the data directory fails
the check with a reason naming the worker and the directory.

Every finding in result JSON carries `rule`, one catalog rule id of its check's adapter, and
finding lines print that rule id. A numeric finding has `subject`, `rule`, `value`, `threshold`,
`blocking`, `location` and `locations`. `threshold` is the subject's own ceiling when it has one.
An accepted finding also has `accepted: true`.
`locations` is an array of objects with `path`, `start_line` and `end_line`, or null when source
locations are incomplete. A finding may also carry a string `message` when its evidence states a
caveat about what was measured.

#### Failing-first test evidence

`fails_first` is an adapter with no layer. Its metric
version is `fails-first/1`. Its test classes are the convention table's test classes (see
[inventory](checks/inventory.md#convention-table)); no policy table declares them. The
preserving rule applies when the resolved `BASE..HEAD` range contains at least one commit, every
subject starts with the gate constant `refactor (`, and the index and working tree have no
uncommitted changes. All other changes use the strict rule. A policy that sets
`preserving_subjects` is refused as an unknown key naming it.
It uses the run's resolved `--diff-base`. For each language
the registry discovers native test IDs from the candidate and base suite
declarations. Python supports the bundled sharder, `python -m unittest`,
`python -m pytest`, the pytest executable, and `python -m doctest FILE...`.
Doctest IDs name the file and the example's source text, followed by a
digest of its source and expected output or exception; identical examples in
one file get a one-based ordinal suffix after the first. An example's position
does not affect its ID. An unsupported Python launcher leaves the check
unmeasured with the configured command and supported kinds in the reason.
Emacs Lisp uses ERT symbol names.
Opaque Python launchers and shell reports have no native IDs for this check.

Discovery counts new and altered IDs. An ID present only in the candidate is
new unless it uniquely matches an ID present only in the base by function name
(after the first `::`, the final `::` component before any `[` with the
`[...]` suffix kept; otherwise the final component after `.`). A unique
match with the same assertion digest is reported as `setup_changed` from the
base ID and file to the candidate ID and file and is excluded from replay; a
unique match with a different assertion digest is altered. When more than one
candidate-only or base-only ID has the same function name, no pair matches and
each candidate-only ID is new. A shared ID is altered when its assertion digest differs. Python hashes
the parsed `assert` statements, `self.assert*` calls and `pytest.raises`
calls of the unwrapped function in source order. ERT hashes the printed
`should`, `should-not` and `should-error` forms before macro expansion.
Formatting whitespace does not change either digest. Doctest assertions
include the input, expected output or exception, and option overrides. A
changed doctest source or expected output therefore gets a new ID, and the
example is judged on the base as a new test. A changed test definition with
the same assertion digest yields a non-blocking
`setup_changed` finding with `kind = "setup"` and is excluded from replay.
A missing test definition or assertion digest for a shared ID leaves the
check unmeasured.

If the diff from the base changes at least one file in a convention test class and every
class matched by a changed path is a test class, the result records
`test_only = true`. Unclassified paths count as neither side.
Classification uses the fixed convention table for each path, reading a removed path's base blob
when the candidate lacks it.
For a strict change, after successful discovery, the check skips replay and passes with the reason
`test-only change: no production file changed, nothing to prove red`. The
human output also gives the new and altered test counts. Other strict changes
replay each new or altered ID once, grouped by suite, subject to trailer
exemptions. Preserving changes replay new and altered IDs regardless of
`test_only`.

The replay checkout combines base production files with the candidate's inventory
files of convention test classes. Those classes contain defining files, support
files, suite runners, and fixtures, so all test dependencies come from the same
revision. Replay removes deleted files in those classes, classifying each deleted
path from the base tree's blob. Replay measures only selected IDs. Doctest
replay also runs preceding examples in the same doctest to preserve shared state.

Under the strict rule, replay first appends to the base checkout a stub for each
definition that the changed production sources define only in the candidate: a Python
callable raising `NotImplementedError("not implemented")` bound in the definition's
scope, or an Emacs Lisp `(defun NAME (&rest _) (error "not implemented"))` printed by
the Emacs Lisp reader for each new function or macro. A selected test is red evidence
only when its replay against those stubs fails by assertion. A missing definition, failed import, other error, skip, missing result, or
replay startup or load failure does not prove a test red and leaves the check not
measured, with `execution = "not_run"`, `outcome = "unsupported"` and `satisfied = false`;
the reason retains the actual startup or failure detail. If the base suite also fails
to start, the reason includes both failures. An explicitly requested base that cannot
be resolved is likewise not measured. When the replay requirement applies, a measured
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

Under the preserving rule, the check also compares the public names that the changed code files
outside the test side define on the base and in the candidate: the names the language's
`shape_facts` reader finds at module or class level, less those its private-name rule matches.
Each added or removed name is a blocking finding. A changed code file whose language lacks the
reader or the rule leaves the check not measured, and the reason names the file.

Under the strict rule, a Git commit in `BASE..HEAD` can exempt an exact ID with the trailer
`Characterization-Test: <test id>`. The finding has `subject`, `file`, `kind`
(`new` or `altered`),
`status = "exempted"`, `blocking = false` and the commit SHA in `commit`.
An ID passing on the base has `status = "passed_on_base"` and blocks only
strict changes. Replay findings have `subject`, `rule`, `file`, `kind` (`new` or
`altered`), `status` and `blocking`. A moved test finding adds `moved_from`
and, when known, `moved_from_file` naming its base ID and file. A `not_runnable_on_base` finding also lists
the verified `missing_definitions`. A finding for a public name has the name as `subject`, its
`file`, `kind = "interface"`, `status = "hidden_behaviour_change"`, `change` (`added` or
`removed`) and a `message`. The result's `measurement` records
`commit_kind` (`strict` or `preserving`) and counts in `new_tests`,
`altered_tests`, and `proved_red`. It also records the IDs in `red_tests`,
rows with `subject`, `file`, and `kind` in `red_test_details` (with
`moved_from` and `moved_from_file` for a moved test), and the check IDs in
`unmeasured_suites` that have no native driver. `duration_seconds` includes
checkout, discovery and replay.

#### Module depth measurement

The `module_depth` adapter records static evidence with metric version
`module-depth/1`. Its reason is `<n> files over the bound <bound>`.

Each production file over the bound adds one finding with `subject` and `file` (the path), `count`,
`bound`, `names`, `blocking` and `message`. `names` has one object per name that other production
files use, with `name` and its using `files`, the most used name first. The rule is
`module_depth/bound`, or `module_depth/move` when the file exceeds the bound only with the names
that the judged change moved out of it. Only module-level names count, and a use counts only when
it resolves to the defining file. The bound of 18 is fixed by the standard and is not a policy
key; setting `threshold` is refused as an unknown key.

Python supplies values for classes and assigned names in module and class scope. Emacs Lisp
and Bash supply value bindings in a namespace distinct from functions. The runner records
languages without a `shape_facts` reader in `measurement.missing_readers`. A file whose source
cannot be read or parsed makes the check an error and names the file.

#### Verification measurement

When a selected language lacks a suppression reader, the runner records
its `language` and `driver: "suppressions"` in `measurement.missing_readers`.
When a test check records per-test results whose executed tests do not all name their defining
file, the runner records the suite's `language`, `driver: "test source"` and test files in
`measurement.missing_readers`. A runner that records no per-test results, such as `python -m doctest -v
tests/shell-tests.txt`, is measured instead: the test-flagged files its declared command names
count as run, files executed or declared by other passing suites also count as run, and every
other unrun suite file remains a not-run finding. In `check --preflight`, a suite file that
a passing suite's selection sets aside is not a not-run finding for any suite, even when the
selecting suite is not measured; a file in the selection is still reported when no executed test
accounts for it. A passing test check
whose suite files name no test-flagged file in the runner's language or its declaration
records `driver: "suite file"` with an empty `paths`
list. The two gaps are decided in this order: test source, suite file.

#### Module graph evidence

The configured `module-graph` check uses `adapter = "module_graph"` and
`metric_version = "module-graph/4"`. Its `findings` array retains cycle, folder interface,
suite and program diagnostics. Reader errors include `file`, `stage`,
`line` and `message`. A reader refusal makes the check an error.

The module graph reports these fields in `measurement` when extraction is available.

| Field | Contents |
|---|---|
| `modules` | Sorted repository-relative measured paths. |
| `edges` | One row per resolved occurrence with `source`, `target`, one-based `line`, and `kind`. A `sourcer-call` also has one-based `target_line`. A re-routed Python import also has `via`, the re-exporting files in traversal order. Sorted by source, target, line and kind, with identical rows retained. |
| `unresolved` | Rows with `file`, one-based `line`, `kind`, `operand`, `reason`, `message`, and `possible_targets`. A missing shell operand is null. `extraction_finding` is true for unresolved Python dynamic imports and is omitted for ordinary diagnostics. Rows are sorted by file and line, in occurrence order within a line. |
| `reader_refusals` | Located reader refusals with `file`, `line`, `message`, `kind = "reader-error"`, and the reader's `stage`. Any refusal makes the check an `error`. |
| `providers` | Accepted one-argument `provide` occurrences with `file`, `line`, and `feature`, in file and reader order. Accepted declarations with subfeatures still participate in lookup. |
| `python_import_roots` | Non-default effective roots in policy order, or an empty array for the implicit root. |
| `outside_extractor` | The located `file`, `line`, and `message` projection of unresolved rows and refusals. Omitted when empty. |

A hard failure after a validated refusal can report refusal evidence without a completed
edge report. The log counts unresolved dependencies and prints reader refusals in full.
Targeted graph measurements report `module_count`, `edge_count` and
`provider_count`, preserve the findings and diagnostics, and omit the full path and edge lists.
Where applicable they also report `fan_in_total`, `fan_out_total`, and directory rollup counts
and cycle evidence.

The graph also reports `fan_in` and `fan_out` as counts of distinct source and
target neighbors, along with `value` and `threshold`. File rules use one edge per source, target and line, preferring `import`
or `require` over a coincident `path-load`, and `path-load` over a coincident `launch`. Cycle findings contain their sorted
`component` and the shortest witness `cycle`, with lexicographically first edge
sequence breaking ties. A component with a sourcer cycle chooses among cycles with
a `sourcer-call` edge. Cycle findings cover components with at least two files and
each self-dependency. Suite and program findings include their offending `edge`.
A single-module package records its `package`, lone production `module` and sorted external `consumers`.
The reported structural rule IDs are `ancestor-internal`, `cycle`, `folder-cycle`,
`program-dependency`, `single-module-package`, `subtree-internal`, and
`suite-import`; each finding's top-level `rule` prefixes these with `module_graph/`. The
`measurement.rules` array lists the local structural rule IDs.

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

Graph `selection` lists the measured supported paths from the classes whose files the check judges.

An `env_surface` check reports `measurement.findings` and
`measurement.child_environments`, arrays sorted by repository-relative `path`
and one-based `line`. Each row has `name`, `path`, `line`, and `access`.
Access is `read`, `write`, or `computed`. A computed row is a read with a null
`name` because the source provides no literal name; an unnamed write is a
`write` row. Every process-environment access is reported in
`measurement.findings` and counts toward the threshold. Child-environment data
rows are reported separately in `measurement.child_environments` and do not
count. Both inventories retain rows from successfully read files when other
files cause an error.

A `names` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row includes `name`, `rule`, and `message`.
Rules are `banned`, `min_length`, `file_prefix`, and `private_prefix`.
Prefix findings identify the expected prefix in `message`.
`measurement.missing_readers` records language reader gaps. `measurement.not_measured`
is empty for the naming check.

An `untyped_interior` check reports `measurement.findings` sorted by
repository-relative `path` and one-based `line`, with a `code`, the annotation
or call `expression`, and a `message` naming the applicable policy keys.
An untyped value is accepted only when it is the direct result of a parser call
that the same function validates into typed data before using or returning it.
`measurement.missing_readers` records language reader gaps. `measurement.not_measured`
is empty for the untyped interior check.

A `comments` check reports `measurement.findings` sorted by repository-relative
`path` and one-based `line`. Each row has `path`, `line`, and `text`. The text
contains the first 60 characters of the forbidden comment.
measurement rows from successfully parsed files remain when another file fails
to parse.

A `swallowed_errors` check reports `measurement.findings` in path and line
order. Each row gives the repository-relative `path`, one-based `line`,
inventory `language`, and `construct`. Finding subjects include the path and a fingerprint of
the language, construct and measured code. Their values count matching occurrences.

A `compat_shims` check reports `measurement.findings` in path and line
order. Each entry has a repository-relative `path`, one-based `line`,
`alias`, and `target`. Subjects bind the path and a fingerprint of the two names. Values count
matching pairs. Moving an alias within its file preserves its identity. A target whose name
binding cannot be read is listed in `measurement.not_measured` and named there.

A `path_scope` check groups violations in `findings` by repository-relative file
path and a fingerprint of the offending literal under the `path-scope` family.
Each finding's `value` counts distinct scanned lines containing the literal,
and `threshold` is `0`. `location` gives the first matching line, and `locations`
contains a point range for each matching line. `measurement` contains `path`, the
first one-based `line`, and the offending `literal`. The check judges the whole
selected tree, with or without `--diff-base`. At check level, `measurement.left_out` maps
each exclusion reason to the list of affected paths. A completed scan also records the
selected file count as `measurement.files`.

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

The language CRAP drivers report only function measurements and the reasons files or functions
could not be measured to `quality_gate/crap.py`. The shared check enforces the same steps in order
for every language: required suites passed, every selected file instrumented, duplicate identities,
unmeasured subjects, score and verdict. The score builds findings from the subject identity, source
span, cyclomatic complexity and coverage counts.
When a subject has zero measurable points, the shared scorer emits no finding and uses the
measurement's reason in the diagnostic. Python supplies `no coverage statements in the measured span`,
Emacs Lisp supplies `no Edebug stop point in this definition`, and Bash supplies
`no Bash traceable statements`.

Python CRAP findings carry `measurement` with `cc`, `statements`, `executed` and `excluded_lines`.
Coverage is line-only; the metric version is `python-lines/1`. The `coverage` setting is an unknown
key and is refused.
Emacs Lisp CRAP findings carry `measurement` with `cc` (cyclomatic complexity), `points` (Edebug
stop points) and `hits` (reached stop points); their metric version is `elisp-edebug/1`.
Shell CRAP findings carry `measurement` with `cc`, `statements` and `executed`.
Their metric version is `shell-xtrace/1`.
`measurement.unmeasured` records `path` and `reason` for each selected file the language could not
measure, such as a script with no Bash trace.
All three checks retain the numeric `measurement.functions` count and add
`measurement.function_measurements`, an array with one row per scored subject, including
subjects within threshold. Each row includes `subject`, `path`, one-based inclusive
`start_line` and `end_line`, the unrounded CRAP `value` and the language's `measurement` counts
with `coverage` as the fraction of points executed. Python and shell include scored module subjects,
and Python also includes scored lambda subjects. A partially completed check can report scored rows
alongside its failure reason.
Python and Emacs Lisp CRAP rows include a boolean `public` flag in complete and partial reports.
Python counts a row public only when each dot-separated name component is a Python identifier and
none is underscore-private, preserving double-underscore special names; module and lambda rows are
never public. Emacs Lisp treats names containing `--` as private.
Shell CRAP omits `public`.

### Roots and consequences

A failed check is a **consequence** when the gate itself can name its cause: its
`requires` check is unsatisfied, or, without `requires`, a check it measures tests
from is unsatisfied (a test-measuring check depends on every earlier check that
produces `tests` evidence). A chain resolves to its roots, deduplicated in summary
order, which is the order of the checks in the policy. Every other failure is a root.
The rule is decided from the policy and the results' `satisfied` status, never
from message text.

The stderr summary's `check: failed (...)` line lists only root failures, in
the existing order. When consequences exist, the line before the verdict is
`check: consequences (ENTRY because CAUSE[, CAUSE...]; ...)`, where each entry
is spelled as the summary spells it: a check id. A consequence still rejects and still exits 1.

The decision is `rejected` when inventory or hygiene fails, when a
check is not satisfied, or when a check reports `execution: "not_run"`.
A run scoped by `--only` is `rejected` when a built-in or a check is unsatisfied or a check reports
`execution: "not_run"`, and
`partial` (exit 0) otherwise. Consumers requiring full
verification require `scope: full` and a
`decision` of `accepted`.
`error` (exit 2) is invalid policy, usage,
configuration, a run that exceeds its limit, or an input, effective input, tool payload
or gate file that changed during the run.

A budget or signal makes the raw outcome fail, and policy satisfaction then decides
acceptance.

## History measurement

The gate result carries a `history` report over up to 500 first-parent commits ending at the
measured revision. The report is independent of the layer ledger. Coupling
leaves out each commit that touches more than 30 files, and lists a pair of files when each has at
least 5 of the remaining revisions, they share at least 5 and their coupling degree is at least 30.

The report uses one `git log --numstat --no-renames` over locally available first-parent commits.
Its fixed diff options ignore attributes files and repository diff settings. Git presents a shallow
boundary as a root diff. The first-parent diff of a merge accounts for changes brought in by that
merge. A separate zero-context diff walk maps the function spans provided by the selected CRAP checks.

`history.status` is `"measured"` when the report contains the fields below. When it reads
`"not measured"`, the report contains a string `reason` and, for a failed Git command or invalid
output, `command` with the Git argument array. An error that prevents evaluation also supplies its
reason.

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

## Command ledger

Every command the gate starts is identified by its question: its program, its arguments, its folder,
its input and the content of the files the gate wrote for it. The random part of temporary names is
left out: the run directory becomes `<run>`, and a temporary name becomes its prefix followed by `*`.
File and tree arguments the gate wrote are identified by their content digest; a different input,
manifest, tree or resolved tool or interpreter makes another question. The tool identity is the
resolved executable and interpreter path with their file identities, and the content digest is the
SHA-256 of that identity. The cost of taking each question is measured separately and reported as
`question_seconds`.

The `commands` object has these fields:

| Field | Contents |
| --- | --- |
| `seconds` | Total elapsed seconds of every command started in the run, including commands marked as judging changing state. |
| `question_seconds` | Seconds spent taking the questions of all commands, including shared answers served from the run cache. |
| `repeated_seconds` | Sum of the elapsed seconds of every occurrence after the first of each repeated question. |
| `repeated` | Up to ten repeated questions with the greatest `seconds`, ordered by descending `seconds`, then `program`, `arguments` and `folder`. |
| `other_seconds` | Sum of the `seconds` of all repeated questions beyond the ten listed in `repeated`. |

Each `repeated` entry has `program`, `tool`, `tool_sha256`, `arguments`, `folder`, `input`,
`input_bytes`, `files`, `count`, `seconds` and `checks`. `input` is the SHA-256 of standard input or
null, and `input_bytes` is its length. `files` lists each file or tree the gate wrote for the
command, with `path`, `kind` (`file` or `tree`), its content `sha256` and total `bytes`. `count` is
how often the question was asked, `seconds` is the elapsed seconds of all occurrences after the
first, and `checks` lists the check IDs that asked, sorted and without duplicates; commands started
outside a check have an empty list. Commands marked as judging changing state on purpose, such as a
suite or a timing run, are never counted as repeats and occur neither in `repeated` nor in
`repeated_seconds`.

Shared answers live only in the run directory and are discarded when the run ends; nothing is cached
between runs. The printed log does not list the command ledger. When the checked tree is the gate's
own checkout, more repeated command seconds than one tenth of `seconds` makes the decision and state
`rejected` (exit 1); other repositories report the ledger without changing the decision.

## Repository map

`check --map PATH` writes the repository map for the run that just executed. It can be
combined with `--json`. `check` writes a snapshot only when `--map` is supplied.
A map projection or write failure exits 2, even if the check also failed. A write failure names `PATH`.

`qg.py --repo DIR survey --map PATH` builds an in-memory policy from tracked
files using supported language suffixes. It runs the module graph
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
| `classes` | `{"status": "measured", "items": {...}}` with the result's class table. Surveys report `{"status": "not measured", "reason": "survey has no policy"}`. Older results without a class table report `not measured` with reason `no class table in result`. |
| `repository` | The consumer root's directory basename from the run document, or null when absent in the result. |
| `revision`, `dirty`, `policy_sha256`, `decision`, `state` | The corresponding gate result fields. |
| `scope` | `full` for full runs, and `targeted` for targeted, partial or preflight runs. |
| `result_scope` | The original scope spelling from the gate. |
| `base`, `resolved_base`, `diff_base`, `policy_diff_bases`, `widening_reasons` | Original base and widening fields, with null for missing values. |
| `failed_checks` | Ordered IDs of checks whose `satisfied` field is false. |
| `checks` | Rows with the result's `id`, `adapter`, `execution`, `outcome`, `satisfied` and `reason`. |
| `guidance` | The run's general fix order, principles and refusals, and the descriptor guidance for every adapter in `checks`. May be absent when `decision` is `error`. |
| `not_run` | Rows with `check` and `reason` for checks whose execution was `not_run` and checks named in the layer ledger but absent from the result. |
| `not_measured` | Rows with `check` and `reason` for applicable checks whose execution or outcome indicates unavailable measurement, and for applicable graph checks that lack an `edges` measurement. A partial measurement can still have measured nodes and edges. |
| `check_states` | An object keyed by every check ID in `checks`, `failed_checks`, `finding_totals`, `not_run`, `not_measured`, or `layers[].checks`. Each entry has `state` and the gate's `reason` when available. When a check has a report, its adapter declares `change_check`, and a diff base is recorded, `judged_from` contains `diff_base.commit`. The report supplies `pass` or its outcome with underscores replaced by spaces. `failed_checks` supplies `fail` for a passing or absent outcome. A `not_run` row overrides those states, and a `not_measured` row takes precedence over all other sources. With no report or state row, the state is `not measured` and the reason is `no check report in result`. |
| `check_groups` | One entry per `plan.layers` entry in plan order, with `layer`, the plan's `status`, and the layer ledger's `debt` and `checks`. `clean` is true when debt is zero and all member checks pass. If layer debt is unavailable in a saved result, `debt` and `clean` carry `status: "not measured"` and its reason. Checks absent from the layer ledger form a final group with `layer: null`, `checks` in check report order, and `clean` true when they all pass. |
| `unresolved_edges` | Rows with `check` and the unchanged unresolved `edge` record from that check. |
| `edges` | Combined list of recorded edge rows. History coupling pairs carry `source: "history"`, `left`, `right`, `shared_revisions` and `degree`. Measured module graph pairs also appear in this list. |
| `module_graph_edges` | An array of pairs with `source: "module_graph"`, `from`, `to` and `count` when at least one saved contracts, graph or tree check recorded `measurement.edges`. The array is empty when those measurements found zero edges. When no check recorded that field, an object has `status: "not measured"` and a `reason` naming any graph checks in the result and their execution and outcome. Each graph occurrence is identified by endpoints, line and kind. Across reports, the greatest count for each occurrence contributes to its pair's total. |
| `module_rows` | `status: "measured"` with `rows` in descending row order and a sorted `isolated` list of modules with no cross-module edge. Each row has `row` and `components`. Each strongly connected component is a sorted list of module names, and components in a row are ordered by their first name. A component with no dependencies on another component is in row 0. Every other component is one row above its highest dependency. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| `coupling` | `status: "measured"` with `pairs`, the rows of `edges` with `source: "history"`, sorted by descending `degree` then descending `shared_revisions`. When history is unavailable, this overlay carries the history report's status and reason. |
| `hotspot_formula` | The formulas by node kind. `file` is `revisions * sum(function complexity)` and `function` is `revisions * complexity`. |
| `active_layer`, `layers` | The active layer and repository-wide layer ledger from the result. |
| `finding_totals` | Check IDs mapped to `total`, `blocking`, and `measurement` counts. Totals include every row of the check's `findings` array. |
| `check_findings` | Check IDs mapped to located findings in result order. Each finding appears once as an object with `kind`, the original `finding`, and all its structured `locations`. Findings without a file location appear only in `unlocated_findings`. |
| `unlocated_findings` | Findings without a file location, each with `check`, `kind`, the original `finding`, and an empty `locations` array. |
| `plan` | The ordered [clean-up plan](#repository-map-plan) and its ranking evidence. |
| `clone_groups` | Reported clone groups, each with `check`, `kind`, and the original `finding`. |
| `inventory` | The inventory check's `measurement.inventory` array. An error result without an inventory check has an empty array. |
| `unreported_findings` | The unavailable-overlay object that applies to a check missing from a node's `findings` object. |
| `modules` | Module nodes sorted by name, followed by an `unassigned` node if needed. Survey maps assign every tracked file to its top-level folder and use `root` for top-level files. A check map derives owners from top-level folders for the paths the inventory rows mark as code, graph module paths and function measurement paths, using `root` for top-level code files. Files without an owner go under `unassigned`. |
| `board_columns` | Ordered descriptions of the board's 12 columns. Each entry has a `key` matching a module board cell, a display `label`, and a plain-language `meaning` also shown in the Status glossary. |
| `rows` | The five ordered section trees described under [Repository map rows](#repository-map-rows), built by the gate when it writes the snapshot. |
| `row_layouts` | Layout names mapped to the ordered arrays of column roles used by `rows`. |

Overlay statuses include `measured`, `not measured`, and `not applicable`.
The `not measured` and `not applicable` statuses carry a string `reason`.
File and function churn and hotspot overlays use the unavailable `history` report's reason.
An older result without the field gives the reason `no history measurement in result`.
The recorded layer ledger identifies omitted checks. An empty evidence array reports zero
recorded rows, with availability indicated by the corresponding check and overlay.
Adapter descriptors declare the measurement fields read by the map.

A finding with `blocking: true` has kind `blocking`. For raw findings without a `blocking`
flag, a check’s `fail` outcome gives its findings kind `blocking`.
Remaining findings have kind `measurement`.

| Node | Field | Contents |
| --- | --- | --- |
| Module | `name` | Module name or the fallback bucket `unassigned`. In surveys, a tracked file's module is its top-level folder or `root` for a top-level file. |
| Module | `assigned` | Boolean. True for a module with assigned files. False for the fallback bucket of files without an owner. |
| Module | `ownership` | Exactly `{"status": "derived", "rule": "top-level folder"}`. Survey maps derive ownership for every tracked file, including Gitlinks; check maps derive it from measured paths. |
| Module | `size` | Required report-only object with `status: "measured"` and integer `files`, `text_files`, and `lines`. Counts cover every file in the node, including `unassigned`. All files count toward `files`. Only inventory rows with `kind: "text"` contribute to `text_files` and the sum of `lines`. |
| Module | `fan_in` | Required report-only object with `status: "measured"` and `modules`, the sorted, distinct owners of source files with a `module_graph_edges` edge into a file owned by this module. Edges between files in the same module, edges without two owners, and history coupling are excluded. A survey module with no source files selected for graph measurement reports an empty `modules` list. Otherwise, if `module_graph_edges` has `status: "not measured"`, this object carries the same status and `reason`. |
| Module | `uses` | `status: "measured"` with `modules`, rows of `module` and summed `count` for outgoing cross-module edges with two owners. Rows are ordered by descending count then by module name. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| Module | `used_by` | `status: "measured"` with `modules`, rows of `module` and summed `count` for incoming cross-module edges with two owners. Rows are ordered by descending count then by module name. When graph edges are unavailable, this overlay carries the status and reason from `module_graph_edges`. |
| Module | `interface` | Required report-only object. Module structure has no declared entry points, so the object reports `status: "not measured"` with reason `no declared entry points`. |
| Module | `public_definitions` | Required report-only object with `status: "measured"`, `names` and an integer `count` when every function row in the module has a `public` flag. `names` is the sorted list of the module's unique public definition names, each the definition's name within its file: the CRAP subject with its `PATH:` prefix removed, the same form in Python and Emacs Lisp. Several rows for one definition, such as one function measured by two checks, contribute one name. `count` is always `len(names)`. A module with no function rows reports empty `names` and zero. If any row lacks the flag, including in older saved results, the object has `status: "not measured"` and reason `no public-name rule for CHECK`, listing each affected check ID once in sorted order. Survey names source definitions by the language's public-name rule and reports `not measured` when a source has no public-name rule or the definitions could not be read. |
| Module, folder, or file | `finding_counts` | Counts keyed by `blocking` and `measurement`. A finding contributes once per distinct file, folder, and module it touches, including the `unassigned` bucket. |
| Module, folder, file, or function | `headroom` | Object with integer `at` and `near` counts and `untested`. Every finding present on the node counts, whatever its kind; a finding without a numeric `value` and `threshold` counts in neither. `at` counts findings whose value equals their threshold. `near` counts findings within 20% of the threshold on the allowed side: `0.8 * threshold <= value < threshold`. A folder, file or module counts each distinct finding once, as `finding_counts` does. `untested` counts the node's functions whose measured `coverage` is 0. A function counts itself, and a folder, file or module sums over its functions. Each scored subject is a function, including `PATH:<module>`. A node with no function of measured coverage reports `untested` as `{"status": "not measured", "reason": ...}`, never 0. |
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
| File or function | `crap` | Object keyed by recorded check IDs whose adapters declare function measurements. A file whose convention class omits the check and all its functions have `status: "not applicable"` with reason `class CLASS does not take check CHECK`. A file with a scored subject has `status: "measured"`. A scored subject has that status and the original measurement row. Missing evidence has `status: "not measured"` and a reason, including when the file has no known convention class. The map requires `measurement.function_measurements` on every recorded CRAP check. The array is empty when no scores were recorded. |
| File or function | `churn` | `status: "measured"` with integer `revisions`, `added` and `deleted`. A function also has `stopped` from its history row. An evidenced file untouched during a measured history window has zero counts. A function with no matching history row has an unavailable overlay. |
| File or function | `hotspot` | `status: "measured"` with the integer `score` from the formula when both churn and measured complexity are available. A file sums complexity once per distinct subject and span. An unavailable overlay explains missing churn or complexity. |
| Module, file, or function | `findings` | Object keyed by check ID. Each entry has `status: "measured"` and `items`. Each item contains `kind`, the original `finding`, all `locations` for the node and the first of those locations in `location`. Each location gives `path`, `start_line`, and `end_line`. A module receives each finding that touches one of its files once, with locations restricted to its files. A function receives each finding with at least one overlapping span once. A missing key means `not measured` for this overlay. |
| File or function | `clone_groups` | An object containing `status: "measured"` and `items` when located evidence exists for that node, or the unavailable-overlay object. Items include the finding fields above and `check`. |
| Module, folder, file, or function | `metrics` | The seven summary overlays below. Each measured overlay has a numeric `value`. An unavailable overlay carries an input reason or names the missing input. |
| `metrics` | `crap` | The maximum measured CRAP score over a function's CRAP overlays, a file's functions, or a module or folder's files. |
| `metrics` | `complexity` | The maximum measured `cc` over a function's CRAP overlays, or the sum of measured values over a file's functions or a module or folder's files. |
| `metrics` | `coverage` | The minimum measured coverage over a function's CRAP overlays, a file's functions, or a module or folder's files. |
| `metrics` | `churn` | `revisions` from a file or function's `churn` overlay. For a module or folder, `not applicable` with reason `churn is measured per file and function`. |
| `metrics` | `hotspot` | `score` from a file or function's `hotspot` overlay. Modules and folders sum the measured scores of their files. |
| `metrics` | `findings` | The number of blocking findings. Modules, folders, and files use `finding_counts`. Functions count their own `findings` items. |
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
| `layers[].checks` | Check entries in declared order, including failed checks, findings, and unmeasured checks. |
| `layers[].worklist` | Ranked entries for the checks in the active layer. Only the active layer has this field. |
| `plan.layers[].worklist[].findings`, `plan.layers[].checks[].top_items[].findings` | Items from the row's check in `check_findings` whose `subject` and `value` match the row and whose finding `location` or structured location path equals the row's `location`. The array follows result order and is empty when there are zero matches. |
| `unlayered_checks` | Check entries for failures or debt among checks with no layer assignment. |
| `churn` | `source: "worklist"` with `errors` when the result supplies complete counts. Older results can give `source: "history"` with the saved `range` of windowed churn, or a null source with a `reason` when churn is unavailable. |

Each check entry gives the check ID in `check`, the sum of its reason counts in
`count`, a `reasons` array, and up to five ranked `top_items`. Each reason has
`kind`, `count`, and `reason`. Kinds are `blocking`, `not measured`, and `check failure`.
For a check in a layer, the `blocking` or `check failure` count is the ledger's finding count.
A check that could not measure, or an unlayered check that fails without findings, can have a count of zero.
For unavailable measurements the reason preserves the gate's diagnostic, which can
name required inputs such as `--diff-base`.

Ranked items give `check`, `subject`, `churn`, `value`, `churn_x_value` and `location`. They cover
blocking findings with numeric values and file churn, sorted by descending churn × value.
Items whose value or churn is unavailable appear in the check’s reason counts. For older
results, windowed churn supports ranking for paths in the saved history.

### Repository map rows

The snapshot saves ordered `rows` with `open` for each row's default fold state and a `kind` for styling.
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
| `finding` | A blocking or measurement finding. |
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

The editor keeps its History section locally. The saved Design section still
includes the recorded history coupling measurements.

| Section | Rows and snapshot fields |
| --- | --- |
| 1 Status | `Repository` gives the repository name, `revision <first 12 characters>`, `clean` or `uncommitted changes`, and `whole repository` or `changed files only`. Missing values display `not measured`. Each summary group has its own `value` column. |
| | `Result` gives `failed` for `rejected` and `error`, `not measured` when there is no decision, and `passed` for every other decision. For decisions other than `accepted`, the second group names the decision with underscores replaced by spaces. A failed result then gives `<f> of <n> checks failed`. An `accepted` result gives `all <n> checks passed` in its second group. The row appends `<k> not measured` when applicable. A survey gives `survey only (no project policy)`. |
| | `Next` gives `fix <layer> first` for `plan.active_layer`, followed by up to three of its `top_items` across checks in descending churn × current value order, breaking ties by check and subject. Each item displays `<check> at <location>` and uses its subject when no location is available. With no active layer the value is `nothing measured to fix`. |
| | If any check is unmeasured, `Not measured` follows Next using the `nv` layout. Its single value is `<k> of <n> checks, most often: <reason>`. The reason is the first line of the most frequent reason, with ties broken by check order. |
| | `Checks by layer` gives one group per layer, in fix order, as `<layer> <passed> of <n> passed`. A layer that lists zero checks displays `<layer> no checks`. A missing layer or missing check list displays `<layer> not measured`. It appends `, <k> not measured` when any layer member has a state other than `pass` or `fail`. |
| | `Problems by layer` gives `<layer> <count>` in the same order. The count adds the `blocking` count from `finding_totals` for measured checks. It displays `<n>` when all checks are measured, `at least <n> (<k> not measured)` when only some are measured, and `–` when none are measured or the layer has no checks. |
| | `Limits` gives `<a> at a limit` and `<n> near a limit` from `modules[].headroom`. Each total uses the same three forms as `Problems by layer`, with `<k>` counting the same unmeasured repository checks used for the board's `At` and `Near` cells, including inventory and hygiene. A missing module count displays `–` for that total. The `untested functions` total uses the same three forms with counts from file `headroom` and `<k>` counting files without a measurement. |
| | `Meaning` reads `a pass means no measured violation; it does not prove the design is good`. The final row, `How to read this map`, folds by default. It explains what checks look for in each layer and why higher layers come first. It then explains each board column in `board_columns` order (`Lines`, `API`, `Uses`, `By`, `E`, `A`, `I`, `S`, `D`, `At`, `Near`, `Unt`) and the `–` marker. |
| 2 Modules | One ranked row per assigned module. The name and file count are followed by `size.lines`, `API` as `public_definitions.count` over the module's function rows, `uses` and `used by` counts, one count of `blocking` findings per layer, and `at`, `near`, and `untested` from `headroom`. The seven metric values from `metrics` follow. The fallback bucket appears after the ranked rows under `Not in a module (N files, L lines)`, with the same type of subtree as an assigned module. |
| | Board order compares, most significant first: the layer counts in gate order, more first; the API share, public over function rows, higher first; uses plus used-by modules, more first; lines, more first; `at`, `untested`, then `near`, more first; then name ascending. Unmeasured values rank as 0. A layer with an empty `checks` list has a null `value` and displays `no check`. Missing values from sources other than check states display `not measured`. |
| | Module bodies show `uses`, `used_by`, the tree, and `findings`. File bodies show `imports`, `imported_by`, `changes_with`, functions, the class's checks from `classes.items` and `check_states`, and `findings`. Function bodies show their `findings`. Node evidence shows saved structural and measurement fields, and Details shows remaining module and file fields. |
| 3 Design | Rows uses `module_rows.rows` and `isolated`, with each member's `size` and `uses`. A component with multiple members is marked `cycle`. History coupling lists `coupling.pairs`. Clone groups uses `clone_groups`. Then one entry per assigned module in board order, with its name, count and sorted `public_definitions.names` (`none` when empty), or its not-measured status and reason. |
| 4 Checks | Layer headings and member order come from `check_groups`, including the final Not layered group when present. Folded groups include their check IDs. Check headings use `check_states` and `finding_totals`. Check bodies use `checks`, `check_findings`, and matching `unlocated_findings`. Non-passing checks show Why, Fix, and Do not after the heading, from `guidance.adapters`. Passing checks show that guidance in their bodies. |
| | Fix first lists the `top_items` from each check in the active plan layer in order. Order, Principles, and Never use `guidance.general`. |
| 5 Records | In order, Module graph edges uses `module_graph_edges`, Unresolved edges uses `unresolved_edges`, Inventory uses `inventory`, Unlocated findings uses `unlocated_findings`, Fix guidance uses `guidance`, and Classes uses `classes`. Run details displays the revision, diff base, per-check `finding_totals`, scope and base fields, active layer, unreported findings, and hotspot formula. Layer ledger uses `layers`. Clean-up plan uses `plan` for its ordered layers, check reasons, top items, worklist, and churn evidence, and `check_groups` for layer debt. |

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

## Versions

* Policy: `schema = 2`.
* Result: `schema = 3`.
* Repository map: `schema = "repo-map/3"`.
* Metric versions: `test-count/1`,
  `jscpd-clone-occurrences/1`, `python-lines/1`, `elisp-edebug/1`, `shell-xtrace/1`,
  `elisp-lint/1`, `verification/1`,
  `inventory/1`, `hygiene/1`, `module-graph/4`.

## Change evidence

The required [change](checks/change.md) measurement records `production_complexity` and `lines` as
two-element arrays ordered base then candidate, `not_compared` as uncompared checks,
`unmeasured_on_both` as readers that failed on both trees for the same complete cause (leaving those checks unmeasured and any regressions in them unchecked), and `rules` as
per-rule `{check, rule, unit, before, after, config}` entries (`config` is `"candidate"`, or `"base"`
for the second comparison of checks whose policy or configuration changed). Every selected static
reader runs on both trees with suppressions neutralized by the real tools, including clean candidate
readers, so rules improved to zero are included. There is no combined total and no list of new,
removed or moved problems. `change/findings` identifies a regressed rule, gap or unmeasured reader.
Its threshold is fixed at zero.

The comparison checks share the commit in `diff_base.commit`. A named revision wins,
followed by the fork point with the default remote branch, or local main or master
in a repository without remotes. If those references are missing pass `--diff-base REV`.
The additional comparison rules are `change/intermediate` and `fails_first/unproven_growth`.
