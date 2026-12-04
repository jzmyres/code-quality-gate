# code-quality-gate

A reusable, offline code-quality gate for repositories that want every file classified, every
reason recorded, every check declared by policy, and every metric exception explicit and ratcheted.
Its core is one standard-library Python 3.12 command plus pinned external tools; the Python test
and CRAP adapters also load the pinned coverage wheel from the tools cache. A consuming repository pins it as a git
submodule and keeps its own `quality-gate.toml` and baselines. The authoritative policy, baseline and
result contract is [`docs/SCHEMA.md`](docs/SCHEMA.md); the trust-root contract for
`check --policy-from` is [`docs/TRUST.md`](docs/TRUST.md); this README explains how to use it.

The gate is deliberately narrow. It owns the orchestration no maintained tool owns end to end:

* **inventory** - every tracked or stageable file matches exactly one class rule, with a reason;
* **obligations** - every code class is checked against the evidence its required tiers demand, with
  reasoned exemptions reported rather than hidden;
* **hygiene** - tracked ignored files require an explicit publication policy, forbidden
  paths and oversized files fail, and enumeration errors fail;
* **checks** - checks are declared in policy and run in policy order; adapters measure, the core decides;
* **one reasoned ratchet** - measured checks fail by default, and a baseline entry can accept a
  measured subject outside its threshold only with a non-empty reason and an optional expiry;
* **tools** - external tools are pinned by version, URL, archive SHA-256 and payload SHA-256,
  and fetched explicitly;
* **result** - `check --json` writes one machine-readable schema-3 result that separates execution,
  the adapter's raw outcome and policy satisfaction, and carries diagnostics, obligations and prune
  reporting; `--policy-from` adds a `trust` object and result schema 4.

Tier 1 includes test runs and per-function CRAP scores.

| Language | CRAP adapter | Coverage evidence |
| --- | --- | --- |
| Python | `python_crap` | Measured with coverage.py during the Python suite |
| Emacs Lisp | `elisp_crap` | Measured with Edebug during the ERT suite |
| Shell | `shell_crap` | Measured with Bash xtrace during the required test suite |

The archived implementation can be inspected with
`git show archive/result-reuse-2026-10-30:PATH`, or by checking out that tag.
The archived owners adapter can be inspected with
`git show archive/owners-2026-10-31:PATH`.
The agent learned memory can be restored with
`git checkout archive/learned-memory-2026-11-11 -- .agents`.

## Adopting the gate

Any repository adopts the gate by meeting the same six-part protocol; this repository's own
configuration is one instance of it, and the three examples below are the others.

**Pin.** The gate is a submodule at a commit, so the revision a consumer uses is recorded in that
consumer's own tree. The [quick start](#quick-start-in-a-consuming-repository) adds it and classifies
its path.

**Policy.** `quality-gate.toml` declares the classes and rules that classify every file, `[code]`
detection, an optional `[modules]` ownership and interface map, and one `[checks.ID]` table per
configured check naming its adapter, tier, enforcement and that
adapter's keys (for a measuring adapter, its threshold and baseline), while the baseline files hold
the reasoned exceptions and `[protect]` adds further paths the trust root guards. The shape is in
[Configuration](#configuration) and [`docs/SCHEMA.md`](docs/SCHEMA.md).

**Tools.** `tools fetch` installs the pinned tools once, and every later run is offline and verifies
each install before it is used. See [tools](#tools).

**Run.** `python3 -I qg.py check` runs inventory, hygiene, module contracts if enabled, and the
remaining configured checks in policy order,
with `--json` for one result document and `--only` for a partial run; a caller that must not trust
the candidate passes `--policy-from DIR` so the policy, baselines, tools lock and protected paths come
from a trusted directory outside the candidate. See [check](#check) and [Trust root](#trust-root).

**Result.** The run reports a decision, an exit code and, with `--json`, one machine-readable result
document. See [Exit codes](#exit-codes) and [the result contract](docs/SCHEMA.md).

**Languages.** A language plugs in through an adapter, or through the generic `command` adapter for
any tool that reports its result through an exit status. See [Configuration](#configuration).

The three consumers differ in language, in how `[code]` is detected, in their classes and checks, and
in how each one invokes the gate.

| Consumer | Language | `[code]` | Classes, then checks | How it runs the gate |
| --- | --- | --- | --- | --- |
| This repository | Python, with Emacs Lisp helpers and a Git hook | `*.py`, `*.sh`, `*.el`; shebangs `sh`, `bash`, `python*` | `python`, `entry`, `test`, `hooks`, `elisp`, `elisp-suite`, `config`, `build`, `make-toml`, `doc`, `fixture`. Checks in policy order are `module-contracts`, `secrets`, `dead-code`, `module-graph`, `module-tree`, `tree-edges`, `surface-owner`, `api-shape`, `lint`, `names`, `types`, `untyped-interior`, `clones`, `source-chars`, `comments`, `swallowed_errors`, `compat_shims`, `speculative_generality`, `domain_model`, `env_surface`, `tests`, `crap`, `shell-crap`, `shape`, `native-shape`, `variant-dispatch`, `parallel-variants`, `verification`, `elisp-tests`, `elisp-crap`, `test-cost`, and `fails-first`. | `make check` runs `python3 -I qg.py check --full`. CI runs on pushes to `main` and on manual dispatch. |
| A shell and Python agent harness | Shell and Python | `*.py`, `*.sh`; shebangs `sh`, `bash`, `python*` | `python`, `test`, `shell-tested`, `shell-sourced`, `shell-probe`, `config`, `build`, `doc`, `gate`; command checks for Ruff, ShellCheck and JSON, `clones`, `tests` (`python_tests`), `crap` (`python_crap`), `verification` | A runner gates each candidate with `--policy-from` the last landed commit |
| An Emacs Lisp editor configuration | Emacs Lisp, with shell helpers | Emacs Lisp sources and their shell helpers | `modules`, `tools`, `suites`, `startup`, `shell`, `config`, `data`, `docs`, `fixture`, `gate`; `emacs-tests`, `tooling-tests` (`elisp_tests`), `emacs-crap`, `tooling-crap` (`elisp_crap`), byte compilation, Checkdoc, `shellcheck` (`command`) | Ran beside its own older gate, recording parity first |

### Standard profile and consumer migration

Every consuming repository runs the gate's standard profile for the languages detected in its
inventory. The [profile table](docs/SCHEMA.md#standard-profile) lists the required adapters, the
languages each can measure and the standard thresholds. The gate's own policy uses those thresholds.

Policy loading fails if a required adapter lacks an enforced check selecting files of a detected
language or if a check loosens a standard threshold. The error gives the adapter, language and
file count, or the check, configured threshold and standard. A reasoned baseline can accept existing
debt. Bash requires the available shell checks, and lint is required for Python and Emacs Lisp.

With `--policy-from` the trusted policy must cover the candidate tree. The profile applies only
to the policy judging the current tree. A layer-order comparison can load a policy that predates
the profile and reports `not_measured` if its configuration or historical inputs fail to load.
When upgrading the gate pin, add an enforced `secrets` check to every consumer policy and install
the pinned Betterleaks scanner. Consumers with Python also need an enforced `dead_code` check
assigned to their production Python classes and an enforced `types` check assigned to their Python
classes. They also need an enforced [`untyped_interior` check](#untyped-data-boundaries)
selecting Python. Consumers with Python or Emacs Lisp must configure
the [naming policy](#source-names), assign enforced `names` and `api_shape` checks
to their source classes, and declare the package error root under `[api_shape]`.
The editor repository's next pin bump must satisfy these requirements and the rest of the profile.

A class-scoped check selecting zero files reports `not_applicable` and `0 files`. The JSON
result records the outcome and the summary counts it separately, as in
`check: passed with 1 not applicable`. If a required check selects zero files while its inventory
contains a language it covers, the check fails and names the classes and the detected file count.

### Upgrading consumer pins for module contracts

Land support for the module policy keys before enabling the check on this repository or in a
consumer. To enable contracts, cut over the harness's gate pin and trusted policy snapshot
together. The snapshot selected by `--policy-from` must include the check declaration, a valid
module map and any required shfmt pin. The trusted lane validates that snapshot before
considering an authorized candidate policy replacement. An enabled trusted policy with a
missing map therefore fails even if the candidate supplies one. Cut over the editor's gate pin
and local policy together. Both consumers can start with one explicit module using
`files = ["*"]` and empty `entry_points` and `allowed_dependencies` arrays.

When either consumer introduces a second module, every enabled `check` with successful inventory
and a valid map extracts the full owned-code graph. This includes three pinned shfmt invocations per
selected shell file and one Emacs batch when Lisp is selected. Trusted runs use the effective
tool lock. Measure the incremental runtime when each consumer introduces its split.

The loader requires `[modules]` whenever the policy enables the check, including for
standalone inventory and hygiene and historical `debt --revision` reads. Historical policies
that predate the opt-in still load.

#### Later slices

* Step 2 declares the gate's own five-module map and enables `module-contracts` after the trusted
  gate recognizes the policy keys.

## Requirements

* Python 3.12 or later (the command uses `tomllib` and coverage uses `sys.monitoring`).
* Git.
* Perl with its core `CPAN::Meta::YAML` and `JSON::PP` modules for this repository's workflow tests.
* Emacs 30.1 or later for the Emacs Lisp checks.
* The pinned jscpd binary in the tools cache for clone checks.
* The pinned ruff binary in the tools cache for Python lint.
* The pinned coverage 7.16.2 wheel in the tools cache for the Python adapters.

`tools fetch` downloads every pinned tool once; checks never download. The core is standard-library
Python; only the Python adapters put the pinned coverage wheel on `sys.path`. The command is intended
to run as `python3 -I qg.py`, so the consuming repository's modules cannot leak into it.

The gate's test suite requires batch Emacs and the pinned tool cache populated by `tools fetch`.
Pass `--tools-dir DIR` before the gate subcommand to use a specific cache. Tests run with disposable home directories, and
intentional skips in test sources need a reason in `tests/support_environment_skips.py`.
The real pytest integrations require pytest in the test interpreter and run by explicit selection.

```sh
PYTHONPATH=tests python3 -m unittest \
  test_pytest_mutation.PytestMutationTests \
  test_pytest_mutation.PreferredCohortTests \
  test_pytest_mutation.ExactFunctionCohortTests \
  test_pytest_mutation.OriginalReuseTests
```

The implementation lives in the `quality_gate/` package next to `qg.py`: `policy.py` loads and validates
the configuration, each check module defines its adapter descriptor alongside its parser and runner,
`adapter_core.py` supplies their shared types and registration validation, `adapters.py` assembles
the descriptors in the supported-adapter registry, `files.py` resolves the repository and runs inventory
and hygiene,
`tools.py` owns the pinned tool lock and extraction, `ratchet.py` owns baseline decisions and pruning,
`clones.py` measures jscpd clones, `python_tests.py` and `covrun.py` run tests under coverage,
`python_crap.py` joins coverage with `ast` complexity, `shell_crap.py` scores Bash trace evidence
with complexity from shfmt, `crap.py` defines the score for all three languages,
`mutation.py` mutates changed functions and refuses a change whose tests survive,
`variant_dispatch.py` refuses a
vocabulary listed in two places and a format guessed by trial, `parallel_variants.py` finds
families of functions that differ only in literals using language readers such as
`elisp/qg-elisp-shape.el`, `elisp_tests.py` and
`elisp/qg-elisp-child.el` run an ERT suite with Edebug coverage, `elisp_crap.py` and
`elisp/qg-elisp-complexity.el` join that coverage with the Emacs Lisp default or policy decision rules,
`elisp_lint.py` and `elisp/qg-elisp-lint.el` run byte compilation and checkdoc,
`verification.py` measures test counts and source exclusions,
`source_chars.py` rejects invisible control characters in selected source,
`coverage_tool.py` loads and combines the pinned wheel's data,
`runner.py` is the one bounded subprocess runner, `checks.py` runs every adapter and assembles the
result, `gate_result.py` computes identity, obligations and the decision, `trust.py` owns
`--policy-from` protected inputs, effective inputs and run identity, and `cli.py` holds the
argument parser and dispatch. `qg.py` is only the entry point.

Define a new check's `ADAPTER` in its own module and add it to the tuple in `adapters.py`.

An adapter is a descriptor, not a branch in the core. It declares its name, configuration keys and
parser, run function, location coverage, number display, subject noun, failure wording,
direction rule, extra baseline keys ("extra trusted inputs"), baseline handling, budget and whether it
runs a test suite (`runs_suite`). The parser declares each
configured check's evidence; a check produces tests exactly when that evidence includes `tests`.
The registry is the only list of supported adapters. A test adapter reports how many tests ran and
were skipped, and its outcome. A metric adapter returns findings. Verification's
test prerequisite is every earlier check with `tests` evidence: `python_tests`, `elisp_tests`,
and `command` checks with `tests_pattern`; a policy lists every `python_crap` check before its
`verification` check, and checks run in policy order.

The parent process decodes JSON evidence documents and tool results through one strict loader before
validating their adapter-specific shape. Duplicate object names at any depth are invalid, even when
their values agree; the diagnostic names the duplicated name with a bounded excerpt. `NaN`, `Infinity`
and `-Infinity` are invalid JSON too. Each reader reports these through its existing invalid-JSON path,
so a later object member cannot erase an earlier failure or measurement.

The descriptor's `subject_noun` labels subjects in failure messages: `"clone"` gives
`clone X` for an existing baseline entry and `new clone X` for a new subject. The default
empty noun prints the bare subject. Its `failure_wording` defaults to `"metric"` for
`value X exceeds threshold Y` (or minimum-bound wording). The `"occurrences"` form used
by clones prints `occurs X time(s), exceeding threshold Y`. These choices come from
the descriptor, including when it is registered under another name.

An adapter's baseline entries and findings use the same direction for each subject. A descriptor can
declare `entry_direction(subject, configured)` to choose it; otherwise its `default_direction` applies,
or the policy's configured `direction` when no descriptor default is set. This subject rule is the
only source of direction for loading, merging, evaluation and pruning. For example, verification's
rule identifies executed-test subjects as minimum floors before findings exist, so the trusted
baseline merge can preserve them even under a maximum default.

## Quick start in a consuming repository

Add the gate as a submodule at `code-quality-gate/`, fetch the pinned tools once, write the configuration,
and run the gate:

    git submodule add https://github.com/jzmyres/code-quality-gate.git code-quality-gate
    python3 -I code-quality-gate/qg.py tools fetch
    $EDITOR quality-gate.toml
    python3 -I code-quality-gate/qg.py check

A submodule is a gitlink: it is never opened, read for a shebang, or sized, so it needs exactly one
class rule and may live in a class with `code = false`. The quick-start configuration therefore also
classifies the submodule path and `.gitmodules`:

    [classes.gate]
    code = false
    description = "The pinned code-quality-gate submodule"

    [[rule]]
    pattern = "code-quality-gate"
    class = "gate"
    reason = "the gate is pinned as a submodule"

    [[rule]]
    pattern = ".gitmodules"
    class = "config"
    reason = "submodule declarations"

`--policy-from DIR` compares protected files by SHA-256 against the extracted
trusted directory. A submodule pin is not a file in that directory, so the
caller checks it. Run the gate from a trusted copy outside the candidate, as
described below.

`check` never downloads a tool. If a configured check needs a pinned tool and it is missing, the check's
outcome is `unsupported` and the message names `python3 -I code-quality-gate/qg.py tools fetch`.

## Commands

All commands accept the repository selector before the command:

    python3 -I qg.py [--repo DIR] COMMAND

`DIR` defaults to the current directory and must be the top level of a git work tree. Configuration is
`DIR/quality-gate.toml`. Staged entries come from `git ls-files -s -z` and untracked names from
`git ls-files --others --exclude-standard -z`; the two record types are parsed separately, so tracked
and stageable untracked files are checked, ignored files are not, and an untracked name shaped like a
staged record cannot become a gitlink. Tracked entries deleted from the working tree
(`git ls-files --deleted -z`) are excluded: a deletion is not inspected, sized or classified, and a
rule that then matches no file still fails as stale. A tracked path whose worktree entry was replaced
by something else (for example a directory) is not deleted and keeps its usual handling. Only staged
records carry a git mode; mode `160000` identifies a gitlink, which matches exactly one rule like any
other enumerated path but is never opened or measured as a file. Every other entry is inspected with
`lstat`. FIFOs, sockets and devices are rejected with a message. Code detection by shebang
reads at most 4096 bytes and is limited to regular files. For language dispatch, a symlink
selected by its inventory class can still use the Python shebang of its regular target.

### Process memory limit

At startup, each `qg.py` command lowers its soft and hard `RLIMIT_DATA` limits before it starts
any child process. The gate and all its descendants share the same per-process cap on private
writable memory. Runtimes can still reserve address space without making it writable.

The gate reads `MemAvailable` from `/proc/meminfo` and walks its cgroup v2 path up to the cgroup
root. It takes the smaller of `MemAvailable` and the tightest readable `memory.max` minus
`memory.current`, skipping unlimited cgroups and unreadable memory files. It divides that budget
by the worker count from CPU affinity and cgroup CPU quotas, rounding down. The gate keeps a
smaller inherited limit, including in a nested run. If `/proc/meminfo` is unreadable or lacks
`MemAvailable`, the command stops with an error naming the file and the expected field.

The command reports the cap once on stderr as
`memory: <N> MiB per process (<A> MiB available / <W> workers)` or
`memory: kept inherited limit of <N> MiB per process`.

### inventory

    python3 -I qg.py inventory
    python3 -I qg.py --repo /path/to/repo inventory
    python3 -I qg.py inventory --list python
    python3 -I /path/to/trusted-gate/qg.py --repo /path/to/repo inventory --list python --policy-from /path/to/trusted-copy
    python3 -I /path/to/trusted-gate/qg.py --repo /path/to/repo inventory --policy-from /path/to/trusted-copy --allow-protected quality-gate.toml

The first form prints a summary such as `inventory: 42 files match 7 rules`. `--list CLASS` prints the
files of one class, one per line, and prints nothing for a known but empty class. It exits 2 for an
unknown class, so a Makefile can use it as the single source of file lists:

    python_files=$(python3 -I qg.py inventory --list python)

`--policy-from DIR` classifies the working tree using the effective policy from an absolute path to
a trusted directory outside the candidate, with the same protected-input validation as `check`. An
unapproved change to any protected path, the policy included, blocks inventory before it prints a
summary or file list. It uses the same blocked report as `check`, naming the path and the trusted and
candidate file hashes. To use a reviewed replacement, pass `--allow-protected PATH`; repeat the option for
multiple paths. The option requires `--policy-from`. Run the gate from a trusted copy outside the
candidate, as described under [Trust root](#trust-root).

Inventory fails (exit 1) and prints every violation when a file matches no rule, a file matches more
than one rule, a rule matches no file, a rule has an empty reason, a rule names a class that does not
exist, or a code file (by pattern or shebang) is placed in a class whose `code` is not true.

Inventory also fails when a code class lists no check or lists an id with no `[checks.ID]` table.
Whether a class has the evidence a required tier demands is reported by `check` as obligations, so
`inventory` alone does not decide assurance. A code file is detected by fnmatch against
`[code].patterns` or by a recognized shebang interpreter matching `[code].shebangs` after
removing any `env` launcher and options, taking the interpreter basename, and stripping its version.

Set the optional top-level `module_dirs` field in `quality-gate.toml` to enforce where code lives.
For example, add this before the first TOML table.

```toml
module_dirs = ["src", "tools/scripts"]
```

Each entry must be a unique, literal repository-relative subdirectory path with slash-separated
components and no leading or trailing slash, `.`, or `..` components. Inventory reports every code
file outside the declared directories, including stageable code, and every declaration with no
tracked or staged file under it. A tracked non-code file counts toward using a declaration, and
non-code files can live anywhere. Omit `module_dirs` to disable placement enforcement. An empty
list disallows all code files.

### hygiene

    python3 -I qg.py hygiene

Hygiene fails (exit 1) for tracked ignored files outside declared publication trees, paths
matching a configured forbidden pattern, files larger than `[hygiene].max_bytes` (default
`10485760`), and FIFO, socket or device paths. Enumeration and size measurement errors also
fail. Git supplies the tracked ignored paths. Sizes use `lstat`, including each symlink's own metadata.
See the [publication and forbidden-path policy](docs/SCHEMA.md#hygiene-path-policy).

### Clone checks

    python3 -I qg.py check
    python3 -I qg.py check --prune clones

`check` runs every configured check, including those whose adapter is `clones`. Each clone check takes
the files of the classes that list it from the inventory, runs jscpd with its JSON and SARIF reporters
in a temporary directory, groups the SARIF clone fingerprints into subjects, and sends every fingerprint
occurrence count through the generic ratchet. The adapter owns the detection configuration with
filename format mappings from inventory, the configured `--min-tokens`, `--min-lines 5`, `--max-size` at the hygiene limit, an ignore
pattern that matches nothing, `--no-gitignore` and a format list based on the languages recorded by
inventory when they are all known. Inline jscpd ignore directives are refused: the check reads every selected file with
the bounded regular-file reader and fails on any line containing either directive, naming the first file,
line and directive and the total count. A clone is accepted only through a baseline entry with a reason.
The JSON report's `statistics.total.sources` normally equals the number of selected files. On a
count deficit, a second scan tokenizes every selected path without a minimum and proves that the
missing count consists only of files below the configured token or line limit. An unproved deficit
is `unsupported`. The SARIF report must contain exactly one run
produced by jscpd with a `results` list; absent, malformed or foreign evidence is `unsupported`
(`no completed jscpd run`), never zero clones. A clone fingerprint is a subject; its value is how many reported clones have that
fingerprint; the threshold is `0`, so any occurrence needs a baseline entry.

A clone baseline entry is bound to its measured scope through its `files` metadata. An entry without `files`
cannot be scoped and is resolved by the completed scan. If either jscpd scan times out or terminates
by signal, the raw outcome is `fail` with that scan's execution and diagnostics. The raw outcome is
`unsupported` for unavailable or invalid evidence such as a missing report or a source-count mismatch.

`check --prune clones` lowers each surviving bound in the `clones` check to the measured occurrence count
and drops resolved entries. It never adds an entry and never raises a bound, and it refuses (exit 1,
writing nothing) while that
check fails. Add a new exception by hand, with a reason. A baseline whose entries all resolve keeps
its header and no entries, and prune prints that the baseline is now empty, so the check's `baseline`
key and file can then be deleted by hand.

### Environment access

Use `env_surface` to enforce a policy for environment reads and writes. Give
each allowed name or prefix an owner, such as
`allow = [{ name = "HOME", owner = "POSIX" }]`, and list the check in the
classes it should scan. A computed access has no statically resolved name and is blocked by
default. `allow_computed_python = true` permits inventorying unnamed Python environment
mappings and writes while still blocking unresolved keyed reads and enforcing the allowlist
for known names. The gate's own policy uses this setting for process environment handling.
The Python AST and Emacs Lisp reader handle `.py`, Python shebang scripts, and
`.el` files. The shell driver uses the shared pinned shfmt JSON parser.
Reader errors and selected files without a driver fail with the file path in
the report. A shfmt schema mismatch also names the mismatched field.

The Python reader follows direct local aliases such as `env = os.environ`.
A wildcard import from `os` produces a computed finding at the import line.

The Emacs Lisp reader reports `getenv` reads, `setenv` writes, and one
write per binding in `with-environment-variables`. It reports writes to
`process-environment` through `add-to-list`, `push`, `setq`, and `let` or
`let*` bindings. Other references to `process-environment` are reads. A
literal `NAME=value` supplies the name. A reference to `initial-environment`
produces a computed read of the entire environment.

The shell driver records writes from `export`, `declare -x`, `typeset -x`,
assignments before a command, and `env NAME=value` operands. It treats a named
parameter expansion as an environment read when no measured shell file assigns
that name and the name is absent from Bash's
[Shell Variables table](https://www.gnu.org/software/bash/manual/html_node/Shell-Variables.html).
`printenv NAME` explicitly reads that name. Bare `env` and `printenv` are
computed reads of the whole environment. `eval`, computed `declare` operands,
and `printf -v` assignments are outside the parser's scope.

This command prints the inventory for a policy that declares the check.

```sh
python3 -I qg.py check --only env_surface --json
```

The `measurement.findings` array includes allowed accesses. See the
[policy schema](docs/SCHEMA.md#environment-access-policy) for the full table.

### External surface ownership

Assign `surface_owner` to the code classes you want it to scan. The check
belongs to the architecture layer and groups literal external surfaces by
role and spelling across Python and Emacs Lisp production files.

| Role | What the check reads |
| --- | --- |
| Command | The program in a literal process launch, such as the first element of a `subprocess.run` argument list or the program passed to `call-process`. |
| State path | The literal file or directory name used for a file operation. For a path joined from several segments, the check records the last literal segment. |
| Data format | A string value for `schema` or `version` in a Python dict or Emacs Lisp alist literal. |

When two or more production modules use the same role and literal, the check
reports one finding naming the role, the literal, and every source `path:line`.
Put the external operation in one module and call it from the others. Test
files and strings used only as messages do not count as owners. Shell reports
`bash: surface owner not measured` because commands are part of shell syntax.
The check accepts a reasoned baseline for existing findings.
[Policy and finding format](docs/SCHEMA.md#external-surface-ownership-policy)

The gate's run-state module owns the layout and JSON exchange for
`files.json`, `request.json`, `result.json` and `test-files.json`. Batch
children receive their file paths as arguments.
[Run-state implementation](quality_gate/run_state.py)

### Secrets

Every consumer policy requires an enforced `secrets` check. A minimal declaration is

```toml
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "enforced"
```

When included in a gate run, the check scans the working-tree contents of
tracked and stageable files with pinned Betterleaks 1.10.1. It scans offline
with credential validation disabled. A missing or modified installation makes
the check unsupported.

Betterleaks prints redacted findings to stderr with the repository-relative
path, line, and rule. Gate checks print paths, so a credential in a filename
is visible.

In a trusted policy, use `sha256_provenance` when the public value is the
SHA-256 digest of a whole payload. The gate recomputes the digest from the
payload bytes and verifies that the entire reported value matches. Use
`digest_fields` when a named writer owns a field that holds a public digest.
The gate verifies the field location and the whole digest's format.
Only `digest_fields` declarations from the trusted directory take effect.
Whole-value `sha256_provenance` declarations also take effect from an
authorized replacement policy.

```toml
[[checks.secrets.digest_fields]]
paths = ["reports/*.json"]
pointer = ["content_sha256"]
algorithm = "sha256"
writer = "report publisher"
reason = "The report publisher hashes the public input bytes."
```

See the [SHA-256 provenance policy](docs/SCHEMA.md#sha-256-provenance-policy)
for supported formats and proof requirements.

To recover a removed project-specific prover from the archive tag, for example
the published vocabulary prover, run
`git show archive/public-provers-2026-11-29:quality_gate/public_vocab.py`.

### Source language registry

[The language registry](quality_gate/languages.py) defines how checks resolve comments,
shell environment access, swallowed errors, names, module edges, CRAP, and native suite discovery,
selection, and result translation.
[The adapter composition](quality_gate/adapters.py) owns the immutable driver table for Python (`python`),
Emacs Lisp (`lisp`), shell (`bash`), Makefiles (`make`), TOML (`toml`), and YAML (`yaml`).
The Makefile, TOML, and YAML records supply only comments. A check that requests an unavailable
measurement reports the language and measurement as unmeasured.

To add a language, bind one record in the language registry. Put its measurement
functions in a language-owned module and declare that module in the gate's module
map. Add any new suffixes or interpreter names to inventory's classification
tables in `quality_gate/files.py`. Use `None` for unavailable measurements. Check modules
receive the drivers through their run context.

### Source names

The gate's Python Ruff configuration enables pep8-naming (`N`). Its exact
additional Ruff exceptions preserve the callback spellings required by
`ast.NodeVisitor` and `unittest`.

The `names` adapter uses Python's AST and the Emacs Lisp batch reader to
measure source bindings. Put the exact, case-sensitive spellings in the shared
`[names].banned` list and set `[names].min_length` to a positive integer.
Comprehension and loop index bindings and the discard name `_` are exempt.
Leading and trailing underscores do not count toward length or hide a banned name.

An Emacs Lisp global definition uses its file's stem and a dash, such as
`sample-update` in `sample.el`. Use two dashes for a private definition, such
as `sample--update`. A leading dash or underscore, a double dash, and a
`private` or `internal` component at either end of the name after the file
prefix are markers of private intent. For example, `sample-internal-update`
must use the `sample--` prefix.

The interface-layer check fails on any finding, and has no baseline. Findings
give the path, line, name, and rule. Selected shell paths report
`bash: names not measured`. See the [policy schema](docs/SCHEMA.md#names-policy).

### Source comments

Use the `comments` check to reject comments in all files of the classes that
list it. Inventory records the language once for the comments, module graph,
and clone adapters. A configured shebang match for a recognized interpreter
takes precedence over the suffix. The shell family includes `sh`, `bash`,
`rbash`, `dash`, `ksh`, `mksh`, and `posh`, and the shell suffixes are
`.sh` and `.bash`. Python's tokenizer reads Python files, and batch Emacs
reads Emacs Lisp files. The shared `quality_gate/shell_syntax.py` module
sends source bytes to the pinned shfmt from the gate's tools directory
and validates the caller's JSON fields within the remaining check deadline.
The comments registry recognizes `Makefile`, `GNUmakefile`, `.mk`, `.toml`, `.yml`, and `.yaml`
when inventory supplies no language. In Makefiles it counts Make comments
outside recipes and shell comments in recipes. In TOML it counts hashes outside
basic, literal, and multiline strings. In YAML it counts full-line and trailing
comments and treats hashes in quoted scalars, block scalars, and unbroken plain
scalars such as URL fragments as content. The gate's own workflow is selected
through its `build` class.
Parser errors, timeouts, and missing drivers fail the check and name the file.
The failure reason lists findings and file errors in path and line order, with
file errors at line 0.

The check matches each exception against the whole physical line. `NAME.el`
must be the file's own base name, and `SUMMARY` is the library summary.

| Language | Position | Exact form | Authority |
| --- | --- | --- | --- |
| Python | Line 1 | `#!` followed by an interpreter path and optional arguments | Kernel shebang |
| Shell | Line 1 | `#!` followed by an absolute interpreter path and optional arguments | Kernel shebang |
| Emacs Lisp | Line 1 | Shebang naming `emacs` directly or as the first argument to `env` | Kernel shebang |
| Emacs Lisp | Line 1, or line 2 after an allowed shebang | `;;; NAME.el --- SUMMARY  -*- lexical-binding: t; -*-` | Emacs library header and file-local cookie |
| Emacs Lisp | Header block | `;;; Commentary:` | `lm-commentary-start` |
| Emacs Lisp | After Commentary | `;;; Code:` | `lm-code-start` and checkdoc |
| Emacs Lisp | Last non-blank line | `;;; NAME.el ends here` | `checkdoc-file-comments-engine` |

Use a docstring for usage and the README or commit message for rationale and
history. See the [policy schema](docs/SCHEMA.md#source-comments-policy) for the
check configuration and result.

### Swallowed errors

Add the `swallowed_errors` check to the classes whose source it should measure.
The check allows zero findings and reports the path, line, language, and construct.
It uses the inventory language and the same registry as source comments.

| Language | Finding |
| --- | --- |
| Python | A bare `except` or one that catches `Exception` or `BaseException` with a body containing only `pass`, `continue`, or `...` |
| Shell | An OR list ending in the fallback command `true` or `:` |
| Emacs Lisp | `ignore-errors`, `ignore-error`, or a `condition-case` handler for `error` or `t` with an empty body or a body of `nil` |

A parse error or an unavailable driver fails the check and names the file.
For a deliberate file exception, give the exact repository-relative path a
reasoned rule in a class that omits the check. Source comments and directives
have no effect on findings. An optional reasoned baseline can cover existing
occurrences up to their stored counts. See the [policy schema](docs/SCHEMA.md#swallowed-errors-policy).

### Compatibility shims

Add the `compat_shims` check to the classes whose source it should measure.
The check allows zero findings and reports the path, line, alias, and target.
It uses the inventory language and the shared language registry.

| Language | Finding |
| --- | --- |
| Python | A module-level `type NAME = OTHER` with a bare or dotted target, a module-level name assigned from a name bound to a function or class in a measured file, or a renamed `from` import of such a definition with its new name in `__all__` |
| Emacs Lisp | `defalias`, `defvaralias`, `define-obsolete-function-alias`, `define-obsolete-variable-alias`, `make-obsolete`, or `make-obsolete-variable` targeting a symbol defined in a measured file |
| Shell | A function whose entire body is one command calling another measured function with only `"$@"` |

For Python `type` statements, unions, subscripted generics, and literals build
types and pass. For constructs that resolve a target, resolved external symbols
pass and unresolved targets report `not measured` and fail the check. Parse
failures and missing drivers also fail and name the file.
For an intentional public name, give its exact repository-relative path a
reasoned rule in a class that omits the check. Inline comments have no effect.
A reasoned baseline can cover existing occurrences up to their stored counts.
See the [policy schema](docs/SCHEMA.md#compatibility-shims-policy).

### Speculative generality

Add `speculative_generality` to the classes whose source it should measure.
The check allows zero findings and reports the path, line, definition,
and kind. A parameter finding also names the parameter.

| Kind | Finding |
| --- | --- |
| `constant_argument` | Every resolved Python or Emacs Lisp call explicitly passes the same literal for a parameter |
| `unused_default` | Every resolved call omits an optional or keyword parameter with a default |
| `unchanged_defcustom` | No measured Emacs Lisp source or listed settings file gives a `defcustom` a value different from its default |
| `single_entry_dispatch` | A Python dict or Emacs Lisp alist or plist literal used for lookup has one entry |
| `single_implementation` | A measured Python Protocol, ABC, or base class or an Emacs Lisp generic or base class has one measured implementation or subclass |

Argument measurements need a resolved call. A function referenced as a value is
exempt from `constant_argument` and `unused_default` in Python and Emacs Lisp,
even when other callers invoke it directly. In Emacs Lisp this includes `#'name`,
`'name`, and other symbol occurrences outside the function's own definition,
such as names in quoted data or a `pcase` pattern. Direct-call-only functions
are measured as usual. Unpacked Python calls and computed Emacs Lisp calls
mark affected definitions as `not_measured`.
Bash has its own `bash: speculative generality not measured` record.
Use `public_entry_points` for externally callable definitions and
`settings_files` for additional Emacs Lisp settings. Reader failures fail
the check. See the [policy schema](docs/SCHEMA.md#speculative-generality-policy).

### Missing domain types

Add the advisory `domain_model` check to the classes whose source it should measure.

| Kind | Finding |
| --- | --- |
| `data_clump` | At least three Python or Emacs Lisp functions declare the same complete set of at least three parameter names, regardless of order. One finding lists every matching function and its location. |
| `primitive_heavy_signature` | A Python function declares at least four parameters, each annotated as `str`, `int`, `float`, or `bool`, or left unannotated. |

Emacs Lisp contributes parameter names to the data-clump measurement.
Bash files are listed as `bash: domain model not measured`. The check reports
counts for both kinds and contributes each finding to advisory debt in the
`shape` layer. See the [policy schema](docs/SCHEMA.md#domain-model-policy).

### Module graph

The `module_graph` adapter measures Python, Emacs Lisp, and shell files in the named inventory
classes, using the inventory's language classification.
Python imports anywhere in a file count, including function bodies and `TYPE_CHECKING` blocks.
The extractor also resolves direct calls bound to `importlib.import_module`, including
aliases imported from `importlib` and aliases for the `importlib` module itself.
Relative names can use `__package__` or a literal package name. A computed module name
or unresolved loader binding produces a `dynamic import not measured` diagnostic
with its file and line and fails module contracts.
Files with a Python shebang are read as Python even when their names end in `.el`.

For a project with packages under `src/`, add `python_import_roots = ["src"]` at the top level of
`quality-gate.toml`. The default is `["."]` for packages at the repository root. A mixed layout can
list both directories. Module graph reports, module contracts, and Python
mutation test association share this setting. See the [policy schema](docs/SCHEMA.md#python-import-roots).

Python recognizes two forms for `path-load` edges.

- `import runpy` followed by `runpy.run_path(...)`, with a string literal path passed
  as the first positional argument or as `path_name=`.
- `import importlib.util` followed by `importlib.util.spec_from_file_location(...)`,
  with a string literal path passed as the second positional argument or as `location=`.

The exact import must appear directly in the module body before the call's enclosing
top-level statement. The whole file must have a single binding for the loader's head
name. A star import or a repository module or package that provides the head name also
makes the loader unresolved. Arguments must match the loader's signature and use no
unpacking. Relative paths are resolved from the calling Python file's directory and
can identify a measured module in any language.

Every other name or attribute reference ending in `run_path` or
`spec_from_file_location` produces one unresolved diagnostic in `outside_extractor`,
with the file, the line where the loader is spelled, and the reason. Each
`from ... import` of either name also produces one diagnostic at the import statement,
with or without an alias. References in variable, parameter, and return annotations,
type aliases, and type parameter bounds and defaults are always unresolved. When
code assigns or destructures a loader into an alias, the diagnostic points to the
original loader spelling. Later references using only the alias and dynamic namespace
writes are outside the static analysis.

The graph parses files classified as shell by the inventory using the shared shfmt reader.
A literal path argument to `source` or `.` gives a `source` edge. A literal command name containing `/`
or a literal script argument to `bash` or `sh` gives an `execute` edge.
Relative paths resolve from the calling script's directory and can identify a measured
module in any language.

For `source` and `.`, the extractor reconciles the shfmt word parts with the original
bytes. It accepts static concatenations of literal and quoted parts, including quoted spaces.
A continuation in the command head is accepted when shell quoting removes it. Operand
continuations, unproved escapes and expansions are reported as unresolved. An operand that
decodes to a word beginning with `-` or `+` is treated as an option.

Direct execution and interpreter script arguments retain the single unquoted literal rule.
They accept the character class `[A-Za-z0-9._/+-]+`, with option handling for interpreter
arguments. Source and execution both accept the exact script-directory prefixes
`"$(dirname "$0")"` and `"${BASH_SOURCE%/*}"` when followed by a slash and an unquoted
suffix in the same character class. The pinned shfmt prints the JSON tree and formats the
original source. Those outputs must match byte for byte. Shell syntax, parser protocol, and
reproduction failures are check errors.

The batch Emacs reader uses load-time coding and line-ending detection and applies file-local
`read-symbol-shorthands`. It reads the file without evaluating its forms. Dependency calls
`require`, `load`, and `load-file` resolve at the top level and directly inside a top-level
`eval-when-compile`. In the bodies of `defun`, `defmacro`, `lambda`, and `with-eval-after-load`,
`require` calls produce `deferred-require` edges using the same lookup rules. This includes
nested evaluation positions the walker visits, such as `let` bindings, `cond` branches, and
active quasiquote unquotes. The feature operand of `with-eval-after-load` only controls when the
body runs. In these deferred positions, `provide` and loads outside the file-relative form
below are reported as unresolved. Locations use the position of the head symbol. The walker
reports recognized calls in other visited evaluation positions as unresolved and skips ordinary
quoted data, binding names, and opaque forms.

With an omitted or nil filename, `require` matches a quoted, interned feature against
the unique measured provider file. Providers are literal `provide` declarations at top
level or directly inside a top-level `progn`. They may include literal nil or a quoted list
of subfeatures. The optional `require` NOERROR argument leaves lookup unchanged.
An explicit filename uses nonempty slash components made of ASCII letters, digits, `.`,
`_`, `+`, and `-`, excluding `.` and `..` components. The extractor checks that exact
repository-relative filename and its `.el` variant against measured paths.

`load` looks up a literal path from the repository root and checks the exact name and
its `.el` variant. Literal NOSUFFIX disables appending, and literal MUST-SUFFIX requires
an `.el` candidate. `load-file` uses the exact name relative to the caller's directory.
Both normalize slash components lexically and refuse paths that escape the repository,
need runtime or platform-specific expansion, or contain control characters. These calls
produce `path-load` edges and can reach measured files in any of the supported languages.
Both also accept `(expand-file-name "filename" BASE)` when a top-level definition in
the same file or a directly required file derives `BASE` from the defining file's directory.
The schema documents the supported initializers. The same lookup inside a deferred body produces a
`deferred-path-load` edge.
Missing or ambiguous targets and unsupported arguments produce one located unresolved row
per occurrence.

Reader labels, malformed forms, and file preparation errors can cause Emacs to refuse a
whole file. One located refusal replaces its outgoing evidence and provider declarations.
Incoming literal path loads can still resolve to that file. Launch, protocol, extraction,
and Python syntax failures are hard errors.

The graph reports one finding per strongly connected component with at least two modules
and shows a shortest cycle with its edge locations. Deferred dependencies count in all graph
checks, including cycle detection. A shell library sourced with `source` or `.`, or a Lisp
library read by `require`, `load` or `load-file`, forms a cycle when it calls a function
defined only in the file that directly loads it. The graph uses static named calls and
definitions in the measured files. It shows the call and definition as `path:line` and
chooses a cycle that shows that pair. A function defined in the library or another measured
file does not create this edge. Python has no sourcer-call edge.

The graph also reports dependencies between distinct test
suites. Suite patterns match repository-relative paths, so suites can share support modules
outside those patterns. The gate's own policy declares `tests/test_*.py` and
`tests/elisp/*-tests.el` as suites.

Rule 3 reports each dependency from a non-program module to a policy-declared program.
Each finding names both modules and gives the source file and line of the edge.
The optional `programs` list uses the same repository-relative path matching as `suites`.
Only matching modules are programs. Test files are exempt as sources for this rule.

For a repository with `python`, `test`, and `elisp` inventory classes, add this check and list
`module-graph` in those classes' `checks` arrays.

```toml
[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["python", "test", "elisp"]
suites = ["tests/test_*.py"]
programs = ["tools/*.py"]
```

Run the configured check with

```sh
python3 -I qg.py check --only module-graph
```

The check allows zero findings. Use the optional `baseline` to accept existing findings by subject.
The JSON result includes all sorted edge occurrences with kind
(`import`, `path-load`, `deferred-path-load`, `require`, `deferred-require`, `source`,
`execute`, or `sourcer-call`)
and fan-in and fan-out counts of distinct neighboring files. A `sourcer-call` edge records
the definition in `target_line`. Legacy findings use one representative per source,
target, and line. Located unresolved rows are advisory.

Subprocess dependency discovery is tracked in `GATE-MODULE-GRAPH-SUBPROCESS`.

### Module tree

Add a `module_tree` check to measure the full inventory of Python, Emacs Lisp, and Bash files.
It measures that inventory whenever selected, including on targeted runs and when no
inventory class lists the check.

```toml
[checks.module-tree]
adapter = "module_tree"
tier = 1
enforcement = "enforced"
# baseline = "module-tree-baseline.toml"
```

Run it with `python3 -I qg.py check --only module-tree --json`. Its fixed maximum threshold
is zero. The report contains a directory tree, dependency occurrences and fan counts, and
directory rollups with advisory cycles. Each file edge on a cycle, including a self-loop,
has one finding per source, target, and kind. All occurrences of that edge contribute
locations. Use the optional baseline to accept existing cyclic edges by subject.

A complete extraction resolves absent baseline subjects. With an Emacs reader refusal,
observed cycles still enforce the baseline and absent subjects remain unmeasured in the
result and worklist. Prune retains unmeasured entries. Module contracts enforce interface
and capability rules on the same dependency kinds. They measure resolved owners, while
the configured graph measures its selected inventory classes. The graph, tree, and contracts
reuse completed extraction when their language partitions and
Python roots match. A configured check other than graph or tree ends that reuse segment,
so later graph consumers reread inventoried paths.

See the [module tree schema](docs/SCHEMA.md#module-tree-policy) and
[baseline format](docs/SCHEMA.md#module-tree-baselines).

### Folder interfaces

The `tree_edges` adapter applies the module graph's resolved Python, Emacs Lisp, and Bash
edges to the folder tree. Each folder is a module. A folder exposes its Python `__init__.py`
and any source file named after the folder, such as `tools/tools.el` or `scripts/scripts.sh`.
Declared `[modules.*].entry_points` replace the convention in their containing folders.
A module whose name is the repository-relative folder path can also declare entry points
deeper in that subtree or close its interface with an empty list. Each intervening folder
still controls entry across its boundary.

An edge can reach files in its own folder. An edge that enters another subtree must target
an entry point at each boundary it crosses. For example, `a/x.py` can import `b/__init__.py`,
while importing `b/internal/z.py` directly bypasses `b`'s interface. An edge from a child
into an ancestor folder must likewise target that folder's interface. Test files may reach
internals. All edges, including edges from tests and edges through public interfaces,
participate in folder cycle detection at every depth.

```toml
[checks.tree-edges]
adapter = "tree_edges"
tier = 1
enforcement = "enforced"
# baseline = "quality-gate-tree-edges.toml"
```

`python3 -I qg.py check --only tree-edges --json` measures the full supported inventory.
The check reuses completed dependency extraction when its inputs match an earlier graph check.
`subtree-internal` and `ancestor-internal` findings identify source lines, the target, and
the first bypassed interface. A `folder-cycle` finding identifies the cyclic folders and
shows the source lines, targets, and destination interfaces of the edges in the cycle
component. Use a baseline to accept existing findings by subject. See the
[folder interface policy and messages](docs/SCHEMA.md#folder-interface-policy).

### Source-character checks

    [checks.source-chars]
    adapter = "source_chars"
    tier = 1
    enforcement = "enforced"
    scope = "all"                       # all | changed
    base = "HEAD^"                      # used when scope = "changed"
    include_untracked = true            # used when scope = "changed"
    allow = ["tab", "lf", "crlf", "form-feed-at-line-start"]
    deny = ["nul", "bare-cr", "esc", "del", "c1", "bidi"]
    baseline = "quality-gate-source-chars.toml"  # optional; must name an existing file

`source-chars` reads the files of every class that lists it and scans their actual characters. Only a
regular file is read: a tracked symlink, FIFO, socket or device is reported as `PATH:not-scanned` and is
never followed and never read, and that subject gates like any other.
The table is fixed: TAB, LF, and CR only as part of CRLF are allowed; a form feed is allowed only at
the start of a line as an Emacs page separator. NUL and the other C0 controls, bare CR, ESC, DEL,
C1 controls (`U+0080`–`U+009F`), and bidi controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) are
rejected. The two-character escape `\r` is text, not a CR byte, and is not flagged. `allow` and `deny`
name the standard table and may be omitted; any other values are a configuration error, so the table
cannot be tuned to one case. `scope = "all"` is the default and scans the whole selected tree; the
scan is cheap enough for every run. `scope = "changed"` limits it to files changed from `base` and,
when enabled, untracked files. An invalid base is a check error, never a pass.

Each finding has a `subject` of `PATH:U+XXXX`, a `value` equal to the number of occurrences, a
`location` of `PATH:LINE:COLUMN` for the first occurrence, and a `measurement` containing that same
path, line, column and code point plus every occurrence. A `PATH:not-scanned` finding has the path as
its `location` and no line, and its `measurement` holds only that path. The threshold is `0`, so a new
subject needs a baseline entry with a reason:

    check = "source-chars"
    metric_version = "source-chars/1"

    [[entry]]
    subject = "tests/fixtures/page-break.el:U+000C"
    bound = 2
    reason = "Emacs page separators in a fixture, not control data"

A file that does not decode as UTF-8 is a finding, never a pass. It uses the subject
`PATH:decode`, reports the first invalid byte offset and its line and column, and can be baselined
like any other subject. Do not baseline a bare CR that changes line-ending behaviour: replace it
with an explicit escape or remove it.

### Python tests

    [checks.tests]
    adapter = "python_tests"
    tier = 1
    enforcement = "enforced"
    run = ["{python}", "code-quality-gate/quality_gate/test_shards.py", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"
    skipped_pattern = "skipped=(\\d+)"  # optional; one capture group
    budget_seconds = 900                  # optional; this is the default

The `run` value above uses the shared unittest runner from a gate submodule at
`code-quality-gate/`. Pass `-s DIR` (`--start-directory DIR`) to select the discovery directory
and optionally `-p GLOB` (`--pattern GLOB`) to change unittest's default `test*.py` pattern.
For a standalone run, pass `-j N` (`--workers N`) with a positive worker limit. Use `-j 1` to run
in-process. The gate adapter supplies `--workers` and `--result-report` for the command above.
The gate sets the worker limit to the smaller of the process's CPU affinity size and its effective
cgroup v2 CPU quota, with a minimum of one worker. It walks from the process's cgroup through
the cgroup root, taking the smallest rounded-up `quota / period` from each `cpu.max`.
A missing `cpu.max` or a quota of
`max` sets no limit at that level. With no finite quota or no cgroup v2 entry, the gate uses the
affinity size. A cgroup read error, including an unreadable or unparsable `cpu.max` at any level,
makes the check report an error naming the file. If the process's cgroup directory is missing, the
error names the directory.

The runner uses standard unittest discovery in every worker. It keeps discovered instances from
`load_tests` and assigns whole classes to workers, keeping tests that share module fixtures
together. Within each worker it runs the assigned tests in discovery order. Tests running in
different workers need to be independent. The runner reports failures and errors with tracebacks
and prints the usual unittest counts. Empty discovery prints `NO TESTS RAN` and exits 5.
The runner refuses suites that override `run` or `__call__`. Each worker uses the gate's coverage
prefix. If a worker crashes or leaves test records missing, the runner lists the unrecorded tests
and shows the last 50 lines of that worker's output.

Pass `--result-report PATH` to write one UTF-8 JSON object after a completed run,
including a run with test failures. `ids` lists the unittest discovery IDs in order.
Each `records` entry contains the zero-based discovery position, ID, outcome, case events,
duration in seconds, and the blocking fixture's ID (null for an invoked case).
Case and fixture events are triples of unittest ID, outcome, and detail text.
The separate `fixtures` array holds setup and teardown events. A fixture-blocked or
fixture-skipped case has a null duration. An invoked case, including a skip, measures
elapsed time between unittest's start and stop callbacks, excluding shared fixtures. The row
ends with the worker PID and the start and end Unix timestamps. Fixture-blocked and
fixture-skipped rows have null timestamps.
Duplicate IDs have distinct discovery positions. The runner exits nonzero and names
the path if it cannot produce the requested report.

`python_tests` runs the consumer's own test command once from the repository root. The token `{python}`
expands in place to a prefix that starts the current interpreter under coverage: `-I`, the gate's
`covrun.py`, a fresh data directory, the source root, the pinned coverage install, that install's
version and payload digest from the effective tool lock, the gate-owned coverage configuration path,
and the registry directory. The adapter writes and every child uses one
gate-owned coverage configuration (statement mode by default, `sigterm = true`, `source` the
repository root, `exclude_lines` exactly `#[ \t]*pragma:[ \t]*no cover`) for collection,
combination and analysis. Coverage matches that expression against the whole source text, so the
pattern's whitespace never crosses a line break; because the match is not limited to Python
comment tokens, a string containing the comment form is excluded too. Repository roots containing
spaces or non-ASCII letters are supported.
Before coverage runs, a pure rule refuses roots containing a comma, `$`, any `str.splitlines()`
separator (including LF, CR, vertical tab, U+0085, U+2028 and U+2029), or leading or trailing
whitespace, naming the root and offending character. These characters let coverage's list parser
or the analysis parser split, substitute or strip the root. A persistent test checks the rule against
the pinned coverage parser and the analysis parser; building the settings text needs no coverage import.
Repository `.coveragerc`, `setup.cfg`, `tox.ini` and
`pyproject.toml` configuration is ignored, and every `COVERAGE_*` environment variable other than
`COVERAGE_CORE` is removed before the test command and by `covrun.py`. The prefix runs `coverage run --data-file=DATA_DIR/.coverage.ID
--source=ROOT --rcfile=GATE_CONFIG` with the gate's tracer for the chosen mode
(`sysmon` for statements and `pytrace` for branches) on the rest of the arguments, so
`run` can name a script or `-m MODULE`; each invocation gets its own data file. `covrun.py` verifies
the install against that version and payload digest with the same encoding `tools.py` uses, loading
the shared verifier by path. The runner starts no extra interpreter and avoids loading the gate's
package into the measured program. Two tests hold that invariant: one runs the
runner with a measured script that reports every `quality_gate` module in its `sys.modules`, and
one parses `covrun.py` for a `quality_gate` import. With `--policy-from`, the version and payload
digest are the authorized effective lock's, so the parent and the coverage runner agree on an
authorized coverage upgrade.

When `run` starts with `{python}` immediately followed by this gate installation's
`test_shards.py` script, the adapter appends `--result-report` with a path in the check's fresh
data directory and `--workers` with the host worker limit. A policy `run` for the shard runner
that includes `-j` or `--workers` is a usage error because the adapter supplies the worker count.
The check validates the report even when the command exits zero.
Failing occurrences and fixture errors produce findings, with subtest failures
attributed to their parent case. A missing or invalid report fails the check and
the reason names the report and any identifiable occurrence. The configured
summary patterns still supply aggregate counts for verification and other consumers.
The gate also collects per-case timing for `python -m unittest` and pytest. Custom Python and
command suites use their configured summary patterns.

Python and Emacs Lisp translate unittest and ERT records into the same per-test record type.
`quality_gate/test_results.py` owns outcome classes, counts, verdicts, findings and report fields
for both suite adapters. A suite with zero executed tests fails, including when every selected
test is skipped. The report retains native outcomes and ERT expectedness and conditions.
The gate's module contracts give each suite runner its own dependency boundary and prohibit
direct imports of the ratchet finding type from either runner. The adapter registry supplies the
shared judge's gate result and finding operations.

The parent gate samples the Python or ERT suite's process tree every 100 ms, using Linux
`/proc` to read PSS and RSS. Workers report their PID and wall-clock test boundaries.
Run peaks include the suite subprocess and its descendants. Each worker and test peak uses
the RSS of that worker and its descendants. Per-test memory is null with a reason when the
worker has no sample during the test or when memory inputs are unreadable. Test durations
are recorded independently of memory. Opaque Python commands still get run-level peaks.

### Per-test CPU budgets

The unittest runner, gate-owned pytest plugin, and supported ERT build report `cpu_seconds`
for each invoked case. That counter includes user and system CPU time in the test process and in
children reaped during the test. `duration_seconds` records elapsed wall time for diagnosis.
Pytest includes the setup and teardown work done in that node's protocol. Unittest charges
per-case setup, teardown and cleanup when they run inside the case. ERT needs
`current-cpu-time` and a waited-child CPU counter.

Declare a `test_cost` check after the suite checks it consumes.

```toml
[checks.test-cost]
adapter = "test_cost"
tier = 1
enforcement = "enforced"
max_test_cpu_seconds = 2.0
max_new_test_cpu_seconds = 1.0
baseline = "quality-gate-test-cost.toml"
```

The check reads the existing suite results. It uses all earlier checks producing test evidence
unless `requires` names one. With a judged diff base, the optional new-test ceiling applies to
native test IDs absent from base collection. Without a diff base, the general ceiling applies
and the report gives the reason the new-test ceiling was not measured.

An over-budget test needs a baseline entry keyed by `SUITE:TEST_ID` with a bound and reason.
`--prune test-cost` tightens improved bounds and removes resolved entries when the suite
evidence supports it. Advisory mode reports over-budget tests without enforcing their ceilings.
Enforced mode judges the measured CPU against the applicable ceiling and any accepted bound.
JSON and the ledger list the ten highest-CPU tests with both CPU and wall time, plus measurement
status and reasons by suite. Skipped and deselected cases do not satisfy an existing bound.
See the [test cost schema](docs/SCHEMA.md#test-cost).

Each check writes `test-resources.json` in its temporary evidence directory. Check JSON and
the ledger include the run peaks, live process counts at the peaks, worker RSS peaks, and
the ten slowest and ten highest-memory tests. Both passing and failing console summaries
show peak total PSS and its process count, followed by the top three tests in each ranking.
See the [result schema](docs/SCHEMA.md#result-check---json).

Every `python_tests` check runs its command with `TMPDIR` set to a fresh directory with a short
`qg-t-` prefix inside the gate run's scratch root. After the command exits, the gate lists every
path left under that directory, relative to it and sorted. A path list holds one path for each entry
left directly in the directory, plus one for each file and each directory inside a left directory at
any depth, so a left directory counts itself and everything under it. Any path left fails the check,
naming the entries left directly in the directory, each with its path count, and the total:
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...` lists at most ten
entries, sorted, then `and N more`; an entry with one path is named without a count, and `entry`
and `path` are singular when their count is 1. A command that failed for another reason reports
both reasons. The gate removes the directory whether the suite passed or failed, restoring the
owner's read, write and search bits on every directory before removing its contents. A listing or
removal that still fails is a decision error naming the directory and the operating-system error;
it is never ignored. No policy key enables or disables this rule.

A test launcher that starts the consumer's Python programs as subprocesses uses the same prefix.
Set `{python-prefix}` as a separate argument in the configured `run` list to pass the prefix
as a JSON array of strings. For example:

    run = ["{python}", "tests/launch.py", "{python-prefix}"]

The launcher can use that argument as follows:

    prefix = json.loads(sys.argv[1])
    subprocess.run([*prefix, "path/to/program.py"], check=True)

The bundled shard runner receives its worker prefix through `--python-prefix`.

Pass the environment through to the child. The child then writes its own coverage dataset, which the
adapter combines with the test process's data. The adapter creates the one gate-owned coverage
configuration before the test command starts, and every child consumes it instead of rewriting it.
Combination and CRAP analysis never read that file: they use the same canonical configuration held in
memory, so a test that edits it cannot change which lines are excluded from the measurement. After the
test command the gate opens the file without following symlinks or blocking, requires a regular file,
and compares it with the canonical text. A non-regular file or difference
fails the tests check as a configuration error naming the file.
Each coverage invocation registers itself under `registry/` in the data directory before it runs,
naming the dataset it will write and the program it runs (the script path or `-m MODULE`, not its
arguments). Combination requires every registered dataset to exist and load. Complete means saved: a
program that ends with an uncaught exception or is stopped by SIGTERM still counts when coverage wrote
its dataset. The gate-owned configuration sets `sigterm = true`, so SIGTERM saves the dataset; coverage
then re-delivers SIGTERM, leaving the child's exit status unchanged. A child stopped before coverage
saves (for example SIGKILL or `os._exit`) or a corrupt dataset makes the tests evidence `unsupported`
rather than a pass.

`tests_pattern` is required and must contain exactly one capture group: the number of tests that ran.
`skipped_pattern` is optional and also has exactly one capture group: the number of skipped tests (for
example `skipped=(\d+)` for unittest). Both patterns are searched with `re.MULTILINE` over the
combined stdout and stderr. Executed tests are `ran - skipped`; the outcome is `fail` when the command
exits non-zero, times out (`execution = "budget"`) or executes no tests, with
`no test executed: N ran, N skipped`. An optional capture that did not participate counts as 0; a
negative or non-numeric count is invalid. It is `unsupported` when `tests_pattern` does not match,
matches more than once (`ambiguous test summary`), `skipped_pattern` matches more than once
(`ambiguous skipped summary`), a captured count is not a non-negative integer, or coverage is not
installed. On `pass` the adapter combines the registered coverage datasets and keeps the combined data
as the evidence for checks that require it. The core keeps one run directory for all check evidence
and removes it when the run ends, including when a check fails or the run limit stops the run. A run
directory that cannot be removed is an error (exit 2). The `worklist` command runs its checks through
the same loop, so it uses the same run directory and run limit. Pattern matching runs in an
interruptible child with its own budget.

A completed run records the parsed run and skipped counts for verification, which reports them as
its `tests:ID:executed` and `tests:ID:skipped` findings. It does not reconstruct individual test
outcomes. A failing run has `outcome = "fail"`; its reason is `command exited N`, extended with the
zero-test detail when no test executed. Unittest's own failure details, when the command printed any,
are in `diagnostics.output_tail`.

### Branch coverage and pytest contexts

Choose `coverage = "branch"` on a `python_tests` check to collect statements and arcs.
For pytest, choose `coverage = "pytest"` to also collect node IDs, outcomes,
wall time, and coverage by test and phase. For example:

    [checks.tests]
    adapter = "python_tests"
    tier = 1
    enforcement = "enforced"
    coverage = "pytest"
    run = ["{python}", "-m", "pytest", "--cov-context=test", "tests"]

The gate owns the coverage settings and disables pytest-cov and pytest's cache provider
in pytest mode. A Python launcher started with `{python}` can also call `pytest.main` once
in that process. The collector supports serial pytest and local pytest-xdist workers on
the same interpreter. The context labels are `NODEID|setup`, `NODEID|run` and
`NODEID|teardown`. Programs launched through `{python-prefix}` inherit the active phase and
register their own datasets. Collection and other activity outside a test phase are
recorded without a test context. The tracer for branch modes supports arcs and dynamic
contexts with the pinned pure-Python wheel.

Pytest mode reads outcomes from native reports. If the policy also supplies count
patterns, those counts must match. Skipped and expected-failure cases do not contribute
to the executed count, and deselected cases are reported in the collection separately.
Other modes still require `tests_pattern`.

Use a trusted full run on a clean committed candidate to export the evidence:

    python3 -I qg.py --repo CANDIDATE check --full --policy-from TRUSTED --coverage-export EVIDENCE.zip

Choose a fresh destination in an existing directory outside the candidate. An accepting
run publishes one ZIP archive after verification. Its manifest binds the Git revision and
tree to the SHA-256 of each member. The verdict includes the effective policy, tool and
gate identities. Each passing pytest check contributes its combined coverage database,
coverage configuration, native test and phase results, a JUnit summary, and source
and read hashes for tracked regular files discovered in its evidence. Python audit hooks
observe file opens and child launches. Native I/O and processes launched without the
gate prefix can require separate evidence for impact selection.

### Targeted pytest runs

An operator can supply a previously accepted full coverage archive and its SHA-256
digest for a trusted targeted check:

    python3 -I qg.py --repo CANDIDATE check --policy-from TRUSTED --test-impact SHA256:FULL.zip

The digest comes from the trusted run's archived evidence. The gate validates the full
verdict, tree, ancestor, effective policy, tools, and gate identity before using the
archive. It compares the ancestor directly with the candidate, including after earlier
targeted runs.

For bounded Python function-body edits, the gate selects all recorded covering cases.
It also selects cases from test modules with ordinary test function edits and readers
of changed runtime data. Changes to imports, fixtures, or other test-module setup
run the full suite, as do new or renamed modules. Pytest checks its complete collection
before running the selected cases. An unexpected collection change, missing attribution,
missing result, or unsupported dependency widens to the ordinary suite and reports why.

Coverage from selected and deleted cases is discarded from the anchor. Fresh coverage
replaces it while the other cases' coverage carries forward. Coverage-derived checks
use the combined data across the full source selection, including functions outside
the changed files. The result identifies the anchor, selection reasons, observed cases,
and touched functions. A trusted explicit `--full` remains required for an accepting
full verification and for publishing a fresh archive.

### Tests that fail on the base

    [checks.fails-first]
    adapter = "fails_first"
    tier = 1
    enforcement = "enforced"
    test_classes = ["test", "elisp-suite", "fixture"]
    preserving_subjects = ["refactor ("]

The standard profile requires this check for Python and Emacs Lisp. List it
in the relevant code classes and supply the judged base with `--diff-base REV`.
The check compares native IDs discovered by configured
`python -m unittest`, bundled `test_shards.py`, pytest (module or executable),
`python -m doctest FILE...`, and Emacs Lisp ERT suites. It judges new IDs and
existing IDs whose assertions changed. Discovery compares Python `assert`,
`self.assert*` and `pytest.raises`, and ERT `should`, `should-not` and
`should-error`, ignoring formatting whitespace. Doctest assertions also
include the input and expected output or exception of examples with those
expectations. A test whose definition changed but whose assertions stayed
the same is reported as `setup changed` and excluded from replay. Aggregate
shell summary counts are unmeasured. An unsupported Python test launcher
leaves the check unmeasured and reports the command and supported launcher kinds.

The optional `preserving_subjects` array lists Git commit-subject prefixes
that declare a behaviour-preserving change. The preserving rule applies
when every commit in the non-empty range `BASE..HEAD` starts with one of
those prefixes and the candidate has no uncommitted changes. The strict rule
applies to all other changes and when the array is absent or empty.

For a strict change, when all classified changes from the diff base belong
to the test side, fails-first counts new and altered tests by discovery and
passes with `test-only change: no production file changed, nothing to prove red`.
Unclassified paths, such as documentation outside the inventory classes, count
as neither side. A change in any other class requires replay. A preserving
change replays new and altered tests even when only the test side changed.

Replay starts from a temporary checkout of the base's production code and
applies the candidate's entire test side. The required `test_classes` list names
the inventory classes that contain test sources, support files, suite runners,
and fixtures. Declare every class that supplies these files so each suite starts
with all of its candidate test dependencies. Replay copies files in the listed
classes and removes test-side files deleted by the candidate. Doctest replay
also runs earlier examples in the same doctest to preserve shared state.

Under the strict rule, a failure or error proves a new or altered test red.
A replay startup or load failure proves the tests it prevents red when the
same suite starts on the unmodified base. The report names each test proved red
this way and quotes the overlay error. If both attempts fail to start, the
check is unmeasured and reports both reasons. A passing test blocks the change.

Under the preserving rule, a test may pass on the base. An assertion failure
blocks the change and names the test as a hidden behaviour change in the
preserving commit range. A Python import, attribute or name error, or an ERT
`void-function` or `void-variable` condition, is reported as `not runnable on
the base` and allowed when it is the only reason the test could not run and the
changed production sources define the missing name only in the candidate.
A Python attribute error also needs a matching class or module scope. An
attribute error for a name defined on both sides, or on a different receiver
than the candidate defines it for, blocks as a hidden behaviour change. Other
unavailable results and a missing or unusable base leave the check unmeasured.

For a strict change that deliberately documents existing behavior, add the Git trailer
`Characterization-Test: <test id>` to a commit in the judged change. Use its
exact native ID, for example `test_parser.ParserTests.test_empty` for unittest,
`tests/test_parser.py::test_empty` for pytest, or `tests/shell-tests.txt::2`
for the second example in a doctest text file. Use one trailer per exempt
test. The report names the test and the exempting commit. The check is
enforced and has no debt layer or baseline.

### Emacs Lisp tests

    [checks.legacy-tests]
    adapter = "elisp_tests"
    tier = 1
    enforcement = "enforced"
    suite = "tests/config-tests.el"       # required repository-relative file
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    emacs = "emacs"                       # optional command on PATH or path; the default
    budget_seconds = 900                  # optional; the default

All Emacs Lisp checks require Emacs 30.1 or later. An older Emacs makes the check `unsupported`,
naming the version found and the minimum, before any suite or source file is loaded.
Truncated version-probe output or output over 128 characters before whitespace is stripped also
makes the check `unsupported`, naming the command and a bounded output excerpt. Failed version
probes use the same excerpt bound. Test and lint reports must give an `emacs_version` exactly equal
to the version accepted by that check's probe. A mismatch is `unsupported`, naming the expected
version and a bounded excerpt of the reported value before it can be used in output or `tool`.
Every lint batch is checked against the probed version, including the first batch.
The suite must be a regular file, and every `load_path`
entry must be a directory in the repository. Unknown keys and invalid configuration are errors. The
adapter instruments the files of every class listing the check with Edebug, preserving each file's
`load-file-name` context; a class may be empty. The suite itself must not be instrumented. A temporary,
renamed copy of the gate's child helper does the measuring, so the original helper may be among the
measured files without replacing the active measuring code.

The suite must load its tests and call `ert-run-tests-batch-and-exit` exactly once, as a suite ending
in `suite-guard-run` does. Each child loads the suite and the helper intercepts that call. The gate
automatically runs as many Emacs children as there are selected tests, up to the same host worker
limit as the Python test runner, with a minimum of one. Each child uses ERT to compute the suite's
full ordered selection and runs the tests whose zero-based positions modulo the worker count equal
its index. The children run concurrently within one wall-clock budget.
Tests assigned to different children must be independent. A cgroup read error makes the check
report an error naming the file.

Expected ERT results count as passed, unexpected results as failed, and skipped tests are counted
separately. A passing check requires exit statuses of zero, valid results, at least one executed
test (`selected - skipped`), and a completed result or skip for every selected test. Unexpected
results fail the check.
The adapter reads the selected tests, native outcomes, expectedness, and durations from the
children's ERT statistics, along with the worker PID and start and end Unix timestamps. It reports `unsupported` and names the child and the difference if the
ordered selections or instrumented definitions disagree, a position is missing or duplicated, or
a child's result count differs from its assigned share. The gate writes one `result.json` with the
results in the suite's original selection order, summed test totals, and coverage computed by
summing visits at each Edebug stop point. Each unexpected result yields a finding whose subject is
the ERT symbol name. An expected failure and an unexpected pass have distinct native outcomes.

`elisp_tests` applies the `python_tests` temporary-directory rule to each child. The gate creates a
check directory in the run's scratch root with the same short prefix. Each child gets its
own `TMPDIR` inside it and a separate staged result path. Every path left under a child's `TMPDIR`
after it exits fails the check and names the child with the same path summary,
`87 entries (109 paths) left in the suite's TMPDIR: a-dir (17 paths), b.el, ...`, counting and listing
the entries left directly in the directory as `python_tests` does: ten sorted entries at most, then
`and N more`, with a count for an entry holding more than one path. A child that failed for another
reason reports both reasons. The directory is removed afterwards, with every directory given the
owner's read, write and search bits first; a listing or removal that still fails is a decision error
naming the directory and the operating-system error.

A failed test names the test and its printed ERT condition. Zero executed tests, a missing or repeated
batch call, errors instrumenting a file or loading the suite, and an expired budget fail the check.
A timeout reports `execution = "budget"`. A child that exits nonzero or writes an error document
fails the check. A missing Emacs command, a child terminated by a signal, or an invalid or absent
measurement after a zero exit is `unsupported`. Child errors identify the child and the input.
Invalid-result messages state what was expected and found.

The check reports `tool` (`{"name": "Emacs", "version": "30.1"}`), its executed and skipped counts
for verification, and `definitions` in JSON; the human report includes the Emacs version. Each
definition entry, including generated lambda symbols, gives its repository-relative file, character
position, total stop points and reached stop points. This evidence is retained for a later check that
requires it.

### Lint

    [checks.lint]
    adapter = "lint"
    tier = 1
    enforcement = "enforced"
    load_path = ["lisp", "emacs/lisp"]    # optional repository-relative directories, in order
    emacs = "emacs"                      # optional command or path
    budget_seconds = 900                 # optional
    # baseline = "quality-gate-lint.toml"

The `lint` check belongs to the `detail` layer. It selects files from the classes that list it and
uses the language registry to gather diagnostics. For Python it runs pinned Ruff with an explicit
config file and reads JSON output. The default is the repository-root `ruff.toml`. Set `ruff_config`
to `pyproject.toml`, `ruff.toml` or `.ruff.toml` to explicitly select a protected config. List the
selected filename literally in `[protect] paths`. The file must be regular and self-contained,
and `pyproject.toml` must contain `[tool.ruff]`. For Emacs Lisp it runs the batch byte compiler and
Checkdoc with the configured `load_path`. Each file compiles in a fresh Emacs process, with warnings
treated as errors and generated `.elc` files written to a temporary directory. Checkdoc runs once on
the selected Elisp batch. Shell inputs are reported as `bash: lint not measured`.

Lint uses a threshold of zero and supports an optional baseline with metric version `lint/1`.
With a trusted policy, the gate resolves the baseline from the policy root and validates
`load_path` against the candidate tree.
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
constructors are keyword-only. The sole per-file ignore is `D103` for `quality_gate/cli.py`,
where the argparse entry point delegates to the command dispatcher and argparse supplies
the command help. The self policy uses no lint baseline.

### API shape

    [api_shape]
    error_root = "quality_gate.policy.GateError"

    [checks.api-shape]
    adapter = "api_shape"
    tier = 1
    enforcement = "enforced"

`api_shape` is an interface-layer static check with a zero threshold and no baseline. The
standard profile requires it for Python and Emacs Lisp. Shell reports `bash: api_shape not measured`.

* Production files must use other files' public symbols. Python underscore-prefixed names and Lisp
  `stem--name` symbols are private to the defining file. Tests can reach private symbols in code
  they exercise.
* A Python function or class with no production import or entry-point use belongs behind a
  private name. A test-only import does not count. The shape check measures whether a function is
  called or directly tested, and API shape measures whether other production files need it exposed.
* A docstring must add information beyond the name. The check compares lowercase words after
  removing punctuation and the words `return`, `returns`, `the`, `a`, `an`, `of`, `for`,
  `to` and `and`. It splits the definition name at underscores and case changes, and flags
  a docstring whose remaining words all come from that name.
* Python exception classes must derive from the class named by `[api_shape].error_root`.
  The root itself is permitted to derive from a Python built-in exception.

Python measurements come from its AST and Emacs Lisp measurements from the isolated batch reader.
Both collect evidence from production files and report findings in the check's selected classes.

### Python types

    [checks.types]
    adapter = "types"
    tier = 1
    enforcement = "enforced"

Add this check and list it in your Python classes at your next gate pin bump. The standard
profile requires it for Python. It belongs to the `interface` layer, has threshold zero, and
accepts no baseline. The Python driver runs pinned mypy with `--strict` and reports each error's
path, line, code and message. A launch or output error fails the check and names mypy and the input
files. The driver reports calls to `typing.cast` with code `cast` and calls to `getattr` and
`hasattr` with a string-literal attribute name with code `dynamic-attribute`. Parse unchecked
inputs into typed records where they enter the program. Emacs Lisp and shell report
`types not measured`.

### Untyped data boundaries

List an enforced `untyped_interior` check in the Python classes it should measure.
Use boundary modules to parse external data into typed records before passing it
to the rest of the program.

    [checks.untyped-interior]
    adapter = "untyped_interior"
    tier = 1
    enforcement = "enforced"
    boundary = ["src/input.py"]
    sources = ["json.loads", "json.load", "tomllib.loads", "tomllib.load"]

Both `boundary` and `sources` are required. They accept empty arrays and have no
defaults. `boundary` lists exact repository-relative module paths. `sources` lists
dotted function names and can include methods such as `argparse.ArgumentParser.parse_args`.

Outside those modules, `object-annotation` flags bare `object` in a parameter, return
or variable annotation, including `dict[str, object]`, `list[object]` and
`Mapping[str, object]`. `untyped-source` flags calls to a listed source. The Python
reader resolves direct dotted calls, import aliases and method receivers with
visible constructors or type annotations. Each diagnostic names the file, line,
expression and policy key. Emacs Lisp and shell report `not measured`.

The check belongs to the `interface` layer and has a fixed threshold of zero. An
optional [baseline](#the-generic-ratchet) can cover existing occurrences using
`metric_version = "untyped-interior/1"`. Each entry bounds the count for one
finding subject. Counts above the bound and new subjects fail the check.

### Python CRAP

    [checks.crap]
    adapter = "python_crap"
    tier = 1
    enforcement = "enforced"
    requires = "tests"                    # an earlier python_tests check id
    threshold = 6                         # optional; finite; this is the default
    baseline = "quality-gate-crap.toml"   # optional; must name an existing file

`python_crap` measures every function in the files of the classes that list it. `requires` must name a
`python_tests` check declared earlier in the policy; an unknown, later or different-adapter reference is
a configuration error naming the check, the reference and what was expected. If the required check did
not pass, the outcome is `unsupported` with `coverage unreliable: CHECK did not pass`; nothing is
scored.

A measured function is every `def` or `async def` that is not inside another function: module-level
functions and methods of classes at any depth. Nested functions and lambdas belong to their enclosing
function. A lambda with no enclosing function and at least one decision is its own subject,
`PATH:<lambda@LINE>`: its body is measured on the lines after its declaration, and a body sharing the
declaration line is `unmeasured` with a message asking for the body on its own line. A `@property`
getter is `PATH:Class.x`, and its `@x.setter` and `@x.deleter` functions are
`PATH:Class.x.setter` and `PATH:Class.x.deleter`; a bare `@setter` is an ordinary decorator.
Declarations decorated with `typing.overload`, an `overload` imported from `typing` or
`typing_extensions`, or `typing.overload` are skipped only when the body is `...`; a decorator with
that spelling and a runtime body keeps its subject. Every other function's identity is
`PATH:Qualified.name`, for example `quality_gate/policy.py:load_config` or
`quality_gate/files.py:Rule.matches`; two remaining functions with the same identity in one file fail
the check, naming both lines.

Executable code outside every function - module and class bodies - is one subject per file,
`PATH:<module>`. Its CC is the complexity of those statements and its coverage is their combined
coverage, so top-level control flow goes through the same ratchet as a function.

Cyclomatic complexity is 1 plus the decisions in the table below. An irrefutable pattern is a
capture name, `_`, or an or-pattern with an irrefutable alternative, so `case remaining` and
`case 1 | _` add nothing, like `case _`. Nested function and lambda bodies add to the enclosing
function. A function's own CC counts only its executable body: defaults, decorators and annotations
count once, in the owner where they execute (the enclosing function, or the module subject for a
module-level definition). The construct rules and the named-table selections are data tables in
`quality_gate/python_crap.py`.

| Construct | Decisions added |
|---|---|
| `if` (an `elif` is a nested `if`), conditional expression | One per form. |
| `for`, `async for`, `while` | One per loop. |
| comprehension `for` clause, comprehension `if` | One per clause. |
| `except` handler (including `except*`) | One per handler. |
| `match` case | One, except an unguarded irrefutable pattern. |
| `and`/`or` | One per operand after the first. |
| `any`/`all` whose single argument is a tuple or list display | One per element after the first, as for `and`/`or`; a starred element that is itself a tuple or list display expands to its elements, recursively, so an empty one adds none. |
| subscript whose value is a tuple or list display and whose index is not a constant | One per element after the first, a selection among them. A signed numeric constant such as `-1` or `+2` is a constant. |
| subscript of a dict display whose key is not a constant | One per key after the first, a selection among them. Tuple keys of one length that mix booleans with other constants add one per position that holds a boolean constant in every key; string and number positions add nothing. The same subscript of a name counts the most decisions of any such table bound to that name at module level or in the function's body. A binding that is not such a table (an empty dict, a string-keyed dict, anything else) removes that scope's table but never lowers another scope's count, and a binding inside a nested function or class never lowers the count. Names are not scope-resolved: a parameter, local, lambda or comprehension variable, nested binding or default that reuses a module table's name is counted as that table. |
| `.get` on a dict display | One per key after the first, a selection among them, plus one for a default argument, which is a branch. A dict bound to a name is data and adds nothing, unless its keys are all booleans or tuples of booleans, or tuples of one length with a boolean position, when it counts like the display, by the same name rule as the subscript row. |
| `getattr` with three arguments | One, the default is a branch. |
| `next` with two arguments | One, the default is a branch. |
| a string literal or tuple/list display multiplied by a non-constant on either side | One, the repetition chooses a length or count. |
| `map` | One, a loop as a comprehension's `for`. |
| `filter`, `itertools.filterfalse`, `itertools.dropwhile`, `itertools.takewhile` | Two, a loop and its condition. |

Shadowing a table's name is itself a defect, and renaming it is the fix; the count never resolves a name to a scope, and a table of the same name never lowers another scope's count.

A starred element whose length the source does not write counts as one element, and a written
empty display contributes none. In a dict display, each `**` entry counts as one key whatever it
unpacks, the same unwritten-length limit. Calls are recognised
by the called name, so a user function with one of these names counts too; a call imported under
another name, such as `from itertools import filterfalse as reject`, is not recognised. This is the
same name-based limit the `shape` check's rules share.

Coverage comes from coverage's own analysis of the combined data (`Coverage.analysis2`) under the same
gate-owned configuration as collection and combination, which also reports files the tests never imported
with every statement missing. A function's statements are those whose line falls between its first body
statement and its `end_lineno`: the `def` and decorator lines run when the module is imported, so
counting them would credit a function no test calls. A function whose first body statement shares the
`def` line is therefore `unmeasured` and fails with `body shares the def line; put the body on its own
line`; it is never scored as covered. A function with zero measurable statements is `unmeasured`
with the reason `no coverage statements in the measured span`.

A `python_crap` check can set `coverage = "branch"` when its suite collects arcs.
Where a subject has branches, the score uses the smaller of its statement and branch
coverage fractions. This retains the statement requirement and accounts for untraversed
branches. The result retains the statement counts and includes branch counts. The
branch metric has a separate baseline version, `python-branches/1`.

Python, Emacs Lisp and shell supply per-subject identities, source spans, complexity, measurable
points, points hit and reporting data. `quality_gate/crap.py` defines the score and builds findings.
Coverage is points hit divided by measurable points, and CRAP is
`CC^2 * (1 - cov)^3 + CC`. A zero-point measurement produces no finding and reports its supplied
reason. The adapter registry supplies the generic finding and location constructors, and
module contracts disallow direct ratchet imports by either measuring adapter.
Findings go through the generic
ratchet with the identity as `subject` and the unrounded CRAP as `value`; the human report rounds to one
decimal, comparisons do not. An untested CC-3 function has value `3^2 * 1^3 + 3 = 12`.

Each finding carries `measurement`: `cc`, `statements`, `executed` and `excluded_lines` (the lines
excluded by `# pragma: no cover` inside the measured span). An added pragma is therefore visible in
`check --json`. The metric version is `python-lines/1`.

### Function shape

    [checks.shape]
    adapter = "shape"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # changed or tree
    base = "HEAD"                         # required; the diff base
    crap_check = "crap"                   # required; the id of a python_crap or elisp_crap check
    max_chain = 6                         # optional; this is the default
    clone_min_tokens = 30                 # optional; 20-49; this is the default
    clone_similarity = 0.95               # optional; 0.5-1.0; this is the default

The `shape` adapter replaces `python_shape`. It refuses a change that meets a CRAP threshold by
fragmenting a function or shattering a duplicate. The registered Python, Emacs Lisp and shell
readers supply facts to five shared structural rules. Every finding has value `1` against a
threshold of `0`. The adapter accepts no `baseline` key.

* **CPF**, CRAP-payoff fragmentation and an untested single-use helper. A function present before
  and after in a changed file has complexity above the CRAP limit before and at most it after, and
  the commit adds a helper whose only call site is inside that function and which no test
  references. An added method, or an added function whose only call site is in another module, with
  exactly one production caller and no direct test also fails as a single-use helper. A function
  value reference outside the helper's definition can introduce a caller the gate cannot see, so
  CPF skips the helper. This includes Python callbacks passed as arguments and Emacs Lisp symbol
  occurrences such as `#'helper`, `'helper`, or a bare symbol in data. A direct callee occurrence
  counts once as a call. CPF counts direct calls from production files, and a direct test names
  the function. UNCALLED handles functions with zero production call sites. CPF takes its CRAP
  limit from the `threshold` of the check named by `crap_check`.
* **PTW-SU**, pass-through wrapper, single-use, untested. An added function's body, after an
  optional docstring, is exactly one call (or `return CALL`, with or without `await`) that forwards
  each of its own parameters exactly once and whose other values are constants, the callee is not
  its own parameter, and the function has exactly one outside call site, no outside function
  value reference, and no direct test. A method's
  leading `self` or `cls` is not a parameter.
* **SCC**, single-caller chain. Among the added functions, an edge `f -> g` exists when `g`'s only
  outside call site is inside `f` and `g` has no outside function value reference. A chain
  deeper than `max_chain` fails, naming every function in it. A
  chain head that branches reports only its deepest path, so each function appears in one finding.
* **LTC**, lower-threshold token clone. Two functions added by the same commit, both production and
  neither an ancestor of the other, whose bodies share a normalised token run of
  `clone_min_tokens` to 49 tokens at similarity at least `clone_similarity`. Tokenising the body
  excludes the docstring and the signature, normalises identifiers to `ID`, numbers to `N` and
  strings to `S`, and keeps keywords and operators; an f-string's data is not structure. The upper
  bound keeps the rule in the gap the 50-token clone check does not cover.
* **UNCALLED**, no outside use. An outside production call, a direct test, or a function value
  reference in production or test code counts as a use. A Python name or attribute used as an
  argument (including a keyword argument), registry or mapping entry, assignment, or return value
  counts. In Emacs Lisp, any occurrence of the function's symbol outside its own definition
  counts, including quoted data, `pcase` patterns, and property lists. Comments and strings supply
  no use evidence. In changed scope, UNCALLED checks added
  definitions and surviving definitions that lost their last outside call or function value
  reference. A finding points to the current definition. Matching uses the callable's name, so an
  unrelated name with the same spelling can count as a use. A string such as `"handle"` in
  `getattr(obj, "handle")` supplies no use evidence by itself.

Each language supplies function spans, complexity, calls, bodies and direct-test references.

* Python uses `ast` and the Python CRAP complexity counter. Test evidence comes from paths with
  a `tests/` component, a name starting with `test_` or a name ending with `_test.py`. A direct
  test reference is a name or attribute in a `test*` function or a method in a `Test*`, `*Test`
  or `*Tests` class.
* Emacs Lisp uses the batch Emacs reader for `defun`, `cl-defun` and `defmacro` and the Elisp CRAP
  decision counter. The reader tracks symbol occurrences through data and evaluated forms.
  A symbol named by the body of an `ert-deftest` is a direct test reference.
  Configured ERT suites and conventional test paths supply test evidence, and calls inside
  `ert-deftest` are excluded from production call counts. A wrapper consists of one call after
  an optional docstring, forwards each parameter once, and may pass constants as well.
* Shell uses the pinned shfmt Bash parser for function declarations, calls, and token runs.
  Complexity counts branches, loops, conditional command operators and non-default case arms.
  A one-command wrapper can forward `"$@"` or consecutive quoted positional parameters.
  Shell has no function values. Shell direct-test references come from suites declared by the
  policy's shell test class.
  With no registered shell test-suite driver, shell functions have no direct test.

Test files contribute no candidate definitions or production calls. Calls and test references are
matched by name within one language. The native readers track which definitions enclose each call,
including when a call and a definition share a line. They normalise body tokens using their own
syntax, preserving control forms and operators.

`scope = "changed"` compares definitions in selected changed files by their path, qualified name
and their reader's structural representation. Python shares this selection with `mutation`
and compares the `ast.dump` of the definition, with decorators included. This selects a deletion
inside a function and skips a moved unchanged definition. PTW-SU, SCC and LTC judge added functions
(a new qualified name). A relocated or rewritten call or value reference still counts for
UNCALLED when the current reader matches the function name.

`scope = "tree"` evaluates every function of the selected production files. CPF compares against
`base` in both scopes. Current call evidence includes inventoried files selected by policy and
sources recognised by suffix or shebang, including inventoried untracked sources. Historical call
evidence comes from regular Git blobs at changed or deleted paths, using the current policy and the
base blob's suffix or shebang.

A missing or invalid input is
a configuration error, never a skipped rule: unknown keys,
a `scope` other than `changed` or `tree`, a missing or non-existent `base`, `max_chain` below 1,
`clone_min_tokens` outside 20-49,
`clone_similarity` outside 0.5-1.0, and a `crap_check` naming no check or a check other than
`python_crap` or `elisp_crap` are all rejected. A required source that cannot be read, decoded or
parsed raises an error naming the path. A path Git still quotes in the patch also raises an error.

The shapes the rules accept are deliberate. A single-use helper with a direct test passes CPF and
PTW-SU; a helper with two call sites passes them too. A refactor that moves decisions into a data
table adds no single-use helper, so CPF does not fire, but each table entry still needs a direct test
or UNCALLED refuses it. A tested decision function plus a thin effect adapter is accepted when the
adapter has a direct test or a second caller. That is the QF12 shape: its helpers are directly
tested, so CPF reports nothing.

Each finding's `subject` names the rule, the functions and the measured values, and the expected
limit. The human report adds the check id and the location:

    check: shape: CPF pkg/app.py:process CC 7 -> 2, helper pkg/app.py:_step (1 call site, no direct test; limit 6 CC; expected the helper to have a direct test or a second caller, or the function to stay unsplit): value 1 exceeds threshold 0 at pkg/app.py:1-5
    check: shape: PTW-SU pkg/app.py:render_json -> json.dumps (forwards data, 2 constants, 1 call site, no direct test; limit 1 call site with no direct test; expected a direct test, a second caller, or no wrapper): value 1 exceeds threshold 0 at pkg/app.py:8-9
    check: shape: SCC chain depth 7: pkg/chain.py:run -> pkg/chain.py:_chain_1 -> pkg/chain.py:_chain_2 -> pkg/chain.py:_chain_3 -> pkg/chain.py:_chain_4 -> pkg/chain.py:_chain_5 -> pkg/chain.py:_chain_6 (limit 6; expected at most 6 consecutive single-caller functions): value 1 exceeds threshold 0 at pkg/chain.py:1-3
    check: shape: LTC pkg/app.py:chip_class <-> pkg/app.py:lane_class (34 normalised tokens, similarity 1.00; limit 30-49 tokens at similarity 0.95; expected no duplicated run below the clone detector's 50-token minimum): value 1 exceeds threshold 0 at pkg/app.py:1-4
    check: shape: UNCALLED pkg/app.py:_run_files (0 call sites, no value reference or direct test; expected a direct test, an outside call or value reference, or the decision kept as data in its one owner): value 1 exceeds threshold 0 at pkg/app.py:5-6

The `measurement` carries the measured values per rule: `rule`, `file`, `name`, `caller`, `helper`,
`call_sites`, `direct_test`, `callee`, `forwarded`, `constants`, `cc_before`, `cc_after`, `limit`,
`chain_depth`, `chain`, `longest`, `ratio` and `tokens`. The check reports
`{"functions": N, "added": M}` in its measurement, so a run shows how much it measured. The metric
version is `python-shape/1`.

This repository's own `quality-gate.toml` uses the adapter for Python in the `shape` check
with `scope = "changed"`, and for Emacs Lisp and shell in the `native-shape` check with
`scope = "tree"`. The base defaults to the policy's `HEAD` for local changes. A landing runs
`make check DIFF_BASE=REV`, with `REV` set to the main commit it lands on, so shape judges the
landed changes in a clean checkout. When the policy supplies the base and it resolves to HEAD
on a clean tree, the shape check reports that it was not measured and the gate rejects the run.
An empty diff from an explicit base passes and reports the judged commit with no changed definitions.
A caller can also pass `--diff-base` directly. A runner gates one item from
the item's base commit, and CI supplies the pushed base. A gate run resolves the caller's base once
before any adapter runs, and every check that diffs uses that commit, so a branch
that moves during the run cannot make checks judge different changes. The flag must name a commit. An existing tree or blob is a configuration
error that names the flag and its value.

### Variant dispatch

    [checks.variant-dispatch]
    adapter = "variant_dispatch"
    tier = 1
    enforcement = "enforced"
    scope = "tree"                        # tree or changed
    base = "HEAD"                         # optional; the diff base, used with changed

`variant-dispatch` refuses the same vocabulary of names written in two places: two functions
dispatching on it, a function and a table, or two tables, so every vocabulary lives in one declared
table read through one path. Its threshold is `0`, its metric version is `variant-dispatch/3`
and its evidence is `static`. Tree scope can use a reasoned baseline to ratchet existing findings.

The language registry selects the reader for each source. An owner is a named function or a
module-level table. Shell dispatch at file scope has a single synthetic owner named `<module>`.
An owner's vocabulary is the union of the literal sets found by its reader.

* Python uses `ast` to read the literals one function compares with `==`, `!=`, `in` or `not in`
  against the same subject (a name, attribute chain or subscript, compared by `ast.dump`), when the other
  operand is not a constant; a literal tuple, list or set display used with `in` or `not in`
  against a non-constant; a `match` statement's literal case patterns; a dict display with at
  least two string-literal keys, other keys ignored, that is subscripted, or read with `.get`,
  by a non-constant.
* A Python table is a module-level assignment (or annotated assignment) to a name whose value is a
  dict display with all string keys, or a tuple, list, set or `frozenset(...)` display of string
  elements, with at least two literals; its set is its keys or elements, and a nested tuple, list or
  set element contributes its string literals.
* Emacs Lisp uses the batch Emacs reader to read `cond` predicates and `if` and `when` tests.
  It groups equality comparisons on the same subject and reads literal `pcase` and `cl-case`
  patterns. Top-level `defconst`, `defvar` and `defcustom` forms can declare quoted literal
  lists and association lists. The gate's Emacs Lisp readers accept binding forms including
  `let`, `let*`, `with-environment-variables`, `pcase-let`, `cl-letf`, and `dlet`.
  A non-symbol binding name, such as an environment variable string, pattern, or generalized
  place, is data. The readers continue through the initializer and body.
* Shell uses the pinned shfmt Bash parser to read literal `case` patterns and `if` and `elif`
  chains testing one parameter with `[`, `test` or `[[`. It reads literal keys from top-level
  associative array declarations with `-A`. Shell `case` pattern sets are dispatch vocabularies.

A single `==` or `!=` used as the entire predicate of a Python `assert` is treated as a result
check. Its operands and assertion message are still scanned for dispatch expressions, such as a
dict selecting a callable by name. If an assertion is nested in `try` or `with`, the adapter keeps
direct assertion comparisons throughout that function. These constructs can consume an
`AssertionError` and affect which operation runs later. The rule covers `except*`, `finally` and
`async with`. It uses lexical function bodies and cannot resolve catches in callers or the runtime
behavior of handlers and context managers.

A literal must have at least two characters and contain a letter. Emacs Lisp keyword symbols such
as `:name` and the symbols `t` and `nil` are excluded from both declarations and uses.
A vocabulary set must contain at least two eligible literals. Two owners are linked when their
sets share at least two literals. Each connected group
of linked owners is one finding, `VSD`, whose subject is the sorted shared literals and whose message
is exactly:

    VSD variant-dispatch: "a", "b", ... are listed in N places: FILE:LINE NAME (function|table), ...
    Declare this vocabulary once, in one table, and read every per-variant difference through it.

The owners appear in file and line order. The JSON `measurement` carries `literals` and `owners`,
each owner with its `path`, `line`, qualified `name`, `kind` and own sorted `literals`.

The `vocabulary-literal` finding also catches a single member of a declared table written
outside the expression that declares it. It covers comparison operands, literal match and case
patterns, parameter and `defcustom` defaults, `.get` defaults, dict and alist keys, and call
arguments. Bash parameter expansion defaults and associative array keys count too. Across files,
the using module must reach the table's module through dependencies resolved by `module_graph`.
These are Python imports, Emacs Lisp `require` forms, and Bash `source` or `.` commands. A literal
passed directly to a function whose own body reads the owning table by name is exempt. Test files,
docstrings, and occurrences inside a larger string or f-string are excluded.

The check's fixed-position table exempts the following literals. Comparisons and match patterns
inside computed arguments still count, as do arguments in ordinary calls.

| Position | Emacs Lisp | Python | Bash |
| --- | --- | --- | --- |
| Module or feature | Library in `declare-function`, feature in `require`, `featurep`, and `provide` | Module names in `import` and `from … import` | File in `source` or `.` |
| Message data | Arguments to `message`, `error`, `user-error`, `format`, and `warn`, and the data argument to `signal` | Arguments to `print`, exception constructors, and standard-library logging methods | Arguments to `echo`, `printf`, and `logger` |
| Command program | Program in `executable-find`, `call-process`, `call-process-region`, `process-file`, `start-process`, `start-file-process`, and `make-process` | Program in supported `subprocess` and `os.exec*` calls | Bare command name and program after `command` or `exec` |
| Process options | Keyword values in `make-process`, `make-network-process`, and `start-process` | | |
| Tabulated list | Column labels in `tabulated-list-format` and the label in `tabulated-list-sort-key` | | |

The finding uses this format.

    vocabulary-literal variant-dispatch: FILE:LINE uses "a" outside its owning table TABLE_FILE:TABLE_LINE TABLE_NAME. Read this value through its owning table.

`measurement.code` is `vocabulary-literal`. The measurement includes `literal`, `owner` with
`path`, `line` and `name`, and `message`. With a baseline, matching uses of a literal from the
same table in one file share a subject and the bound counts occurrences. The message locates
the first use in the group and `locations` lists all affected lines.

If multiple Python or Emacs Lisp tables declare the same literal, the first declaration in path
and line order is its owner. Bash prefers a same-file table, then the first reachable Bash table
in that order.

`scope = "tree"` (the default) reports every finding. `scope = "changed"` reports a finding only when
the diff from `base` adds or changes one of its owners or, for `vocabulary-literal`, its use line.
The whole tree is still read for related owners and uses. `base` defaults to `HEAD`. An invalid
base is a check error.

This repository's own `quality-gate.toml` enables `variant_dispatch` in the `python`, `entry`, `hooks` and `elisp`
classes with `scope = "tree"`.

The same adapter reports `TRIAL`, Python only: a function whose body contains one of three exact
statement shapes, with `f` and `g` different module-level functions of the same module called on
the same first argument: `return f(x) or g(x)`; three consecutive statements in one block,
`v = f(x)`, `if v is None:` or `if not v:` whose body is exactly `v = g(x)` and which has no
`else`, then `return v`; or a `try` whose body is exactly `return f(x)` and whose only
handler's body is exactly `return g(x)`, with no `else` or `finally`. Nothing else is a
finding: other fallback chains, guards, handlers and assignments are not read. It is reported only
when the callees have the same return annotation and their names differ only in tokens that are
literals of a declared table of the same module (a format-name table). Its message is exactly:

    TRIAL variant-dispatch: FILE:LINE FUNCTION tries F then G on ARG; select the reader from the table that names the formats, by the record's declared format, instead of trying each.

Two functions that compare a kind with `"alpha"` and `"beta"` are one finding whose remedy is one
table:

    def first(kind):
        if kind == "alpha":
            return 1
        if kind == "beta":
            return 2

    def second(kind):
        return {"alpha": 1, "beta": 2}[kind]

    VSD variant-dispatch: "alpha", "beta" are listed in 2 places: pkg/app.py:1 first (function), pkg/app.py:7 second (function)
    Declare this vocabulary once, in one table, and read every per-variant difference through it.


### Parallel variants

    [checks.parallel-variants]
    adapter = "parallel_variants"
    tier = 1
    enforcement = "enforced"
    min_family = 3
    min_nodes = 20

`parallel_variants` belongs to the interface layer. Assign it to the production code
classes you want to measure. It reports one finding for each family of at least
`min_family` functions with the same shape and at least `min_nodes` body syntax nodes.
Both keys are required. Functions can share a family across files and modules of the
same language. Test files are excluded.

The reader omits each function's declaration name and uses one placeholder for
strings, numbers and docstrings. It keeps parameter names, identifiers, keywords,
and calls. Python uses `ast` and includes methods and async functions. Emacs Lisp
uses batch Emacs to read `defun` and `cl-defun`. Shell reports
`bash: parallel variants not measured`.

Each finding lists every member's `path:line` and the one-based literal positions
whose values differ. A family of three launchers can produce this message.

    build.py:1, check.py:1, ship.py:1. Differing literal positions: 2. Use one function that takes these values from a table.

The optional baseline accepts an existing family up to its recorded member count.
[Policy and finding format](docs/SCHEMA.md#parallel-variants)

### Mutation testing

The `mutation` adapter measures changed Python, Emacs Lisp, and shell functions. It replaces
`python_mutation`. Policies using the old identifier receive the unknown-adapter error.

    [checks.elisp-mutation]
    adapter = "mutation"
    tier = 1
    enforcement = "enforced"
    scope = "changed"
    base = "HEAD"
    requires = "elisp-tests"

Use `requires` to name an earlier test check. Emacs Lisp uses the required `elisp_tests`
check's ERT suite and load paths. Shell runs the required test check's suite, including suites in
another language such as Python. A declared shell suite supplies direct references under the
same rule as `shape`. A cross-language suite can establish that it reaches a shell function
in a separate copy with a function-entry probe. A shell function no test reaches is a finding.

All three languages use the changed-definition selection shared with `shape`. The gate compares
definitions by path, qualified name and the language reader's structural representation. It
selects new and changed definitions, including definitions changed by deletion. It excludes
test files and unchanged definitions moved within a file. A function may produce zero mutants
without a finding. Each mutant replaces one source span in a fresh repository copy.

#### Emacs Lisp operators

The batch Emacs reader locates operators and literals in the original source. It swaps
`<`/`<=`, `>`/`>=`, `=`/`/=` and `and`/`or`. It wraps `(eq ...)` in `not`
or removes `not` from `(not (eq ...))`. Other unary `not` calls are replaced by their operand.
The reader swaps `t` and `nil` in returned positions and increments integer literals.

#### Shell operators

The pinned shfmt Bash parser supplies spans for test operators, conditional commands, negation
and exit calls. The adapter swaps `-eq`/`-ne`, `-lt`/`-le`, `=`/`!=`, and
`-z`/`-n` in tests, swaps `&&`/`||`, drops `!`, and swaps `exit 0`/`exit 1`.

### Python mutation

    [checks.mutation]
    adapter = "mutation"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # only changed
    base = "HEAD"                         # required; the diff base
    test_runner = "unittest"              # optional; use "pytest" for pytest tests
    mutant_seconds = 10                   # optional; one mutant's test run
    function_mutants = 3                  # optional; maximum per function
    run_seconds = 300                     # optional; the whole check

Python compares definitions with `ast.dump`, including decorators. A changed function
with no matching tests receives a finding.

For each selected function, in source order, the adapter generates these mutants from a fixed
operator set:

* a comparison operator flipped to its complement: `==`/`!=`, `<`/`>=`, `>`/`<=`, `in`/`not in`,
  `is`/`is not`, in both directions;
* `and` and `or` swapped;
* a condition negated: an `if`, `while`, ternary or comprehension `if` test;
* a `return` value replaced by `None`, or `True` and `False` swapped for a boolean constant;
* one whole statement deleted, decorators included, replaced by `pass` when deleting it would
  leave an empty block;
* an integer constant `n` changed to `n + 1`, and a string constant changed to the empty string.
  A signed integer literal is one constant, so `-1` becomes `0`.

The operator label in a finding is the new spelling (`!=`, `>=`, `or`, `return False`, `n+1`,
`empty string`, ...), except that negation is `not` and deletion is `delete`. One table holds each
operator's complement and its display text. Python checks that each source splice parses as the
intended AST and compiles with `compile(source, PATH, "exec")`. Messages keep
the original line numbers and show the changed expression (`ast.unparse` of the changed node)
substituted into the original source line it came from. Lines are split only on `\n`, and the
target's span uses its UTF-8 byte offsets, so non-ASCII text, a form feed, or a Unicode line
separator inside a string before the target cannot shift the shown line. A deleted statement is
shown as `deleted: <first line of the statement's own source segment>`. At most
`function_mutants` mutants are generated per function: the first that many generated mutants
ordered by source position (line, then column), not counting a suppressed candidate.

The JSON report gives each suppressed candidate the outcome `not generated` and names the rule that
suppressed it.

* `unparsed source unchanged`: the edit leaves the syntax tree unchanged;
* `does not compile`: the mutated source fails `compile`, so the mutant is not counted as killed;
* `self-comparison`: both sides are the same plain name or the same constant, as in `x == x`;
* `constant statement`: a statement that is a bare constant, or a string that is not the first
  statement of a function body, cannot change behaviour and is not mutated;
* `only statement`: deleting it would remove the only non-docstring statement of a function body;
* `docstring`: the mutation would change the first statement's string;
* `return None`: the return is already `return None` or a bare `return`;
* `deletion removes a retained local binding` applies when deleting a statement in a module-level
  function or a method of a module-level class turns a remaining local read into a global lookup
  with no apparent fallback. The generator keeps the candidate eligible if the source indicates
  dynamic namespace access, another local binding remains, or a module or builtin binding can supply
  the value.

There is no suppression list and no baseline: a surviving mutant is answered with a test or by
fixing a generation rule here.

The test files for a function are the Python files the required `python_tests` check discovers whose parsed source names the function or imports the function's module in any form:
`import pkg.mod`, `import pkg.mod as m`, `from pkg import mod`, `from pkg.mod import name` and
`from pkg.mod import *` all select it. Module names are relative to `python_import_roots`.
In unittest mode, the copied repository root is added to the isolated interpreter's import path.
A suite with imports from other directories must make those packages importable. With no `requires`,
mutation uses the configured `python_tests` checks. With no such check it considers every
selected test-shaped Python file. A function no such file names is a finding with
`no test names it`: it has no tests, and mutation testing cannot show its tests can fail. Each
mutant is written to a copy of the repository in a temporary directory; the working tree is never
written. The mutant run, and the baseline run of the unmutated copy, get a fresh allowlisted
environment including `PATH`, `LANG` and `LC_ALL` from the gate's environment and
`PYTHONDONTWRITEBYTECODE` from the gate. Python mutation children receive the resolved tools
directory as an interpreter argument.
`PWD` points to the copied repository, and `HOME` and `TMPDIR` point to private directories
alongside it. Temporary test repositories can then use their own configuration discovery. Every `PATH` entry is resolved with `os.path.realpath` and written as
its absolute path, with an empty entry resolved as the gate's current directory; an entry inside
the source repository is replaced by the same relative path inside the copy. No other allowlisted
value is a path the gate does not set itself, and no
other variable is inherited, so no inherited path or relative traversal can reach the source
tree. An unmutated baseline is required for every changed function that has tests, including
functions without generated mutants. A baseline failure in this environment is a check error naming
the failing test. By default, the selected test files run against the original for each changed
function and against each mutant, using separate copies. The bounded runner starts
`unittest discover -s DIR -p FILE` in isolated Python, one file at a time.

Use `test_runner = "pytest"` to run ordinary pytest test functions and fixtures. Install pytest
in the same Python environment that runs the gate. This mode considers `test_*.py` and
`*_test.py` in the selected test inventory.
For each changed function, pytest can start with a smaller cohort of files or test functions.
Files with an explicit reference to the changed function rank first. Ties favor more distinct
changed symbols, then more distinct module members. The ranking qualifies references through
explicit absolute imports from the measured module. The highest-ranked files run together when
their score is positive and they form a strict subset.
It can prefer tests of a module's public entry points when they exercise a changed helper indirectly.
Direct calls through proven import bindings in unique top-level `test_` functions can narrow the
preferred cohort further using `file.py::test_name`. These selectors include all parameter IDs
for the selected functions. The full file selection runs when no smaller cohort qualifies and for
each mutant that passes the preferred tests. Within one pytest mutation measurement, original and
mutant runs use fresh copies from the same private snapshot of the repository. The measured
production and candidate test files used for selection must match that snapshot byte for byte.
Before running mutants for a module and an ordered cohort, pytest verifies a passing original in
its own copy. Later measurements of functions in that module can reuse the original evidence for
the identical cohort. Each child has the configured time limit, and the aggregate deadline covers
the snapshot, both cohorts and cleanup.

Pytest reads its configuration from the copy and starts Python's import path with the copied
`python_import_roots` in policy order, followed by the copy root when it is distinct.
Both runs must collect tests from the selected copied files, execute at least one
test, and import the measured module from the copy. The mutant must collect and execute the same
test IDs as the original. A failed assertion or explicit pytest failure in the test body kills a
mutant. A verified passing mutant survives. Empty collection, zero execution, collection or import
errors, fixture errors and per-mutant timeouts invalidate the check. Each mutant result reports
its decisive test cohort in `tests`. A suppressed mutant lists the selected original cohort.

Each run makes the check process a child subreaper (`prctl(PR_SET_CHILD_SUBREAPER)` on Linux). After
the mutant's process group is stopped, every remaining descendant the check adopted is stopped and
reaped, including a child a test started with `start_new_session=True`. A process record counts as
gone only when reading it raises `FileNotFoundError` or `ProcessLookupError`; any other failure to
read a record is a check error naming the pid and the failure. Where the subreaper is unavailable,
or the process table cannot be enumerated to confirm the adopted descendants stopped, the check is
an error naming why, never a pass or a completed run.
Runner tests check that a noisy timeout ends with SIGKILL and returns `execution == "budget"`.
That outcome establishes the absence of a cleanup error because cleanup failure takes precedence
over the timeout outcome. A separate test checks that the drain requests SIGKILL before `_reap`
and that the run reports a cleanup error when it cannot confirm the group's absence. The tests
also check that a permission failure reading a process record propagates from the reader.

`mutant_seconds` bounds one mutant's test run (default 10), `function_mutants` bounds the generated
mutants per function (default 20), and `run_seconds` bounds the whole check (default 300), covering
generation, copying, test runs and cleanup. The deadline is checked after every copy, run, cleanup
and temporary-directory removal, the last removal included, and each run gets the time remaining
after its copy. In unittest mode, a mutant that exceeds its run is `timed out` and counts as killed
only when the original tests passed within `mutant_seconds`. If the original tests fail or exceed
their own time, the check is an error. A check whose total time reaches `run_seconds` stops and
reports an `over budget` finding for each unfinished function. It records each generated mutant
that did not run as `not run (over budget)`. An invalid `base` is a check error.

A surviving mutant is one finding, value `1` against threshold `0`, with the exact message:

    mutation: FILE:LINE FUNCTION survives OPERATOR (CHANGED EXPRESSION IN ITS ORIGINAL LINE); tests run: FILES. Add a test that fails on this change, or fix the generation rule if the mutant cannot change behaviour.

The parenthetical substitutes the changed expression between the prefix of its first source line
and the suffix of its last. A deletion shows `deleted: ` followed by the statement's exact source
on its first line. For a single-line statement this ends at the statement boundary, excluding
any following statement or trailing comment. For a multi-line statement it extends to the end of
the first line. `FILE:LINE` is the original number of the first line.

For example, a weak test that only asserts the result is one of the possible strings:

    def classify(value):
        if value > 0:
            return "positive"
        return "other"

    class ClassifyTests(unittest.TestCase):
        def test_classify(self):
            self.assertIn(classify(1), ("positive", "other"))

reports the complement that takes the same branch for `1`:

    check: mutation: mutation: pkg/app.py:2 classify survives <= (if value <= 0:); tests run: tests/test_app.py. Add a test that fails on this change, or fix the generation rule if the mutant cannot change behaviour.: value 1 exceeds threshold 0 at pkg/app.py:1-3

The finding's `measurement` carries `subject` (`FILE:FUNCTION`), `file`, `function`, `operator`,
`line`, `mutated`, `outcome` and `tests`. The check's JSON `measurement` carries every mutant in
`mutants`, each with those fields plus `rule` (the suppressed rule, otherwise null), and the
`functions` count, the `test_files` considered and the `base` commit. Outcomes are `killed`,
`survived`, `timed out`, `not generated` and `not run (over budget)`. The metric version is
`mutation/1`.

### Emacs Lisp CRAP

    [checks.legacy-crap]
    adapter = "elisp_crap"
    tier = 1
    enforcement = "enforced"
    requires = "legacy-tests"                  # an earlier elisp_tests check id
    threshold = 6                              # optional; finite; this is the default
    baseline = "quality-gate-crap-legacy.toml" # optional; must name an existing file

`requires` must name an `elisp_tests` check declared earlier. Every file selected by this CRAP
check must belong to a class that also lists the required test check, so that it was instrumented.
An unknown, later or different-adapter reference, or a selected file without that instrumentation,
is a configuration error. If the required check did not pass, CRAP is `unsupported` with
`coverage unreliable: CHECK did not pass` and nothing is scored. The suite runs once; CRAP consumes
its recorded Edebug evidence.

Subjects are top-level `defun`, `defsubst`, `defmacro` and `cl-defun` forms in the selected files.
The subject is `PATH:NAME`, using Emacs `symbol-name`, and the location is the form's first line.
Other top-level forms are not subjects. Two definitions with the same identity in one file fail,
with both lines reported. A batch Emacs using the required check's `emacs` reads the source without
evaluating or instrumenting it; an unreadable form fails the check and names the file and error.

Complexity is 1 plus decisions in the body after the argument list. The table below is the
Emacs Lisp default; nested functions and lambdas contribute to their enclosing subject.
Quoted data is skipped. Each family uses the listed forms and counting algorithm.

| Family | Default forms | Decisions added |
|---|---|---|
| `branch` | `if`, `when`, `unless`, `while`, `dolist`, `dotimes`, `cl-dolist`, `cl-dotimes`, `cl-do`, `cl-do*`, `dolist-with-progress-reporter`, `ignore-errors`, `bound-and-true-p` | One per form. |
| `operands` | `and`, `or` | One per operand after the first. |
| `cond` | `cond` | One per clause, except a final `t`, `_` or `otherwise` clause. |
| `bindings` | `if-let`, `if-let*`, `when-let`, `when-let*`, `and-let*` | One per binding. |
| `handlers` | `condition-case`, `condition-case-unless-debug` | One per handler. |
| `case` | `pcase`, `pcase-exhaustive`, `cl-case`, `cl-ecase`, `cl-typecase` | One per clause, except a final `t`, `_` or `otherwise` clause; patterns are data and are not counted. |
| `loop` | `cl-loop` | One for the loop and one for each top-level conditional clause keyword: `when`, `if`, `unless`, `while`, `until`, `always`, `never`, `thereis`. |

An `elisp_crap` check may set one optional policy key, `decision_rules`, to a table of
symbol-name arrays. A supplied family **replaces** its default list; omitted families keep the
Emacs Lisp default. An empty array disables that family. The additional `loop_clauses` and
`catch_all` lists replace the default loop keywords above and the catch-all symbols
`["t", "_", "otherwise"]`, respectively. Catch-all exemption applies only to the final clause
of the `cond` and `case` families. An empty `catch_all` array counts every clause.

For example, this adds `my-branch` to the branching family while retaining its default forms:

```toml
[checks.legacy-crap.decision_rules]
branch = ["if", "when", "unless", "while", "dolist", "dotimes", "cl-dolist", "cl-dotimes",
          "cl-do", "cl-do*", "dolist-with-progress-reporter", "ignore-errors", "bound-and-true-p",
          "my-branch"]
```

Only the nine documented family/list keys are accepted. Entries must be non-empty, printable
symbol names without whitespace, and unique within each list. A form may belong to only one
of the seven counting families; move it by replacing both affected lists. Loop keywords and
catch-all symbols may overlap form lists. Invalid rules are configuration errors naming the
policy key and offending entry. The helper receives these effective rules as data and never
evaluates symbol names. Omitting `decision_rules` preserves all existing default scores.

Edebug entries are attributed to the first subject in the same physical file whose character span
contains the entry's position, including the start and excluding the end; symlinks and hard links
to the same file match, and entries outside every subject are ignored.
This includes lambda points in the enclosing subject. `points` is the sum of its entries' stop points,
and `hits` the sum reached. The adapter passes these counts to the
[shared CRAP scorer](#python-crap). A subject with no stop points is `unmeasured` and fails with
`no Edebug stop point in this definition`.

Findings use `PATH:NAME` as `subject` and unrounded CRAP as `value` in the generic ratchet; the human
report rounds to one decimal. Each finding's `measurement` contains `cc`, `points` and `hits`, and the
metric version is `elisp-edebug/1`. The measured domain is the selected files, so resolved baseline
entries and `--prune` follow the same ratchet rules as Python CRAP.

### Shell CRAP

    [checks.shell-crap]
    adapter = "shell_crap"
    tier = 1
    enforcement = "enforced"
    requires = "tests"
    threshold = 6

`requires` names an earlier `python_tests` check, and every selected file's class must list
both checks. The finite threshold defaults to 6. An optional `baseline` names an existing
baseline file. If the test check did not pass, shell CRAP is `unsupported` with
`coverage unreliable: CHECK did not pass`.

The test check runs its suite once. Its child environment sets `BASH_ENV` to a private
copy of the gate's `quality_gate/shell_trace.sh`. Each non-interactive Bash that reads
the startup file sets `PS4` to include its source path and line, directs xtrace to a
per-run evidence file through `BASH_XTRACEFD`, and enables `set -x`. The test's
stdout and stderr keep their usual output. The gate uses the traced lines of the
selected files as execution evidence.

The pinned shfmt Bash parser identifies each function as `PATH:NAME` and top-level
statements as `PATH:<module>`. Coverage is the fraction of traceable statement lines
in the subject that appear in the trace. Function declarations, blank lines and
comments are excluded. Cyclomatic complexity starts at 1.

| Construct | Decisions added |
| --- | --- |
| `if`, `elif` | One per condition. |
| `while`, `until`, `for` | One per loop. |
| `case` | One per arm, including the catch-all. |
| `&&`, `||` | One per operator. |

A selected file with no Bash trace is reported as `not measured` with its shebang if
present, including scripts run under `sh` or `dash`. Only files with trace evidence
are scored. Within a traced file, a function whose statement lines never ran has
zero coverage. A check with no measured subjects is `unsupported`.
The [shared CRAP scorer](#python-crap) reports `cc`, `statements` and `executed`.
The metric version is `shell-xtrace/1`.

### tools

    python3 -I qg.py tools fetch
    python3 -I qg.py tools fetch --lock /path/to/tools.lock.toml
    python3 -BI qg.py tools fetch --check
    python3 -I qg.py tools path ruff

`tools fetch` reads the gate's `tools.lock.toml` (or `--lock FILE`) and installs every pinned tool under
the selected cache as `NAME-VERSION/`. It uses `~/.local/share/code-quality-gate/tools` by default. It
downloads with `urllib`, verifies the archive SHA-256, extracts into a temporary directory inside the
tools directory, and computes the full tree's payload digest before moving it into place. It refuses
an archive hash or payload digest mismatch, or an unsafe archive member (absolute path, `..`, link, or
non-regular file), without installing anything. Tool names and versions must match
`[A-Za-z0-9][A-Za-z0-9._+-]*`, the install destination must resolve inside the tools directory, and a
lock table accepts only `version`, `url`, `sha256`, `payload_sha256`, `binary` and `format`.
The lock rejects unknown keys, a missing `payload_sha256`, and binary paths with empty, `.` or `..`
components, including paths with a trailing slash. Use a canonical relative path such as `bin/shfmt`.
TOML parser failures, including oversized integers and excessive nesting, exit 2 and name the lock.
`tools fetch` keeps an existing install if its payload digest matches the lock and replaces it otherwise.

`python3 -BI qg.py tools fetch --check` verifies every installed payload against the lock offline.
It accepts the same `--lock FILE` option. It traverses cache ancestors with `O_PATH` and `O_NOFOLLOW`,
so search permission is sufficient. It reads each install tree through directory descriptors and walks
it iteratively with a bounded number of open descriptors, including trees 1,000 levels deep. A symbolic
link in the cache path or in the path to the declared binary fails verification. Other links are hashed
as their target text.
The command leaves the cache untouched, and Python's `-B` flag prevents bytecode cache writes in
the checkout. It exits 0 if all installs match, 1 for a missing, unsafe, unreadable, or changed
install, and 2 for a missing, unreadable, or invalid lock. Failures identify the tool and path
or the lock file.

Once a payload matches its pinned digest, `tools fetch` removes every write bit from every directory and
file in the tree and installs it read-only, and a matching existing install is made read-only the same
way. Read and executable bits stay as the archive set them, so the payload digest does not change. A
matching install is not downloaded again, so rerunning `tools fetch` hardens an existing cache without
using the network. The payloads are read-only because the cache is shared: a process that imports from one,
such as coverage, can otherwise leave bytecode files or a `__pycache__` directory behind as the cache's
owner, and a later run as another user cannot read the altered tree. With the write bits removed, such a
process cannot add files, and any install that still matches its pinned payload keeps working. Replacing a
read-only install first restores the owner's write bit on the tree's directories and then removes it.

The lock pins Ruff, jscpd, coverage, and shfmt. The Bash parser for shell checks is shfmt `3.14.1`,
installed as `bin/shfmt` from conda-forge's `linux-64/go-shfmt-3.14.1-hfc2019e_0.conda` artifact.
The archive SHA-256 and size match conda-forge's published package record. On 2026-11-24,
`tools fetch` on main measured the payload SHA-256 from that verified archive, and
`tools fetch --check` passed on the resulting install. The archive digest establishes the version
because this build prints `(devel)` for `--version`. Debian package support has been removed.

- The Python types check pins mypy 1.18.2, the newest release whose runtime dependencies all
  have pure-Python wheels. The driver runs `python3 -I` with the verified directories for mypy,
  mypy_extensions, pathspec and typing_extensions on its import path. A later upgrade needs
  per-interpreter pins for `librt`, which mypy requires beginning with 1.19.

Every later use of a tool recomputes the install's payload digest before the tool runs or is imported:
Ruff and jscpd binaries, and the coverage package for collection and analysis. The coverage adapter
passes the effective lock's coverage version and payload digest to `covrun.py`, which verifies the
install against them before importing it, so an authorized coverage upgrade is checked by the same
descriptor in the parent and the child. A mismatch or an invalid tree makes the check `unsupported`; the
message names the tool, the install directory, and the expected and actual digests, and nothing from
that install runs. Reinstall the pinned tools with `tools fetch`
after upgrading the gate. Existing installs made before payload pinning, or with a `__pycache__`
directory, fail this verification and must be reinstalled with `tools fetch`.
Imports of the installed coverage package run with bytecode writing disabled in the gate process,
`covrun.py` and the children it starts, so a verified install stays byte-identical after use.

An archive without `format` is a tar archive. `format = "wheel"` marks a Python wheel: it is a zip, so
it is extracted with `zipfile` under the same safety rules. The wheel's install directory is what the
Python adapters put on `sys.path`; for coverage that is `coverage-7.16.2/`, and its `binary` entry
`coverage/__init__.py` is looked up inside the verified tree.
`format = "conda"` marks a conda v2 artifact. The gate verifies the pinned archive SHA-256 before
opening the ZIP with Python's `zipfile`. The ZIP must contain exactly three regular members:
`metadata.json` and matching `info-<stem>.tar.zst` and `pkg-<stem>.tar.zst` tarballs. A matching stem
can start with an underscore. The reader rejects and names ZIP members with the DOS volume-label or
directory attribute. The JSON marker requires the integer `conda_pkg_format_version` of 2 and rejects
duplicate keys and non-JSON constants. The gate uses the host `libzstd.so.1` runtime to decompress the tarballs
and checks the paths and member types reported by `tarfile`. It rejects a PAX `path` containing an
embedded NUL before writing any payload files. It discards the info tarball and
extracts only the payload with `tarfile`'s `data` filter into a temporary directory in the
user-owned cache. It omits pre-link, post-link, and pre-unlink hooks under `bin/` and `Scripts/`
and runs no package scripts or installer. The full installed tree must match the pinned payload
digest before the gate moves it into place. The extraction requires no root privileges.

`tools path NAME` prints the expected binary path, whether or not the tool is installed, so scripts can
locate the cache. An unknown tool name exits 2.

The default tools directory is shared by every repository using the gate on this machine.
Use `python3 -I qg.py --tools-dir DIR tools fetch` to select a different cache.

### preflight

    QG_AGENT=1 python3 -I qg.py preflight --policy-from /absolute/trusted --only lint clones --json
    python3 -I qg.py preflight --policy-from /absolute/trusted --only lint --history-ledger gate.jsonl

Preflight checks protected inputs and baseline bounds against a trusted policy.
It reports a partial result and makes no acceptance claim. Use a judged trusted
`check` before admitting a candidate. Preflight cannot run arbitrary command
checks or write baselines or ledger rows.

Pass `--history-ledger PATH` with the judged runner's `check --ledger PATH`
output. The gate selects the check kinds that account for at least 90% of
classified rejections in the last 14 days and replays prior failed pytest nodes
under the trusted suite definitions. Missing history reports `not measured`.
A failed item stops preflight by default. Use `--no-fail-fast` for diagnosis.

Use `--test-impact SHA256:ZIP` for supported changes, or repeat
`--test-node CHECK=NODE` to collect fresh, bounded coverage for an added or
moved definition. The tests are combined with any history nodes for that suite
and run once. Preflight reports changed Python definition CRAP from the
available evidence, including when a changed definition was not reached. It
does not silently widen to the full test suite. Pass `--diff-base REV` to select
the comparison revision if the candidate's first parent is not the intended base.

Pass `--preflight-report PATH` to a judged `check` to report rejection kinds
missed by the preflight for the same clean candidate and trusted inputs.

### check

    python3 -I qg.py check
    python3 -I qg.py check --json
    python3 -I qg.py check --base main --json
    python3 -I qg.py check --only lint clones
    python3 -I qg.py check --prune clones
    python3 -I qg.py check --prune clones --prune verification
    python3 -I qg.py check --prune all
    python3 -I qg.py check --prune all --policy-from DIR
    python3 -I qg.py check --policy-from DIR
    python3 -I qg.py check --policy-from DIR --allow-protected ruff.toml

`check` runs `inventory` and `hygiene`, then `module-contracts` if enabled, followed by the
remaining configured checks in policy order. It prints progress on stdout and failures on stderr.
When inventory fails, hygiene still runs, and the subsequent checks report that inventory blocked
them. A malformed module declaration or a missing map for an enabled check exits 2 before checks start.

Enable `module-contracts` with `[checks.module-contracts]` and a `[modules]` table. The check
validates ownership over every inventoried code file using the effective policy.
One optional module can declare `residual = true` to own all inventoried code files that match
no module's `files` patterns. Explicit matches in multiple modules still reject the map. See the
[module declaration schema](docs/SCHEMA.md#module-contracts-and-consumer-cutover).
The inventory includes present tracked and staged files and nonignored untracked files. Gitlinks and
non-code files are outside the ownership set. A direct cross-module edge must target an entry point
of a module that the source module allows. Ownership, edge and required extraction failures reject
with exit 1. The check validates ownership even for code without a supported extractor. A valid map
with zero or one module requires no extraction. With two or more modules the gate extracts the
graph for the full owned-code tree on every scope, including an empty targeted diff. The extractors
cover Python, Emacs Lisp and shell. Emacs preparation and reader errors block the contract.
`worklist` runs its selected configured checks and omits `module-contracts`.

Bare `check` requests targeted verification against the local merge base with `main`.
`check --base REV` selects another reference for that merge base. Git resolves and pins
the reference before checks run. The resulting path union includes changes committed since
the merge base, staged and unstaged changes, both names of a move, and inventory-visible
untracked files. A valid reference with no available merge base widens verification.
An invalid explicit reference is a usage error.

`check --full` requests full verification. The Makefile and CI use this flag.
`make check DIFF_BASE=REV` also passes `--diff-base REV`.
Targeted runs measure the current inputs on every invocation. Checks with a
configured changed-file scope measure the judged selection. Inventory, hygiene,
dependency checks, and other corpus-wide rules measure their current corpus.
Commands, test suites, coverage, Emacs lint batches, and the pinned clone detector
run over their ordinary inputs. This work still runs when the targeted path union
is empty. The result keeps `scope: targeted` and reports its widening reasons.

The [gate delta acceptance cases](docs/GATE-DELTA-CASES.md) exercise coverage,
corpus membership, runtime inputs, dependency binding, and input identity changes.

`--diff-base REV` identifies the change judged by diff-sensitive checks in either
complete scope. When the flag is omitted, the effective policy
supplies each check's judged base. `--base` sets the scope reference independently.
The debt order uses the same override and defaults to HEAD on a dirty tree. With baseline or advisory
checks and no judged base on a clean tree, the result says the rule was not measured. When findings
fail in multiple layers, the check summary identifies the first failing layer and names the later
layers whose findings wait for it. Both complete scopes evaluate every tier obligation. A targeted pass has the same
decision as full verification with the same current inputs, judged change, and ratchet
evaluation date. Trusted full verification requires an explicit `--full` run in the trusted
runner with `scope: full` and a decision of `accepted` or `accepted_with_exceptions`.

When a finalized check has a resolved base, `change_cost` reports additions and removals
from that commit to the candidate revision. It counts lines, definitions, files, modules,
outgoing import edges, policy keys, environment reads, and tool pins.
The check prints a single `check: change cost:` line with the nonzero counts. The JSON
result includes zeros and a reason for each unavailable measurement. Cost is review
information and has no effect on check outcomes, the decision, or the exit code.
See [change cost in the result schema](docs/SCHEMA.md#change-cost) for base selection
and counting rules.

A rejected run's stderr summary lists only its **root** failures. A failure is a consequence when the
gate itself can name its cause: an unsatisfied check whose dependency is unsatisfied, or an
unsatisfied obligation for which at least one of the class's checks declares the tier's required
evidence and every such candidate check is unsatisfied. A check's dependency is its `requires`
check; a test-measuring check without `requires` depends on every earlier check that produces
`tests` evidence. An obligation with no candidate check is a root, because that is a policy gap.
Chains resolve to their roots, and a consequence can name several, deduplicated in summary order:
the order of the checks in the policy.
The rule is decided from the policy and the results' satisfied status, never from message text.
The final line `check: failed (...)` names the roots in the usual order. When consequences exist, the preceding line is
`check: consequences (ENTRY because CAUSE[, CAUSE...]; ...)`, where each entry is spelled as the
summary spells it and `CAUSE` is a root check id. A consequence still rejects and still exits 1.

`check --only CHECK [CHECK ...]` runs inventory, hygiene and module contracts if enabled, then the
selected checks and their requirements in policy order. It remains partial when combined
with `--base`, which records the scope reference for diagnostics. The suite runner
uses the policy's configured arguments in both cases. An unknown or repeated check id
is a usage error. `--full` excludes `--only` and `--base`. `--only` also excludes
`--prune` and `--policy-from`. Pruning uses complete measurements and reports `scope: prune`,
including when combined with `--full`.

Add `--ledger PATH` to a `check` invocation to append a single JSON Lines record
of the checks reached, their evidence, and the final decision. A check's validated `test_results`
array appears identically in check JSON and the ledger. Each row gives `position`, `id`,
`outcome`, `duration_seconds`, available `cpu_seconds`, worker and timing metadata, and sampled RSS.
`test_resources` carries the run and worker peaks and the two test rankings. ERT also reports
`expected` and includes `condition` for
unexpected results. An empty array means zero validated terminal occurrences. Checks with
unavailable evidence or opaque test commands omit the field. A relative path
is resolved from the directory where you invoke the gate, independently of
`--repo`. Its parent directory must already exist. See the
[check ledger schema](docs/SCHEMA.md#check-ledger-file) for record fields and
failure behavior.

Gate-authored Git inspection suppresses optional Git writes, including index
stat refreshes. This guarantee excludes the opted-in ledger append, explicit
`--prune` writes, policy checks and their subprocesses, Git-configured external
helpers, partial-clone lazy fetching, and concurrent writers.

`check --json` writes exactly one JSON result to stdout and sends all human-readable lines to stderr.
The result schema is `3`; a `--policy-from` result is schema `4` and adds `trust` (see below). Its
top-level keys are `schema`, `gate_version`, `revision`, `dirty`, `policy_sha256`, `decision`,
`checks`, `obligations` and `prune`; a `decision = "error"` document also has `error`, and a
`check --only` document has `selected`.

`checks` contains inventory, hygiene, module contracts if enabled, and the remaining configured
checks, in that order. Each check has `id`,
`kind` (`inventory`, `hygiene`, `module-contracts` or `check`), `tier` (null for built-ins), `enforcement`, `adapter`,
`evidence` (the evidence names the adapter produces), `metric_version`, `execution`, `outcome`,
`satisfied`, `caused_by`, `duration_seconds`, `budget_seconds`, `diagnostics`, `findings`,
`resolved_baseline_entries`, `unmeasured_baseline_entries`, `location_coverage` and `reason` (a structured explanation of
a non-passing adapter verdict, null otherwise); a measuring check may also carry a `measurement`
object (for example `{"tests": 12}`). Any adapter can report its measured tool identity as
`tool`, an object with string `name` and `version` fields; it is absent when no identity is reported.

`module-contracts` reports complete ownership, extraction and interface findings in `findings`.
A `module-interface` finding includes the file edge with its line and kind, both module owners,
the failed conditions and the destination's sorted public entry points. If inventory failed,
the contract has `caused_by = ["inventory"]`.

`execution` is `completed`, `budget` (a budget expired), `signal` or `error`.
The adapter's raw `outcome` is `pass`, `fail`, `not_applicable`, `unsupported` or `error`.
Later tier-3 adapters add `proved`, `no_counterexample` and `unknown`. `satisfied` is true when the
policy obligation is met after baselines and enforcement: a finding inside a valid baseline keeps
`outcome = "fail"` and sets `satisfied = true`. Advisory checks do not block the whole-tree
judgement. Missing evidence is `unsupported`, never `pass`. The policy checks have one wall-clock
run limit: the sum of every check's configured budget (command, Python test and Emacs Lisp checks use
their configured budgets; clone, CRAP and verification checks each have 600 seconds) plus a
300-second allowance. After successful inventory, enabling module contracts with at least two
declared modules adds 600 seconds for contract extraction and edge evaluation. The contract
reports that budget when it attempts extraction. The allowance covers in-process analysis over bounded input and keeps the
backstop from racing a subprocess budget, which must end its check and never the run. The check loop
arms one timer before the first check and restores the previous `SIGALRM` handler after the last,
releasing test evidence in between. A run that exceeds the limit ends with `decision = "error"`
(exit 2) and a message naming the limit, the current check and step; a subprocess still running at
that point is killed with its process group.

A gate run creates one private `qg-run-*` scratch root under the caller's `TMPDIR` or the system
temporary directory. Python temporary files, child `TMPDIR` values, and batch Emacs native
compilation output stay in that root. The gate holds an exclusive lock on the root from creation
through removal after success, failure, `KeyboardInterrupt`, or `SIGTERM`. Each run also collects
unlocked roots older than six hours and reports the number of roots and disk bytes removed on stderr.
Atomic output publication uses the destination filesystem when it differs from the scratch root's
filesystem. The ledger uses unnamed staging on filesystems that support it.

`diagnostics` carries `argv`, `exit_code` or `signal`, `output_bytes`, `output_tail` (at most 4 KiB),
`output_truncated` and, when execution failed, `error`. Every subprocess the gate starts (git
enumeration and identity, command checks, jscpd and test runs) uses one bounded runner: it starts in its
own process group, is terminated at its own budget and is reaped. The budget is the smaller of the
requested seconds and the current check's remaining time. At a check's budget it sends SIGTERM to the
group followed immediately by SIGKILL; a subprocess outside a check has a five-second grace before
SIGKILL. An interrupt that ends the run kills the group immediately and reaps the leader while it
waits, so the leader's unreaped zombie never keeps the group looking alive. That wait is bounded: when
a normal run's group cannot be shown gone within one second, the run still returns, with
`execution = "error"`, `timed_out = true` and an `error` that says cleanup did not confirm the group
gone. An interrupt is always re-raised; if its cleanup cannot be shown gone, the interrupt carries a
note naming the process group and saying the cleanup was not confirmed, and the runner prints that
note on stderr. Cleanup therefore never succeeds silently. A group whose remaining members are all
zombies counts as stopped, because a zombie cannot run and a container's PID 1 may never reap it.
Termination and reaping can add a small amount of time after the budget. Check output is captured
up to 1 MiB; later bytes are counted and discarded. A consumer therefore never has to parse stderr to
learn why a check failed.

A `--only` result's `selected` lists the selected check ids in policy order, including
prerequisites. Every finalized partial run lists all unevaluated class and tier pairs in its
`obligations` array and text summary, including when a check rejects the run.

A finding has `subject`, its raw `value`, `bound` (or null when no baseline entry exists), `threshold`,
`baseline_reason` (or null), `covered_by_baseline`, `blocking`, `location`, `locations` and `expired`; baseline
errors carry `error`. Python CRAP findings carry `cc`, `statements`, `executed` and `excluded_lines` in
`measurement`; Emacs Lisp CRAP findings carry `cc`, `points` and `hits`. Unrounded values are compared: exactly at a bound passes, and a value `0.1` above the
bound fails.

Test failure findings use value `1` and threshold `0` and are blocking, with no baseline.
Their display location is `unittest` for Python or the configured suite path for ERT.
Source spans are unavailable, so `locations` is null. Failure details stay in the check's log.

### Fixed debt burn-down order

The gate uses the same order for every repository.

1. **Elimination** (`dead_code`). Deleting unused code shrinks everything the later layers measure.
2. **Architecture** (`module_contracts`, `module_graph`, `module_tree`, `tree_edges`, `surface_owner`). Module boundaries decide where code lives and which module owns an external operation.
3. **Interface** (`variant_dispatch`, `env_surface`, `untyped_interior`, `clones`, `names`). This layer measures variants, inputs, duplication and names.
4. **Shape** (`shape`, `speculative_generality`, `domain_model`). Function boundaries and signatures determine the units measured by detail checks.
5. **Detail** (CRAP, verification, comments, source characters, Emacs lint and the other debt-capable adapters). These checks measure the code left after the earlier fixes.

When `dead_code` selects Python source files and measures zero definitions, it reports
`not measured` with the reason and rejects the gate run.

Run a [debt-cleanup session](#debt-cleanup-session) for the active layer.
The active layer is the first with stored baseline entries or advisory findings. Layer order
uses the base revision's policy, baselines, and advisory findings. A later layer's reductions
can land once earlier debt has cleared at the base. Test runners and secrets
are correctness checks. A command check with a baseline or advisory enforcement declares its
layer in policy.
[Layer ledger and order rules](docs/SCHEMA.md#fixed-debt-burn-down-order)

### Debt-cleanup session

Use one train for a group of compatible fixes from the active layer.

1. At the admitted base, run `qg.py worklist --json`. Record a packet or time
   budget and the ranked subjects each packet addresses. A packet is a commit
   or a short commit range based on this same base. Close the train when the
   active worklist is exhausted or its recorded budget is reached.
2. In each packet's checkout, run:

   ```sh
   python3 -I qg.py preflight --json --policy-from TRUSTED --diff-base BASE
   ```

   Replace `TRUSTED` with the trusted policy directory and `BASE` with the
   admitted base commit. Keep both fixed for the entire train and pass the
   history and coverage evidence available to your runner. Return a failed
   packet with its check and subject. Prechecks can run concurrently where the
   host permits.
3. Start a disposable branch at the base. Apply the passing packets in
   worklist order, with one invocation per packet:

   ```sh
   git cherry-pick BASE..PACKET_HEAD
   ```

   Use the packet's last commit as `PACKET_HEAD`. If a conflict occurs, run
   `git cherry-pick --abort` to drop the entire attempted packet and record it
   for a later train. Keep the original packet ref.
4. Commit the composed tree and preflight it once against the same snapshot.
   A failed composition is returned for rework before a judged run.
5. Judge the clean composed candidate with one trusted check:

   ```sh
   python3 -I qg.py check --full --json --policy-from TRUSTED --diff-base BASE
   ```

   Pass the composed preflight with `--preflight-report` if you record escapes.
   Once the judge accepts, run `qg.py check --prune all --diff-base BASE` once. Use the
   same trusted snapshot for the prune when the installed pin supports trusted
   pruning. If required proofs depend on the snapshot, defer pruning until
   trusted pruning is available. Land through the normal admission path,
   including verification of the pruned bytes when they change.
6. On a judged rejection, intersect each blocking finding's source paths or
   failed test's repository path with each packet's changed paths. Drop all
   packets implicated by any finding and rebuild the remaining train from the
   same base. Run the composed preflight again before re-judging. If any
   blocking failure has no provable packet owner, land nothing and report the
   unmatched finding. Preserve the exact rejected receipt and the original
   packet commits.

See [train evidence and rejection attribution](docs/SCHEMA.md#debt-cleanup-session-evidence)
for the fields that support that decision.

### worklist

    python3 -I qg.py worklist
    python3 -I qg.py worklist --json
    python3 -I qg.py worklist crap
    python3 -I qg.py --repo /path/to/repo worklist crap elisp-crap

`worklist` ranks debt in the active layer by default.
With check IDs it covers the specified checks.
Each selected advisory check also reports its findings. For
each selected check it runs the check and every check it requires, with each prerequisite before
the check that needs it, using the same policy order and producer selection as `check`: every
earlier test producer verification needs (all of them when `requires` is omitted), with every
`python_crap` check listed before verification. The checks run in the repository itself, as with `check`,
and may write what `check` writes.
The worklist no longer runs its checks in a temporary copy.

The report lists every `max` baseline entry whose
bound is above the check's threshold, ranked by churn times the current measured value, highest first.
Churn is the complete number of commits `git log --follow` reports for the file in the finding's
location; the filename is treated literally. A row gives churn, bound, current value, churn x value,
subject and location. Unrounded values are compared; the human report displays them to one decimal.

Alongside that debt, the report lists each measured `min` entry's bound, current value and slack
(current value minus bound). These floors do not need a source location or a churn count. `--json`
adds a `slack` array containing `check`, `subject`, `bound`, `value` and `slack` for each floor;
the existing `rows` for `max` entries are unchanged.

The ratchet distinguishes entries outside the measured domain from subjects absent from a completed
measurement. A missing `max` subject outside the domain is a note reading `unmeasured`; an absent
subject is a note reading `no longer exists`. A floor outside the measured domain is a note reading
`not measured`. A finding whose file Git cannot follow is a note reading `churn not measured`.
`--json` writes one machine-readable document of rows and notes; its schema is in `docs/SCHEMA.md`.

The command exits 0 after writing the report. It exits 1, ranking nothing, when a selected check or one
it requires does not pass, or when Git fails or its output is truncated; the error names the problem. It exits 2 for an unknown or repeated check id, or a check with no baseline
or threshold, unless the check is advisory.

### debt

    python3 -I qg.py debt
    python3 -I qg.py debt --json
    python3 -I qg.py --repo /path/to/repo debt --revision HEAD~5

`debt` reports stored baselines and the findings of advisory checks. It reads the working tree by
default. With `--revision REV`, it reads policy and baseline contents from Git and measures advisory
checks in a temporary checkout of that commit. A policy with no advisory checks requires only policy
and baseline reads. Advisory checks run their prerequisites to measure findings.

The human report names the active layer and gives a count for each baseline. The JSON result
has an ordered `layers` ledger and `active_layer`, which is null when the ledger has no debt.
Its baseline summary lists the maximum bounds that still excuse a finding.
A read, parse or staging failure reports the affected input and exits 2 with no result on stdout.
[Debt result schema](docs/SCHEMA.md#result-debt---json)

### Locations

The `python_crap`, `mutation`, `variant_dispatch`, `elisp_crap` and `clones` adapters provide
complete locations: respectively the entire function range (including Python decorators), the mutated
function's range, every owner range of a vocabulary and a trial reader's caller, and both ranges of
every clone in a fingerprint group.
CRAP's module subject uses the span from its first to last outside-function node; that conservative
span can include intervening functions. Verification supplies every inline and file-wide suppression
line, one location per directive, but its test-count metrics have no source location. Command checks,
Python test results, inventory and hygiene have no complete source locations.

Each result's `location_coverage` is `complete`, `partial` or `none`. A finding's `locations` is an
array of `{path, start_line, end_line}` ranges, or null when its locations are incomplete.
`covered_by_baseline` describes the whole-tree ratchet.

`obligations` has one entry per effective policy code class and required tier with `class`, `tier`,
`status`, `required` (the evidence names the tier demands), `checks`, `caused_by`, and `reason`.
On a full run, the status is `satisfied`, `exempted`, or `unsatisfied`, `checks` lists the checks
that counted, and `reason` is the exemption's reason or null. On a partial run, every pair including
configured exemptions has `status: "not_evaluated"`, the tier's `required` evidence names,
`checks: []`, `caused_by: null`, and `reason: "partial run"`. Preflight error documents have an
empty `obligations` array.
Tier 1 needs a satisfied
enforced check producing `tests` evidence with at least one executed test, so a lint-only class leaves
tier 1 unsatisfied and rejects. Tier 2 needs `properties` or `fuzzing`; tiers 3 and 4 reserve
`bounded` and `proof`. No version-2 adapter produces those evidence names yet, so a required tier above
1 is exempted by a `[[not_applicable]]` entry until its adapter lands.

Every check and every obligation carries `caused_by`: the list of root check ids for a consequence, or
null for a root and for a satisfied entry. A satisfied check has null there even when it has a
`requires` check.

`prune` reports `requested` (the supplied ids or `all`), `performed` and `reason`. Repeat
`--prune ID` to select baselines by check ID, or use `--prune all` to select every configured baseline.
Selected bounds tighten in the active layer. The gate reports measured improvements in later layers
that must wait. Each selected check must be satisfied, and `all` also requires every other check to be satisfied.
The gate validates the entire request before writing, so a failed check refuses all requested prunes.
The gate requires successful check execution and candidate identity sampling before writing any baseline.
An unknown id or a check without a baseline exits 2. A refused or failed prune makes the command exit 1
and leaves `decision` reporting the gate evaluation. If a write itself fails, earlier writes in the
same request may already have completed. Trusted prune uses the policy and proof declarations
from `DIR` and writes only the candidate baselines. JSON lists each deferred improvement's
check ID and layer under `prune.deferred`.

When comparing layer order against a Git revision, the gate compares enforced base checks by
layer and by the bounds stored in their baseline files. It reads the metric version from the
base baseline header. When both checks have baselines and their metric versions differ, the gate
skips every bound for that check and lists its `id`, `base_version`, and `head_version` in
`layer_order.metric_changes`. A metric change itself leaves the layer-order status unaffected.
The gate compares bounds as usual when the versions match. Adapter-specific keys on enforced
base checks are needed only when an advisory check uses them to run at the base. The gate fully parses base
advisory specs and measures the checks that load using files at that revision. It drops advisory
checks with spec load errors and checks whose adapters are no longer registered, listing each
check and its reason in `layer_order.removed_checks`. A load error in the remaining base policy,
including an invalid adapter, layer, enforcement or baseline key or an unreadable baseline header,
sets `layer_order.status` to `not_measured` and appears in `layer_order.reason`. The working tree
and `--policy-from` policies are validated in full.

The decision is `error` (exit 2) for invalid policy, usage or configuration, when the run exceeds
its limit, when the run directory cannot be removed, or when a test check cannot remove its temporary
suite directory, `rejected` (exit 1) when
inventory, hygiene, module contracts, any enforced check or any obligation is not satisfied,
`partial` (exit 0) when a run scoped by `--only` satisfies its built-ins and enforced
checks, and `accepted_with_exceptions` (exit 0) when every obligation and enforced check is
satisfied but at least one finding passes only through a baseline entry or an advisory check does
not pass, and `accepted` (exit 0) otherwise. A partial run evaluates no obligations. The checks
that ran and the layer-order rule determine its rejection. With `--json`,
usage errors (unknown options, bad arguments) still write one error document with `decision = "error"`
and exit 2. An argument containing NUL is a configuration error.

### Trust root

`check --policy-from DIR` evaluates the working tree against the policy, baselines, tools lock and
`[protect] paths` from an absolute path to a trusted directory instead of the candidate's copies. The
directory is an extracted tree outside the candidate; it is the only trusted source. Any other value,
including a revision or a relative path, is a usage error naming it. A missing directory or one inside
the candidate root is also a usage error. The gate reads the trusted files with plain file reads, never
follows a symlink inside `DIR`, and reads nothing from the candidate's `.git` for them. Make the copy
outside the candidate and make it read-only:

    git -C TRUSTED_REPO archive REV | tar -x -C DEST
    chmod -R a-w DEST

A candidate cannot commit a protected change the trusted gate did not apply. An unauthorized
candidate baseline edit can only tighten: a removed `max` entry takes effect, and a removed `min`
floor keeps the trusted entry. An entry that tightens one field and loosens another takes effect only
in the tightened field, so the loosened part is not applied. A baseline whose every candidate entry is
at least as strict as its trusted entry in every field is `tightened` and does not block; one whose
added or loosened entries, or malformed content, the run did not apply is `blocked` and lists the
unapplied entries in `ignored_entries`, and so is a byte change with identical entries, such as a
comment, which has none. An unauthorized change to the policy, the tools lock or any other
protected path makes the decision `blocked` (exit 1) too, naming the path, while `--allow-protected
PATH` accepts a reviewed replacement and reports it as authorized. With an authorized policy, only that
policy is checked against the candidate's files; the trusted policy then sets only the protected scope.
A policy that names a baseline file the candidate lacks is refused (exit 2) naming the check, the key
and the repository-relative path, with or without `--allow-protected` for that file, as it is without a
trust root; an authorized candidate policy that removes the key may delete the file in the same change.
Protected candidate files must be reached without following a symlink. The trusted directory compares
files and globs only, so the caller checks a submodule pin. The gate records protected-input, tool-payload
and gate-program identities before the checks and again after them, re-enumerating the protected scope
(including ignored untracked files); an added, removed or changed protected path makes the decision `error`
(exit 2). A trusted prune validates that identity before making any baseline writes.
It refuses to run from a gate program inside the candidate root. A trust result reports `trust.path`
and `trust.digest`. The full contract is [`docs/TRUST.md`](docs/TRUST.md); the result fields are in
[`docs/SCHEMA.md`](docs/SCHEMA.md). Test-process measurements are trusted, and a consumer's pinned gate
commit is a candidate input until its submodule path is handled by the caller. See the
[out-of-scope limits](docs/TRUST.md#out-of-scope) and their mitigations.

Install the local pre-push hook with `make install-hooks`. It sets this repository's
`core.hooksPath` to `scripts`. For a push to `main`, the hook uses the destination's
advertised commit as the base. For other refs it uses the local
`refs/remotes/<remote>/main`. It runs the candidate's `make -k check` with
`DIFF_BASE` set to that commit, in a temporary detached worktree for each pushed
commit. A missing base or a failed check refuses the push. The owner approves
the CI run in GitHub.

### History

```toml
[history]
commits = 500
```

The top-level `[history]` policy table adds a report to the `history` field in the gate result.
The report reads the measured revision's first-parent history with one `git log --numstat --no-renames`.
The required positive integer `commits` sets the window. A measured report has `status: "measured"`,
a `range` with the inclusive `newest` and `oldest` commit IDs and the actual `commits` count,
and `follow_renames: false`. History stays with literal paths across renames.
Short and shallow checkouts use the commits available locally. Git presents the shallow boundary
as a root diff. Merge commits use the diff against their first parent.

An omitted `[history]` table gives `status: "not measured"` with `reason: "the policy declares no [history]"`.
Git and parsing errors also give `status: "not measured"` and record the `reason` and Git `command`
(argument array). History is independent of the gate decision.

The `files` object is keyed by path. Each value has `revisions`, `added` and `deleted`.
Binary paths count toward revisions and contribute zero lines. Each `functions` row carries
the CRAP subject's `path`, `subject`, inclusive `start_line` and `end_line`, and its churn counts.
History walks the span backward through zero-context diff hunks. Insertions and deletions outside a span
can shift it without increasing its revision count. An intact span Git reports as removed and reinserted
keeps its old location when the removed match is unique. A change inside a span counts once per commit.
The row counts overlapping added lines and deleted lines from the overlapping hunks. Its `stopped` field
is null while mapping can continue, or gives the `commit` and `reason` when mapping ends.
Uncommitted edits can shift or end mapping and contribute no committed churn. A null stopping commit
identifies such an edit. Select CRAP checks to include function churn in a partial run.

Coupling uses four optional integer keys.

| Key | Default | Meaning |
| --- | --- | --- |
| `min_revs` | 5 | Minimum eligible revisions per file. |
| `min_shared_revs` | 5 | Minimum eligible revisions shared by the pair. |
| `min_coupling` | 30 | Minimum coupling degree, from 0 to 100. |
| `max_changeset_size` | 30 | Maximum file count for an eligible commit. |

The degree is `floor(100 × shared revisions / mean(file revisions))`. Changesets over the size
limit are excluded from both parts of the coupling calculation. The report records the number skipped
in `skipped_large_changesets` and includes those changesets in churn. Each `coupling` row gives
the `left` and `right` paths, `shared_revisions` and `degree`. See the
[history measurement fields](docs/SCHEMA.md#history-measurement).

The `shared-files` check was removed because it measured which files were committed together
and could block fixes to module boundaries.

### Repository map

```sh
python3 -I qg.py map RESULT.json --output repo-map.json
```

Save a `check --json` result to supply `RESULT.json`. The map command also works outside a
checkout and writes to stdout by default. An unreadable or invalid result exits 2 and names the
input file. This repository's `make check` maps the JSON from its full gate run and fails if
the map refuses it.

The `repo-map/1` snapshot records the revision, dirty state, policy digest, decision, run scope,
diff base, failed checks, and checks whose evidence is missing. It preserves unresolved edges,
global layer debt, clone groups, and the baseline entries reported by the result. Its
module → file → function tree carries findings with source spans and measured CRAP, cyclomatic
complexity and coverage. The map reads measurement fields declared by each adapter. Paths and
messages are literal JSON strings.

Each check's `findings` array supplies its finding total. A finding appears once per distinct
file it names and once per function overlapping any of its spans in that file. Findings without
locations appear in `unlocated_findings`. The result's blocking and baseline flags set each row's
`kind` to `blocking`, `baselined`, or `measurement`. For rows without those flags, the check's
raw failure verdict identifies a problem, including findings from a failing advisory check.
Files and modules report counts by kind. A finding contributes once to each module it touches,
and to its check's layer count for each owning module. Files with no owner go under
`unassigned`. The saved result supplies file paths from ownership, graph evidence, selections,
changed paths, and finding and function locations.

The `plan` lists the gate's layers in order and marks each `done`, `active`, or `waiting`.
Check entries report counts and reasons for failures and baseline debt. A check that could not
measure reports the gate's reason, such as the need for a diff base. The active layer has a ranked
worklist, and each check shows up to five top items. The plan uses the worklist's churn × current
value ranking. Fresh results save the complete rename-following churn for those items. Older
results can supply churn from their saved history window, which the plan identifies.

History overlays apply to file paths already evidenced in the snapshot.
File and function nodes have a `churn` overlay with `revisions`, `added` and `deleted`. Function
churn also exposes `stopped`, which names the commit and reason if mapping ended early. The
`hotspot` overlay has a raw `score`, calculated as function revisions × cyclomatic complexity
or file revisions × the sum of its measured function complexities. The snapshot records both
formulas in `hotspot_formula`. In `edges`, history coupling pairs carry `source: "history"`,
`left`, `right`, `shared_revisions` and `degree`. Module graph pairs carry `source: "module_graph"`,
`from`, `to` and `count`. The `module_graph_edges` field is an array when at least one graph
check recorded an edge measurement. An empty array means those measurements found zero edges.
When no graph check recorded edges, the field has `status: "not measured"` and a `reason`
naming any graph checks in the result and their outcomes. The snapshot lists graph checks
missing edge measurements in `not_measured`, including when other checks contributed edges.
Without a history measurement,
both overlays have `status: "not measured"` and give the reason. A hotspot also requires measured
complexity. See the [repository map field reference](docs/SCHEMA.md#repository-map).

### Exit codes

* `0` - the command passed, possibly with exceptions;
* `1` - a check failed, an obligation was unsatisfied, a missing tool made a check unsupported, a
  baseline was malformed, a requested prune was refused or failed, or a trust run is `blocked` by an
  unauthorized protected path;
* `2` - missing or invalid configuration (including a `baseline` key naming a file that does not
  exist, a baseline header that does not match the policy, or two checks sharing a baseline path),
  invalid command line, a repository that is not the top level of a
  git work tree, an unknown inventory class or check id for pruning, a malformed tool lock, a missing
  `--policy-from` trusted directory, a trusted directory inside the candidate, a gate program inside
  the candidate, a protected input, tool payload or gate file that changed during the run, a run or
  test temporary directory that cannot be removed.

## Configuration

`quality-gate.toml` is read with `tomllib`. A missing file or an invalid value exits 2, naming the
file, the key, and expected versus actual. Unknown keys anywhere are configuration errors naming the key
and the allowed keys. The complete shape is:

    schema = 2

    [code]
    patterns = ["*.py", "*.sh", "*.el"]   # fnmatch on the repository-relative path
    shebangs = ["sh", "bash", "python*"]  # fnmatch on the first-line interpreter basename, after env

    [modules.application]
    files = ["*"]
    entry_points = []
    allowed_dependencies = []

    [hygiene]
    max_bytes = 10485760                  # optional; this is the default

    [levels]
    required_tiers = [1]                  # optional; must contain 1; this is the default

    [classes.python]
    code = true                           # may hold code files
    description = "Python programs and tests"
    checks = ["lint", "clones", "tests", "crap"]  # ids of [checks.ID] tables

    [classes.test]
    code = true
    description = "Python tests"
    checks = ["lint", "clones", "tests"]

    [classes.config]
    code = false
    description = "Configuration and pinned data"

    [checks.module-contracts]
    adapter = "module_contracts"
    tier = 1
    enforcement = "enforced"

    [checks.lint]
    adapter = "lint"
    tier = 1                              # 1-4
    enforcement = "enforced"              # enforced or advisory

    [checks.clones]
    adapter = "clones"
    tier = 1
    enforcement = "enforced"
    min_tokens = 50                       # optional; this is the default
    baseline = "quality-gate-clones.toml" # optional; must name an existing file

    [checks.source-chars]
    adapter = "source_chars"
    tier = 1
    enforcement = "enforced"
    scope = "all"                         # optional; all or changed
    base = "HEAD^"                        # optional; used with changed
    include_untracked = true              # optional; used with changed
    # allow = ["tab", "lf", "crlf", "form-feed-at-line-start"]
    # deny = ["nul", "bare-cr", "esc", "del", "c1", "bidi"]
    baseline = "quality-gate-source-chars.toml"  # optional; must name an existing file

    [checks.tests]
    adapter = "python_tests"
    tier = 1
    enforcement = "enforced"
    run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"
    skipped_pattern = "skipped=(\\d+)"  # optional; one capture group
    budget_seconds = 900                  # optional; this is the default

    [checks.crap]
    adapter = "python_crap"
    tier = 1
    enforcement = "enforced"
    requires = "tests"                    # an earlier python_tests check id
    threshold = 6                         # optional; finite; this is the default
    baseline = "quality-gate-crap.toml"   # optional; must name an existing file

    [checks.shape]
    adapter = "shape"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # optional; changed or tree
    base = "HEAD"                         # required; the diff base
    crap_check = "crap"                   # required; the id of a python_crap or elisp_crap check
    max_chain = 6                         # optional; this is the default
    clone_min_tokens = 30                 # optional; 20-49; this is the default
    clone_similarity = 0.95               # optional; 0.5-1.0; this is the default

    [checks.mutation]
    adapter = "mutation"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # only changed
    base = "HEAD"                         # required; the diff base
    mutant_seconds = 10                   # optional; this is the default
    function_mutants = 20                 # optional; this is the default
    run_seconds = 300                     # optional; this is the default

    [checks.variant-dispatch]
    adapter = "variant_dispatch"
    tier = 1
    enforcement = "enforced"
    scope = "tree"                        # optional; tree or changed
    base = "HEAD"                         # optional; used with changed

    [checks.verification]
    adapter = "verification"
    tier = 1
    enforcement = "enforced"
    requires = "tests"                    # optional; an earlier test-producing check
    baseline = "quality-gate-verification.toml"  # optional; must name an existing file

    [protect]                             # optional; used only with --policy-from
    paths = ["ruff.toml", "Makefile", ".github/workflows/*.yml"]

    [[not_applicable]]
    class = "python"                      # a configured class
    tier = 2                              # a required tier it has no evidence for
    reason = "tier 2 has no adapter yet"  # non-empty

    [[rule]]
    pattern = "*.py"                      # fnmatch on the repository-relative path
    class = "python"
    reason = "Python source and tests"

    [[rule]]
    pattern = "*.toml"
    class = "config"
    reason = "configuration and baselines"

This example is a shape, not a universal inventory: delete a rule if your repository has no matching
file, and add a rule for every other file it does have (for example a README, a Makefile, or a baseline).
The configuration file itself is enumerated, so it needs a rule too.

Notes:

* `pattern` is matched with `fnmatch.fnmatchcase` against the repository-relative path. `*` matches
  slashes too, so `*.py` matches Python files at any depth.
* Every enumerated file must match exactly one rule, and every rule must match at least one file.
* With module contracts enabled, every inventoried code file must match exactly one declared
  module. Module `files` patterns use the same case-sensitive repository-relative matching as inventory rules. Every module pattern
  must match code, and multiple patterns may match the same file within one module. Entry points
  are exact owned code paths. Dependency allowances name declared modules. Use an explicit empty
  `[modules]` table for a code-free tree. The check ID `module-contracts` is reserved.
* `reason` is mandatory and must be non-empty for every rule. `description` is mandatory and non-empty
  for every class.
* A class with `code = true` may hold code files. A code file may not be placed in a class with
  `code = false`.
* Every class named by a rule must exist in `[classes]`. A class may exist without any file.
* Every code class must list at least one check. Every code class has an obligation for each
  `[levels].required_tiers` entry; tier 1 needs `tests` evidence with at least one executed test. A
  `[[not_applicable]]` entry with a non-empty reason reports the obligation as `exempted` instead of
  `unsatisfied`.
* A command check's `run` is an argument list. The token `{files}` expands in place to the sorted files
  of every class that lists this check, as separate arguments. A selected path beginning with `-` is
  passed as `./PATH`, so it cannot become a tool option. The token `{tool:NAME}` expands to the binary
  of a tool pinned in `tools.lock.toml`; an unknown or unfetched tool makes the check `unsupported`
  and names `qg.py tools fetch`. A check using `{files}` with no selected files fails: zero inputs is
  not a pass. A command check without `tests_pattern` produces `static` evidence; with a one-group
  `tests_pattern` it produces `tests` evidence, counts executed tests as `ran - skipped`, and fails when
  none executed. Its recorded ran and skipped counts are available to verification.
* A clone check's files come from the classes that list it. Clone baselines use the generic ratchet
  format below; the old top-level `[clones]` table and the old `[[clone]]` baseline are gone.
* A `source_chars` check may name a `baseline` path, which must exist; without one it accepts no
  baseline entries. Its files come from the classes that list it. The character table is fixed;
  `allow` and `deny` may restate it but cannot change it. `scope` defaults
  to `all`; `changed` uses `base` (default `HEAD^`) and includes untracked files unless
  `include_untracked = false`. A file that is not valid UTF-8 reports `PATH:decode`. For a
  `changed` scope, the caller's judged-diff override replaces `base`. The check's measurement
  reports the judged commit and its source.
* A `python_tests` check needs `run` and accepts `coverage = "statement"` (the default),
  `"branch"`, or `"pytest"`. A one-group `tests_pattern` is required for statement and branch
  mode and optional for pytest. `skipped_pattern`, when present, requires a test pattern
  and has one group. Its `{python}` and `{python-prefix}` tokens are described above.
* A `python_crap` check needs `requires`, naming one `python_tests` check declared earlier in the
  policy, and may name a `baseline` path, which must exist; without one it accepts no baseline
  entries. Its `threshold` defaults to 6 and must be finite. Its files come from the classes that
  list it.
* An `elisp_tests` check needs a repository-relative `suite` file; `load_path`, `emacs` and
  `budget_seconds` are optional. Its measured files come from the classes that list it.
* `lint` selects files from the classes that list it. It accepts `baseline`, `budget_seconds`,
  and the Emacs settings `load_path` and `emacs`.
* An `elisp_crap` check needs `requires`, naming an earlier `elisp_tests` check, and may name a
  `baseline` path, which must exist; without one it accepts no baseline entries. Its `threshold`
  defaults to 6 and must be finite. Every selected file's class must list both checks.
* A `shell_crap` check needs `requires`, naming an earlier `python_tests` check. Every selected
  file's class must list both checks. Its finite `threshold` defaults to 6, and an optional
  `baseline` names an existing file.
* A `shape` check takes no `baseline` key: every finding is enforced. It requires `base`
  and `crap_check`, and accepts `scope` (`changed` or `tree`, default `changed`), `max_chain`
  (default 6), `clone_min_tokens` (20-49, default 30) and `clone_similarity` (0.5-1.0, default
  0.95). Its files come from the classes that list it, minus test files, and CPF's limit is the
  `threshold` of the `python_crap` or `elisp_crap` check `crap_check` names. `--diff-base` replaces `base` in both scopes. The check's measurement names the
  judged commit and its source.
* A `mutation` check enforces every finding and accepts no `baseline` key. `scope` is
  `changed`; `base` is required. `mutant_seconds` (default 10), `function_mutants` (default 20)
  and `run_seconds` (default 300) are positive integers. Its files come from the classes that list
  it, excluding test files. `requires` names the test check that covers those files.
* A `variant_dispatch` check supports a reasoned `baseline` for `tree` scope. `scope` is
  `tree` (the default) or `changed`; `base` defaults to `HEAD` and is used with `changed`.
* A `verification` check may name a `baseline` path, which must exist; without one it accepts no
  baseline entries. Its optional `requires` names an earlier check with `tests` evidence:
  `python_tests`, `elisp_tests`, or a `command` with `tests_pattern`.
  A reference to a check without test evidence is a configuration error; for a command the error
  identifies its missing `tests_pattern`. Without `requires` every earlier test-producing check is used. It
  measures executed tests (a `min` floor) and skipped tests from those results, and inline `# noqa`
  comments and file-wide lint suppressions for the selected Python files, without running the tests
  again. The `no-cover` count is the lines CRAP's coverage excluded in the measured functions of the
  policy's `python_crap` checks: one `exclusions:FILE:no-cover` subject per file, with each distinct
  excluded line counted once even when several CRAP checks measure the file. It comes from the
  `excluded_lines` those checks reported, not from matching text and not from verification's file
  selection, so a file a CRAP check measures but verification's classes do not select is counted too.
  A policy must list every `python_crap` check before every `verification` check: loading one
  that does not is a configuration error naming both checks, because verification counts the
  exclusions of every CRAP check. Checks run in policy order, so a run and `--only verification`
  run every `python_crap` check before verification. A `python_crap` check
  that ran without a measurement leaves the exclusion count unmeasured: the check is an error
  naming that check, never 0. With no `python_crap` check there are no `no-cover` subjects. The
  noqa and file-wide counts still scan the selected files. A selected file is Python when its name
  ends in `.py`, or when it is a regular file whose shebang interpreter is `python`, `python3` or
  `python3.N` for one or more digits N (as `env` and its options resolve), so an executable Python
  program without the suffix is measured too; `python3-config` and `pythonw` are not Python
  interpreters here. Any other selected file stays out of the scan. An empty Python selection has
  nothing to scan, but the test counts still come from every producer; without valid producer
  results the counts are not measured and the check is unsupported. File-wide directives are
  counted separately as `exclusions:FILE:file-suppression`: Ruff's `# ruff: noqa`, with or without
  codes, `# ruff: file-ignore[...]`, Flake8's `# flake8: noqa` forms, and isort's `# isort: skip_file`
  (also recognized by Ruff). Directives are recognized in comment tokens, so text inside strings does
  not count. An added file-wide suppression fails unless a baseline entry with a non-empty reason covers
  its count; removing all such suppressions from the file resolves that entry. Replacing inline
  suppressions with a file-wide directive cannot use the inline baseline entry.
* A check's optional `direction` is `max` (the default: the value must not exceed its bound and
  tightening lowers it) or `min` (the value must not fall below its bound and tightening raises it).
* `[protect] paths` is a list of repository-relative paths or `fnmatch` globs that `--policy-from`
  treats as protected inputs. The list always comes from the trusted directory, so a candidate cannot
  unprotect a path; without `--policy-from` it is parsed and ignored. The trusted directory compares
  protected files and globs only, so the caller checks a submodule pin. The example protects `ruff.toml`
  and the lint check
  passes `--config ruff.toml`: a candidate cannot weaken lint policy, and Ruff cannot discover a
  different configuration file elsewhere.

## The generic ratchet

An adapter that measures subjects returns findings with a `subject`, a numeric `value` and a
`location`. The policy gives the check's `threshold` (clones use `0`, so the value is the number of
extra occurrences) and, for measuring adapters, an optional `baseline` path. A check with no debt
needs no `baseline` key: without it the check accepts no baseline entries. A baseline begins with the
check's identity and then holds `[[entry]]` tables:

    check = "clones"
    metric_version = "jscpd-clone-occurrences/1"

    [[entry]]
    subject = "76c7cbddc2677be2"
    bound = 1
    files = ["src/a.el", "src/b.el"]
    reason = "the two front ends deliberately mirror each other"
    expires = 2026-12-31

* `check` and `metric_version` must match the policy's check id and metric version. A missing or
  mismatched header is a configuration error; migration is a hand edit.
* Two checks may not name the same baseline path, including `./PATH` aliases. That is a configuration
  error, because pruning one would drop the other's subjects.
* A `baseline` key must name a real file; one naming a missing file is a configuration error when
  the policy loads, naming the check, the key and the path. A check with no debt has no `baseline`
  key, so a refusal means the path is wrong rather than the debt gone. A consumer whose policy still
  names a missing file must first update to a gate where the key is optional, then delete the key,
  and only then take this version. An existing file may start with only its header.
* `subject` identifies the measured thing (a clone fingerprint, a Python function identity, or a file's
  `PATH:<module>` outside-function subject).
* `bound` is the largest value a `max` entry accepts and the smallest value a `min` entry
  accepts. It must be finite (`inf` and `nan` are errors), and is compared unrounded; exactly at the
  bound passes.
* An entry and its finding use the adapter's direction for their subject, whether or not a finding
  exists yet. The adapter's per-subject rule, descriptor default or check's configured `direction`
  decides it. Evaluation, pruning and the trusted merge all use that same direction.
* `reason` must be non-empty. An empty or missing reason fails the check even if the value is covered.
* `expires` is optional. A TOML date before today no longer covers its subject and is reported as
  expired. An entry expiring today still covers today.
* Extra informational keys declared by the adapter descriptor are lists of strings and are
  preserved by prune, for example clone `files`. Empty-reason diagnostics list present,
  nonempty extras in the descriptor's declared order.

Thresholds, baseline bounds and measured values must be finite: a non-finite threshold or bound is a
configuration error, and a non-finite measured value makes the check `unsupported`. JSON output is
written with `allow_nan=False`.

A `max` finding without a baseline entry passes at or below its threshold; an entry is needed only
above it. A `min` metric needs an entry: without one it is unmeasured and fails, whatever its value.
A finding above its `max` threshold passes when a baseline entry for its subject exists, has not
expired, has a non-empty reason, and is within its bound; a `min` finding passes when such an entry
exists and its value is at or above the entry's bound. Such a finding keeps its raw value and is
reported with `covered_by_baseline = true`, `blocking = false`, and check `satisfied = true` even
though its raw `outcome` may remain `fail`. A finding outside both fails, naming subject, value,
threshold or bound, and location. A baseline that is absent means no exception is accepted; a file
with only the header and no entries is allowed. For verification's `max` metrics, whose threshold is
0, a missing entry therefore accepts only 0.

Resolution requires a complete scan. Each adapter reports the subject domain it measured completely: for
CRAP the selected files, and for clones the selected files each baseline entry names. A `max` entry
in that domain resolves when its subject was not found above the threshold; prune drops it. A measured
`min` entry never resolves by itself; prune raises its floor to the measured value. Any subject absent
from a completely measured domain resolves and is pruned, whatever its direction. An entry outside the
domain whose files still exist is reported as `unmeasured` in `unmeasured_baseline_entries` and kept.
An entry naming a file that no longer exists blocks the check as a `stale baseline entry`.
The diagnostic names the baseline file and subject. Run `python3 -I qg.py check --prune <check id>`
or `python3 -I qg.py check --prune all` to remove stale entries when the check otherwise passes.
Stale entries can be removed in any layer.

Because the clone fingerprint covers the clone's token sequence, changing the duplicated code makes
the old entry resolve and the new clone fail until a human accepts it.

`--prune` tightens each bound to the measured value (lowers a `max` ceiling, raises a `min` floor)
and drops resolved entries. It never weakens a bound or adds an entry, and it refuses (exit 1, writing
nothing) while that check is not satisfied. A baseline whose entries all resolve keeps its header and
no entries, and prune says the baseline is now empty.

To seed the detail layer, configure an existing baseline file for each check with findings in
that layer. A file with just the matching `check` and `metric_version` headers is enough.

```sh
python3 -I qg.py check --full --record detail --reason "Seed existing detail debt"
python3 -I qg.py check --full
```

`--record` runs the full gate and adds an entry at the measured bound for each new finding
in the selected layer. Each entry gets the given reason. Existing entries keep their bounds
and reasons. If an existing entry no longer covers a finding, a check with findings lacks a
baseline, or a finding lacks a measured subject or required field, the whole recording is
refused. The command reports the number of entries added to each check. Hand edits are also
supported. See the [baseline format and recording rules](docs/SCHEMA.md#recording-a-debt-layer).

## Pinned tools and this repository

`tools.lock.toml` in the gate repository pins the external check tools: jscpd 5.4.1,
ruff 0.17.0 and coverage 7.16.2, including the archive URL, SHA-256, payload SHA-256,
archive format and binary path.
`tools fetch` accepts `--lock FILE` for testing or for a private mirror; `file://` URLs exercise
installation without a network.

This repository gates itself with `quality-gate.toml`:

* the `python` class lists `lint`, `clones`, `tests` and `crap`; the `test` class lists
  `lint`, `clones` and `tests`;
* lint runs pinned Ruff with `--no-cache` on the inventory's Python files. Its `ruff.toml` selects
  `E`, `F`, `W`, `B`, `N`, `ANN`, `RUF100`, `PLR0124`, `FBT`, `PLR0913` and
  `D100`–`D103`. `RUF100` reports a `# noqa` directive that suppresses no diagnostic.
* `api_shape` checks the production Python and Emacs Lisp interfaces, with
  `quality_gate.policy.GateError` as the error root;
* `untyped_interior` checks the `python` class and `variant_dispatch` checks the
  source tree, both with a threshold of zero and no baseline;
* `clones` uses jscpd with `min_tokens = 50` and the generic baseline format;
* `tests` runs the gate's own unittest suite under the pinned coverage wheel;
* `crap` measures every function and each module/class body in `qg.py` and `quality_gate/*.py` and
  requires `tests`; the gate's own CRAP check has no baseline, because every measured subject is at
  or below CRAP 6;
* `shell-crap` scores `scripts/pre-push` from the Bash trace recorded by `tests` without a baseline;
* `verification` uses the `tests` counts and measures inline `# noqa` and file-wide lint suppressions
  in its selected Python files; its `no-cover` subjects are the lines the `crap` check's coverage
  excluded in measured functions, one subject per file; `quality-gate-verification.toml` floors the
  executed tests and ceilings the skips and exclusions measured at adoption;
* the `elisp` class lists `elisp-tests`, `elisp-crap` and `lint`, so this
  repository gates its Emacs Lisp helpers with the gate's own Elisp checks; the ERT suite
  `tests/elisp/qg-elisp-tests.el` exercises the complexity, child and lint helpers, `elisp-crap` scores
  every helper function from that run at or below CRAP 6 with no baseline entries, and the suite's
  `elisp-suite` class includes `lint`. The suite is never instrumented.
* `module-graph`, `module-tree`, and `tree-edges` are enforced at tier 1.
  The graph rejects dependency cycles across the configured Python, Emacs Lisp, and shell classes.
  The tree rejects cyclic file edges across the full source inventory. `tree-edges` rejects
  bypassed folder interfaces and folder cycles. The JSON reports record the dependency locations.
* `levels.required_tiers = [1]` makes tier 1 mandatory for every code class; the `tests` check
  provides the Python classes' required `tests` evidence, `elisp-tests` provides it for `elisp`, and the
  `elisp-suite` obligation is exempted because the suite is measured only by its own run.

`make check` is the single entry point and runs only `python3 -I qg.py check`; Ruff, the tests and
CRAP are policy checks, so the Makefile does not duplicate them.

The tests call the gate's command, `quality_gate.cli.main`, in-process on disposable fixture git
repositories. `tests/support.py`'s `run_qg` sets `os.environ`, the working directory and
stdout/stderr for the call, uses a fixture gate copy's lock through `tools.lock_override`, restores
the temporary-directory cache and the run-limit signal handler, and turns an unexpected exception
into exit 1 with its traceback. Tests start `qg.py` as a process through `run_qg_process` only
where the property belongs to the process: the modified gate copies in `tests/test_trust.py`
(`test_gate_new_extension_files_appear_in_identity_with_digests`,
`test_gate_identity_excludes_bytecode_cache_directories` and
`test_gate_elisp_helper_changed_during_check_is_an_identity_error`), whose subject is a gate run
from another directory, and the equivalence test in `tests/test_support.py`, which runs both
paths. A test that needs to patch the gate patches it in-process around `run_qg`; a
`run_qg_process` call on a fixture gate copy starts the original `qg.py` through
`fixture_runner`, so every gate it starts runs the measured `quality_gate` package. The
evidence-cleanup helpers `run_evidence_check` and
`run_worklist_with_evidence` start `qg.py` themselves to run it with fatal resource warnings, and
`tests/test_python_crap.py`'s `test_settings_stay_canonical_after_validation` starts a modified
gate copy directly. The `run_qg_process` and evidence-cleanup subprocesses reuse the coverage
launcher's arguments so the `crap` check measures them. Clone-gate tests use a fake jscpd in a
temporary cache. One test requires the real pinned jscpd. Command-check tests use the real command; the real ruff test runs only when the pinned
ruff binary exists and proves enforcement: an unused import is rejected with F401, then the repaired
fixture is accepted, including files whose names contain a space and begin with `-`. `tools fetch`
tests build local tarballs, wheels, and conda archives and fetch them via `file://`
URLs. They cover wrong hashes, unknown keys, archive reader failures, unsafe members, and payload
mismatches. Offline check tests seed local installs, verify descriptor-relative reads and symlink
handling, and exercise the write-free `-BI` invocation from a fresh copy of the gate.
Tool-use tests prove that a tampered Ruff or coverage install is `unsupported` before it runs
and that a full run leaves the coverage install unchanged. Contract tests cover result typing,
obligations and exemptions, diagnostics, baseline identity and domain rules, prune reporting and
round-trips, the bounded runner's group kill and output cap, JSON usage errors, and the trust root's
baseline, policy, protected-path, prune and identity rules.

## Mutation-testing the gate

This repository runs mutation testing through `make mutation` locally or through the manually
dispatched CI mutation job. Its shipped policy contains no mutation checks, so `make check`
runs no mutants. Record surviving mutants as backlog items.

`make mutation` runs Python decision mutations and uses the `mutation` adapter for the Emacs Lisp
and shell hook classes. For the native classes it compares against the empty Git tree and tries
up to three mutants per function. Emacs Lisp runs the configured ERT suite. The shell hooks run
`tests/test_pre_push.py`. Any surviving mutant or execution error fails the command.

For Python, the harness runs the gate's own complete unittest suite against isolated copies of its code.
It freezes the source and tests once. The probe is the only unmutated run of the complete suite: it
is instrumented so each declared target records a "reached" event naming its decision and the current
test; the marker file records only reached events. The probe must pass with no errors, skipped tests,
expected failures or unexpected successes, and it must run at least one test; otherwise the command
fails before any mutant runs. Its test IDs give suite order and its reached events give each target's
reaching tests. The runner exposes the current test ID through the environment, so hits from child
processes are attributed to the test that started them; a hit that cannot be attributed is recorded
as unattributed. The declared decisions in `tests/mutate_gate.py` cover baseline bounds, threshold
and expiry comparisons, verification floors, prune refusal and exit status, gate decisions, trust-root
identity and protection, the rule that an ERT run must execute a test, and the rule that a test suite
may not leave temporary paths. They use comparison flips, boolean negation, an opposite boolean return,
and removal of a raise. This is a selected set of faults,
not an exhaustive measurement of every possible change.

Each mutant's copy is first imported with `python3 -I`, with the copy's root first on `sys.path`; a
module that fails to import makes the mutant `invalid`, which fails the run. A valid mutant then runs
only the tests the probe recorded as reaching its target, in suite order and with failfast. Any of
those tests that fails, errors or unexpectedly succeeds kills the mutant, wherever its assertion
sits: in the test body, a fixture, a cleanup, a subtest or a child process. A run that times out,
writes no valid report, exits inconsistently with its report, skips a test or does not execute the
selected tests in order is an error or timed out, never a kill. All selected tests passing means the
mutant survived. A mutant that no test reached survives with "no test reached its target" and runs no
suite; one with unattributed hits runs the complete suite with the same kill, survival and error
rules.

For every kill, the runner reruns exactly the non-passing test IDs on a fresh pristine copy. If any
of them fails there too, the outcome is `unstable` rather than `killed`: the test is order-dependent
or flaky and must be fixed, and the run fails.

Each mutant's line names the path that decided it: the number of selected tests, "no test reached its
target" or "full suite (unattributed hits)", and the final summary reports the probe time and the
total time. Each suite has a 900-second limit and the process group is killed on timeout. Independent
mutant copies run concurrently with two workers by default, because four on this four-CPU host shared
with agents coincided with swap exhaustion. Results are printed in declaration order. The mutation
run uses the same pinned tools cache as the ordinary tests.
The command passes only when every outcome is `killed` and there are no errors.

This design changes these guarantees:

- Dropped: a kill is only a failing assertion, never an error; fixture failures are never kills; each
  selection is checked once unmutated.
- Kept: survivors fail the run; skipped tests fail the run; exact AST target matching; selected tests
  run in suite order.

To protect another decision, add a named `Decision` to the list with its module, function, operator,
exact source expression or statement, and a reason. The target must identify exactly one applicable
node in that function; missing functions, ambiguous targets and decisions that yield no mutation fail
closed. The ordinary suite checks that every declared decision resolves, so a change that moves a
target fails `make check` too. Add a test that would fail for that fault, then run `make mutation` to
confirm the mutant is killed.

## Continuous integration

Every push to `main` runs [`.github/workflows/check.yml`](.github/workflows/check.yml) on GitHub
Actions; the workflow can also be dispatched manually. Pull requests do not start CI, which keeps
Actions minutes for the judged pushes. Jobs use the `ubuntu-latest`
runner with the containers below.

The check matrix and mutation job use the following runtimes.

| Job | Container | Emacs | Python | Mirrors |
| --- | --- | --- | --- | --- |
| `debian13` | `debian:13` | Debian's 30.1 | Debian's 3.13 | The local Debian 13 machine |
| `ubuntu2604` | `ubuntu:26.04` | GNU release 30.1 | Standalone 3.12.13 | The planned Docker image, using the local default Python version |
| `mutation` | `debian:13` | Debian's 30.1 | Debian's 3.13 | The local environment for mutation testing |

Ubuntu 26.04 ships Emacs 30.2 and Python 3.14, so its job installs both runtimes from pins.
The workflow's top-level `env` holds their versions, download URLs and SHA-256 digests. Each
archive is verified before unpacking; Emacs is built for batch use without GUI or native compilation.
Both installations are cached by image, architecture, version and digest. Every job asserts its
runtime versions before running checks; the standalone Python assertion includes the patch version.
The workflow itself is proven only by the CI run after landing, which the designer checks.

The container jobs set up packages, pinned runtimes, and caches as root. They then create an
unprivileged `gate` user and give it ownership of the checkout and the cache in its home. Tool fetching,
gate checks, and mutation tests run as that user through `runuser`. A restored tools cache keeps
its modes and changes only ownership, so read-only payloads stay read-only.

For every push to `main`, both check matrix entries wait for the owner's approval
in the GitHub environment `judge-change`. After approval, the candidate gate
fetches its own pinned tools and runs `make -k check` with `DIFF_BASE` set to the
event's `before` commit. CI fails if that commit is missing. Approval lets the
candidate program and policy run together when a push introduces a baseline
format or metric version the base program cannot read.

**Owner's one-time setup.** In GitHub, go to **Settings → Environments**, create
the environment `judge-change`, and add yourself under **Required reviewers**.
Leave **Prevent self-review** off so you can approve pushes from your own account.
Click **Save protection rules**.
[GitHub environment setup](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

Before reviewing a pull request targeting `main`, run these commands from its checkout.

```sh
git fetch origin
python3 -I qg.py tools fetch
make -k check DIFF_BASE=origin/main
```

To judge the change with the base commit's program and policy, use the local commands in
[the trust contract](docs/TRUST.md#who-judges-each-ci-event). The approved push run judges the
change after it merges into `main`.

On manual dispatch the matrix runs `make -k check` on the candidate with `DIFF_BASE`
set to the merge base of the default branch. The separate Debian 13 mutation job
runs only on manual dispatch and restores the same Debian tools cache before
running `make mutation`.

A change to `.github/workflows/check.yml` runs its edited workflow on the approved push to `main`.
CI alone cannot stop a change that removes the check. The maintainer owns the branch protection settings
**Require status checks to pass before merging** for the gate and **Require pull request reviews
before merging** for workflow changes. Since 2026-11-29, repository ruleset `28362135` on `main`
blocks deletion and force-pushes and requires linear history. Required pull requests, required
reviews and required status checks are unset because the agents push with the owner's own account.
[GitHub branch protection settings](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)

Step timeouts are fixed at about five times the longest run observed as of 2026-10-31: 60 minutes
for the gate, 15 for the cold Emacs build and 120 for the mutation step, and each job adds 10 minutes
of setup for packages, checkout, cache operations, Python installation and fetching tools, giving 70
minutes for Debian, 85 for Ubuntu and 130 for mutation. Raise these bounds if the program grows; a
bound comfortably above the normal duration is enough to stop a hung job.

Reproduce the manual self-check locally with the same tools cache. The workflow tests use
`ruamel.yaml` in the Python that runs the suite (`python3-ruamel.yaml` on Debian and Ubuntu).

    python3 -I qg.py tools fetch
    make -k check

For a debt-cleanup session, use the same cache and run:

    make mutation

## Planned later layers

The core gate is deliberately language-agnostic; adapters measure and the core decides. Tier 1
includes the test and CRAP adapters described above. The policy and baseline contract is fixed
at policy schema 2 (result schema 3, or 4 with a trust object) so M4 (tier 2 properties/fuzzing) and
M5 (tiers 3/4 bounded/proof) add adapters without reworking the core.

Every layer uses the same rule: a new exception is a hand-written baseline entry with a reason, and
pruning only removes resolved entries or tightens bounds.
