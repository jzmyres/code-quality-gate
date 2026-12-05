# code-quality-gate

A reusable, offline code-quality gate for repositories that want every file classified, every
reason recorded, every check declared by policy, and every metric exception explicit and ratcheted.
Its core is one standard-library Python 3.12 command plus pinned external tools; the Python test
and CRAP adapters also load the pinned coverage wheel from the tools cache. A consuming repository pins it as a git
submodule and keeps its own `quality-gate.toml` and baselines. The authoritative policy, baseline and
result contract is [`docs/SCHEMA.md`](docs/SCHEMA.md); the trust-root contract for
`check --policy-from` is [`docs/TRUST.md`](docs/TRUST.md); this README explains how to use it.

See [docs/checks/](docs/checks/) for each check's documentation.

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

**Run.** `python3 -I qg.py check` runs inventory, hygiene, and the
configured checks in policy order,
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
| This repository | Python, with Emacs Lisp helpers and a Git hook | `*.py`, `*.sh`, `*.el`; shebangs `sh`, `bash`, `python*` | `python`, `entry`, `test`, `hooks`, `elisp`, `elisp-suite`, `config`, `ci`, `make-toml`, `doc`, `fixture`. Checks in policy order are `secrets`, `module-graph`, `change-hub`, `surface-owner`, `api-shape`, `lint`, `names`, `types`, `untyped-interior`, `clones`, `source-chars`, `path-scope`, `comments`, `swallowed_errors`, `compat_shims`, `speculative_generality`, `env_surface`, `tests`, `crap`, `shell-crap`, `shape`, `native-shape`, `variant-dispatch`, `verification`, `elisp-tests`, `elisp-crap`, `test-cost`, and `fails-first`. | `make check` runs `python3 -I qg.py check --full`. CI runs on pushes to `main` and on manual dispatch. |
| A shell and Python agent harness | Shell and Python | `*.py`, `*.sh`; shebangs `sh`, `bash`, `python*` | `python`, `test`, `shell-tested`, `shell-sourced`, `shell-probe`, `config`, `build`, `doc`, `gate`; command checks for Ruff, ShellCheck and JSON, `clones`, `tests` (`python_tests`), `crap` (`python_crap`), `verification` | A runner gates each candidate with `--policy-from` the last landed commit |
| An Emacs Lisp editor configuration | Emacs Lisp, with shell helpers | Emacs Lisp sources and their shell helpers | `modules`, `tools`, `suites`, `startup`, `shell`, `config`, `data`, `docs`, `fixture`, `gate`; `emacs-tests`, `tooling-tests` (`elisp_tests`), `emacs-crap`, `tooling-crap` (`elisp_crap`), byte compilation, Checkdoc, `shellcheck` (`command`) | Ran beside its own older gate, recording parity first |

### Standard profile and consumer migration

Every consuming repository runs the gate's standard profile for the languages detected in its
inventory. The [profile table](docs/SCHEMA.md#standard-profile) lists the required adapters, the
languages each can measure and the standard thresholds. The gate's own policy uses those thresholds.

Policy loading fails if a required adapter lacks the coverage described in the profile table or
if a check loosens a standard threshold. A coverage error names the adapter and, when applicable,
the language and file count. A threshold error names the check, configured threshold and standard.
A reasoned baseline can accept existing debt. Bash requires the available shell checks, and lint
is required for Python and Emacs Lisp.

For `variant_dispatch`, `speculative_generality`, `shape`, `swallowed_errors`, and `compat_shims`,
an advisory or enforced check satisfies the profile until the detector has reviews on at least two
distinct repositories and no open review. Once it has that evidence, the profile requires enforced
coverage. The `ALARMS` table beside `PROFILE` records the detector, repository, date, finding count,
false-alarm count, and fixes for each review. When a new false alarm is found, add a review record.
It stays open until a fix records the gate commit and the ID of a unittest that reproduces the
false alarm.

With `--policy-from` the trusted policy must cover the candidate tree. The profile applies only
to the policy judging the current tree. A layer-order comparison can load a policy that predates
the profile. Historical input errors yield `layer_order.status` of `not_measured` and appear in
`layer_order.reason`.
When upgrading the gate pin, add an enforced `secrets` check to every consumer policy and install
the pinned Betterleaks scanner. Consumers with Python also need an enforced `types` check assigned
to their Python classes. They also need an enforced [`untyped_interior` check](docs/checks/untyped_interior.md#untyped-data-boundaries)
selecting Python. Consumers with Python or Emacs Lisp must configure
the [naming policy](docs/checks/names.md#source-names), assign enforced `names` and `api_shape` checks
to their source classes, and declare the package error root under `[api_shape]`.
The editor repository's next pin bump must satisfy these requirements and the rest of the profile.

A class-scoped check selecting zero files reports `not_applicable` and `0 files`. The JSON
result records the outcome and the summary counts it separately, as in
`check: passed with 1 not applicable`. If a required check selects zero files while its inventory
contains a language it covers, the check fails and names the classes and the detected file count.

### Upgrading consumer pins for module contracts

At the next gate pin bump, delete `[checks.module-contracts]` and update any module graph baseline
header to `module-graph/4`. With a `[modules]` declaration, set the graph's enforcement to
`"enforced"` and include every class that contains owned code. Update the policy
selected by `--policy-from` together with the gate pin.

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
The real pytest tests run in the normal suite through a disposable virtual environment backed by the
pinned pytest, runtime-dependency and pytest-xdist wheels in `tools.lock.toml`; no gate code depends
on those pins, and consuming repositories use their own pytest.

The implementation lives in the `quality_gate/` package next to `qg.py`. The `policy` module
loads and validates the configuration in `policy.py`. The `runner` module runs bounded subprocesses
in `runner.py` and depends on `policy`. Each check module defines its adapter descriptor alongside
its parser and runner, `adapter_core.py` supplies their shared types and registration validation,
`adapters.py` assembles the descriptors in the supported-adapter registry, `files.py` resolves the repository and runs inventory
and hygiene,
`tools.py` owns the pinned tool lock and extraction, `ratchet.py` owns baseline decisions and pruning,
`clones.py` measures jscpd clones, `python_tests.py` and `covrun.py` run tests under coverage,
`python_crap.py` joins coverage with `ast` complexity, `shell_crap.py` scores Bash trace evidence
with complexity from shfmt, `crap.py` defines the score for all three languages,
`mutation.py` mutates changed functions and refuses a change whose tests survive,
`variant_dispatch.py` refuses a
vocabulary listed in two places and a format guessed by trial, `elisp_tests.py` and
`elisp/qg-elisp-child.el` run an ERT suite with Edebug coverage, `elisp_crap.py` and
`elisp/qg-elisp-complexity.el` join that coverage with the Emacs Lisp default or policy decision rules,
`elisp_lint.py` and `elisp/qg-elisp-lint.el` run byte compilation and checkdoc,
`verification.py` measures test counts and source exclusions,
`source_chars.py` rejects invisible control characters in selected source,
`path_scope.py` detects hard-coded home and checkout paths and escaping relative paths,
`coverage_tool.py` loads and combines the pinned wheel's data,
`checks.py` runs every adapter and assembles the
result, `gate_result.py` computes identity, obligations and the decision, `trust.py` owns
`--policy-from` protected inputs, effective inputs and run identity, and `cli.py` holds the
argument parser and dispatch. `qg.py` is only the entry point.

Define a new check's `ADAPTER` in its own module and add it to the tuple in `adapters.py`.

An adapter is a descriptor, not a branch in the core. It declares its name, configuration keys and
parser, run function, location coverage, number display, subject noun, failure wording,
direction rule, extra baseline keys ("extra trusted inputs"), baseline handling, budget and whether it
runs a test suite or other repository code (`runs_suite`). Checks with `runs_suite` run alone.
The parser declares each configured check's evidence. A check produces tests exactly when that evidence
includes `tests`.
The registry is the only list of supported adapters. A test adapter reports how many tests ran and
were skipped, and its outcome. A metric adapter returns findings. Verification's
test prerequisite is every earlier check with `tests` evidence: `python_tests`, `elisp_tests`,
and `command` checks with `tests_pattern`; a policy lists every `python_crap` check before its
`verification` check, and checks run in policy order.

Independent checks can run concurrently in forked workers. Adjacent `module_graph` checks
share a worker when dispatched concurrently, and results and output are delivered in policy
order. At CLI startup, the worker pool is half the detected worker count rounded down, with
a minimum of one. An inherited data limit keeps checks sequential, as do in-process calls
that skip memory-limit setup. The CLI's `memory:` line reports the dispatch limit.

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

### check

    python3 -I qg.py check
    python3 -I qg.py check --json
    python3 -I qg.py check --base main --json
    python3 -I qg.py check --only lint clones
    python3 -I qg.py check --preflight --diff-base REV
    python3 -I qg.py check --preflight --diff-base REV --policy-from DIR
    python3 -I qg.py check --prune clones
    python3 -I qg.py check --prune clones --prune verification
    python3 -I qg.py check --prune all
    python3 -I qg.py check --prune all --policy-from DIR
    python3 -I qg.py check --policy-from DIR
    python3 -I qg.py check --policy-from DIR --allow-protected ruff.toml

`check` runs `inventory` and `hygiene`, followed by the configured checks in policy order.
It prints progress on stdout and failures on stderr. When inventory fails, hygiene still runs
and subsequent checks report that inventory blocked them. A policy with `[modules]` requires
an enforced `[checks.module-graph]` table. See the [module declaration schema](docs/checks/module_graph.md#module-contracts-and-consumer-cutover).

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

A plain `qg.py check` gives the tree's compliance status in the JSON result's
`state` field. The gate judges a change only with `--diff-base REV`. Without that flag,
the fails-first change check is `not_applicable` and diff-sensitive state checks
use their configured bases. `--base` sets the scope reference independently.
The debt order uses the same override and defaults to HEAD on a dirty tree. With baseline or advisory
checks and no judged base on a clean tree, the result says the rule was not measured. When findings
fail in multiple layers, the check summary identifies the first failing layer and names the later
layers whose findings wait for it. Both complete scopes evaluate every tier obligation. A targeted pass has the same
decision as full verification with the same current inputs, judged change, and ratchet
evaluation date. Trusted full verification requires an explicit `--full` run in the trusted
runner with `scope: full` and a decision of `accepted` or `accepted_with_exceptions`.

For a clean checkout with a pytest suite, a successful local
`check --full --test-map PATH` writes the tested commit, the loaded policy SHA-256,
the Python functions entered during each test, the per-test repository-relative runtime
inputs opened during each test (`inputs`), and suite-level inputs opened during
collection, session start, or setup of fixtures wider than `function` scope
(`suite_inputs`), each with its SHA-256 digest at record time (or `null` when
missing at record time). Symlinks record both the lexical repository-relative path
as opened and, when inside the repository, the resolved target (an in-repo symlink
pointing outside the repository is recorded by its link path). Audit events the
recorder can observe but cannot hash—child processes (`subprocess.Popen`, `os.system`,
`os.exec`, `os.posix_spawn`, `os.spawn`, `os.fork`), `sqlite3.connect`, in-repo
directory listings (`os.listdir`, `os.scandir`), and opened directories—mark that test
(or the whole suite when triggered in a suite-level window) as `null` (inputs not fully
recorded). Local xdist workers contribute separate parts. A test ID reported twice or
any recorded pytest suite that did not pass refuses to publish the map. The destination
can be outside the checkout or under an ignored path. See [pytest test maps](docs/SCHEMA.md#pytest-test-maps).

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

`check --only CHECK [CHECK ...]` runs inventory and hygiene, then the
selected checks and their requirements in policy order. It remains partial when combined
with `--base`, which records the scope reference for diagnostics, or with
`--policy-from DIR`, which evaluates the selected checks under the trusted policy. The suite runner
uses the policy's configured arguments in both cases. An unknown or repeated check id
is a usage error. `--full` excludes `--only` and `--base`. `--only` also excludes
`--prune`. Pruning uses complete measurements and reports `scope: prune`,
including when combined with `--full`.

`check --preflight --diff-base REV` runs inventory and hygiene, computes the affected scope once
(changed files, transitive importers from measured imports, and owning test files), then runs every
configured check whose adapter takes part in a preflight in policy order. `--diff-base REV` is
required; omitting it is a usage error naming the flag. `--preflight` works with and without
`--policy-from DIR` (under `--policy-from`, classes, checks and thresholds come from the trusted
policy) and excludes `--base`, `--full`, `--only`, `--prune` and `--record`. A preflight evaluates no
obligations and never reports `accepted` or `accepted_with_exceptions`; its decision is `rejected`
(exit 1) when a covered check fails, `blocked` (exit 1) when an unauthorized protected input
changed under `--policy-from`, `error` (exit 2) on a configuration error, usage error, or planner
gap (an unreadable or invalid source, a changed source file whose language has no dependency
graph reader, or a deleted or renamed module that still has importers), and
`preflight` (exit 0) otherwise. A diff that changes a protected input (policy, tool lock, gate code,
the gate's own root path inside the evaluated repository, check baseline or a path matched by `protect`)
widens the preflight to the whole tree (`widened: true` with a reason naming the changed paths, and
noting when a path is the gate's own root). When the running gate's own root lies inside the evaluated
repository, any change equal to or under that path — whether checked-in files or a submodule gitlink —
widens the preflight without any `[protect]` entry; a gate outside the repository adds no protected
path. Preflight also widens when the Git path union is empty or a scoped check has
an expired baseline entry outside the affected files. With a nonempty candidate diff, ignored
runtime inputs are verified through `--test-map` recorded inputs (or the suite is reported in
`not_covered` with `per-test inputs not recorded`), subject to the known runtime-input limits
below. The [gate delta cases](docs/GATE-DELTA-CASES.md)
document the consumer preflight cases and the changes judged by the gate repository's full check.

Preflight treats files with unresolved or refused imports as depending on every module and always
includes them in the affected set. The result carries a `preflight` object with `affected`
(`changed`, `dependent`, `owning_tests`, and `always_affected` with the file, line, and reader's reason
for each such import), `affected_files`, `checks` (each covered check's
preflight part and what it measured), `not_covered` (each skipped check id and its reason, or an
empty list), `widened` (true or false) and `widened_reason`. The section records the gate
checkout commit in `gate_commit` and the effective `tools.lock.toml` SHA-256 in `tools_lock_sha256`.

For file-local adapters, preflight intersects the affected files with each check's policy
selection. The result reports these checks as `part: scoped`, `measured: affected`. Their
findings match the full check's findings on those files, and baseline entries outside the
affected set are unmeasured. A widened preflight uses the full selection
(`measured: tree`). Checks that need the whole tree report `part: whole`.

For the bundled Python runner, unittest, and pytest, preflight discovers the configured suite
and runs the tests defined in statically owning files, including files with unresolved or refused
imports. The check reports `tests_unowned`, the count omitted by preflight. When ownership is complete and selects no tests, the suite reports
`not_applicable` with reason `no affected tests`. A path that static ownership cannot place, such as a
data file or implicit test configuration, widens the suite and names the reason. A widened preflight
runs the entire configured suite. Only the pytest plugin records runtime inputs, so unittest and
bundled-runner suites are reported in `not_covered` with reason `per-test inputs not recorded`
whenever preflight omits any of their tests. The
`not_covered` list also names checks requiring whole-suite evidence and suites without native selection.

Pass `--test-map PATH` to add mapped pytest node ownership and runtime-input
verification in a preflight. The map's commit must match the resolved `--diff-base` and
its policy digest must match the effective policy, including when using `--policy-from`.
The preflight re-hashes every recorded runtime input: a changed, missing, or incomplete
(`null`) suite-level input widens the suite so every test runs; a missing, changed, or
incomplete (`null`) per-test input selects that test even when the tracked diff alone
would not select it. In practice, any wider-than-function fixture or code run while test
modules load that starts a child process, calls `sqlite3.connect`, or lists a directory
inside the repository makes `suite_inputs` `null`, so every preflight of that map runs
the whole suite (still sound, no selection benefit; for example, a session-scoped fixture
that runs `git`); move that work into a function-scoped fixture or the test itself so
only the tests that use it are always selected. When a scoped suite has any omitted test
without recorded inputs (map absent, recorded before input recording, or an omitted test
absent from `inputs`), preflight reports the suite in `not_covered` with reason
`per-test inputs not recorded`. The result reports `test_ownership` as `static` or
`static_and_map`. Known runtime-input limits not caught: existence or `stat`-only checks
with no `open` (Python emits no `open` audit event); one test writing a file that
another, unselected test reads (hashes are compared before any test runs); reads with no
repository frame on the call stack, such as a fixture in an installed pytest plugin
reading a repository file (the recorder counts only repository-initiated events via
`_is_repo_initiated` in `quality_gate/pytest_map.py`); and reads done by native code
without a Python-level `open` audit event, such as an extension module opening or
mapping a file itself (`sqlite3.connect` is the handled exception).

Gate-authored Git inspection suppresses optional Git writes, including index
stat refreshes. This guarantee excludes explicit `--prune` writes, policy checks and their
subprocesses, Git-configured external helpers, partial-clone lazy fetching, and concurrent writers.

`check --json` writes exactly one JSON result to stdout and sends all human-readable lines to stderr.
The result schema is `3`; a `--policy-from` result is schema `4` and adds `trust` (see below). Its
top-level keys are `schema`, `gate_version`, `revision`, `dirty`, `policy_sha256`, `decision`, `state`,
`checks`, `obligations` and `prune`; a `decision = "error"` document also has `error`, a
finalized `check --only` document has `selected`, and a finalized `check --preflight` document has
`preflight` (early `decision = "error"` documents that fail before preflight planning, such as
usage errors or missing `--diff-base`, keep `scope = "preflight"` and omit `preflight`).

`checks` contains inventory, hygiene, and the configured
checks, in that order. Each check has `id`,
`kind` (`inventory`, `hygiene` or `check`), `tier` (null for built-ins), `enforcement`, `adapter`,
`evidence` (the evidence names the adapter produces), `metric_version`, `execution`, `outcome`,
`satisfied`, `caused_by`, `duration_seconds`, `budget_seconds`, `diagnostics`, `findings`,
`resolved_baseline_entries`, `unmeasured_baseline_entries`, `location_coverage` and `reason` (a structured explanation of
a non-passing adapter verdict, null otherwise); a measuring check may also carry a `measurement`
object (for example `{"tests": 12}`). Any adapter can report its measured tool identity as
`tool`, an object with string `name` and `version` fields; it is absent when no identity is reported.

With `[modules]`, `module-graph` reports ownership, extraction and interface findings in `findings`.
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
300-second allowance. Module graph extraction and contract evaluation share one 600-second
check budget. The allowance covers in-process analysis over bounded input and keeps the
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
filesystem.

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
Termination and reaping can add a small amount of time after the budget. The gate reads the tool
reports it parses in full (Ruff JSON, mypy JSON and Emacs byte-compile output). For other check
output, it captures up to 1 MiB and counts and discards any later bytes. A consumer therefore never
has to parse stderr to learn why a check failed.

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

1. **Elimination**. Deleting unused code shrinks everything the later layers measure.
2. **Architecture** (`module_graph`, `surface_owner`). Module boundaries decide where code lives and which module owns an external operation.
3. **Interface** (`variant_dispatch`, `env_surface`, `untyped_interior`, `clones`, `names`). This layer measures variants, inputs, duplication and names.
4. **Shape** (`shape`, `speculative_generality`). Function boundaries and signatures determine the units measured by detail checks.
5. **Detail** (CRAP, verification, comments, source characters, Emacs lint and the other debt-capable adapters). These checks measure the code left after the earlier fixes.

Run `worklist`, fix the active layer, run `check --prune all`, land the improvement, and repeat.
The active layer is the first with stored baseline debt or advisory debt findings. The order is
advice for prioritizing work. Reductions can land in any layer regardless of earlier debt.
Test runners and secrets
are correctness checks. A command check with a baseline or advisory enforcement declares its
layer in policy.
[Layer ledger and order rules](docs/SCHEMA.md#fixed-debt-burn-down-order)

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

The report lists every `max` debt entry whose
bound is above the check's threshold, ranked by churn times the current measured value, highest first.
Churn is the complete number of commits `git log --follow` reports for the file in the finding's
location; the filename is treated literally. A row gives churn, bound, current value, churn x value,
subject and location. Unrounded values are compared; the human report displays them to one decimal.

Alongside that debt, the report lists each measured `min` debt entry's bound, current value and slack
(current value minus bound). These floors do not need a source location or a churn count. `--json`
adds a `slack` array containing `check`, `subject`, `bound`, `value` and `slack` for each floor.
It also reports accepted entry counts by check ID in `accepted`.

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

The human report names the active layer and gives debt and accepted counts for each baseline.
The JSON result has an ordered `layers` ledger and `active_layer`, which is null when the ledger has no debt.
Its baseline summary lists the maximum debt bounds that still excuse a finding.
A read, parse or staging failure reports the affected input and exits 2 with no result on stdout.
[Debt result schema](docs/SCHEMA.md#result-debt---json)

### Locations

The `python_crap`, `mutation`, `variant_dispatch`, `elisp_crap` and `clones` adapters provide
complete locations: respectively the entire function range (including Python decorators), the mutated
function's range, every owner range of a vocabulary and a trial reader's caller, and both ranges of
every clone in a fingerprint group.
CRAP's module subject uses the span from its first to last outside-function node; that conservative
span can include intervening functions. Verification supplies every inline and file-wide suppression
line, one location per directive, but its test-count metrics have no source location. Python test
checks report partial location coverage. Findings for failed or errored pytest items name the
defining file and line, or line 1 of the item's collecting test file when the definition lies
outside the repository. When an xdist worker is lost, findings for unreported items name line 1
of each collected item's collecting test file. Command checks, inventory and hygiene have no
complete source locations.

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
Prune removes resolved entries in every layer and tightens selected bounds for measurements
that are repeatable on the same tree. Each selected check must be satisfied, and `all` also
requires every other check to be satisfied.
The gate validates the entire request before writing, so a failed check refuses all requested prunes.
The gate requires successful check execution and candidate identity sampling before writing any baseline.
An unknown id or a check without a baseline exits 2. A refused or failed prune makes the command exit 1
and leaves `decision` reporting the gate evaluation. If a write itself fails, earlier writes in the
same request may already have completed. Trusted prune uses the policy and proof declarations
from `DIR` and writes only the candidate baselines.

Layer order is advice. The candidate's `layers` and `active_layer` show where work ranks, and
the gate accepts baseline removals and tighter bounds in any layer. The `layer_order` comparison
uses the stored baselines at `--diff-base` or at HEAD on a dirty tree. Its `status` is `fail` when
`growth` names a loosened bound or a changed bound direction on an existing entry. New entries
follow the baseline trust and authorization rules. `base` gives the compared commit and source
when available. When both baselines use different metric versions, the gate skips that check
and lists its `id`, `base_version`, and
`head_version` in `metric_changes`. It reads common policy keys and stored baseline headers
without running historical advisory checks. `removed_checks` lists historical checks with
unregistered adapters. Base policy and baseline read errors set `status` to `not_measured`,
appear in `reason`, and reject the run. Otherwise, the status is `pass` when there is no growth.
An invalid explicit base is a usage error when the comparison needs a base. Authorized protected
edits also go through the comparison. The working tree and `--policy-from` policies are validated
in full.

The decision is `error` (exit 2) for invalid policy, usage or configuration, when the run exceeds
its limit, when the run directory cannot be removed, or when a test check cannot remove its temporary
suite directory, `rejected` (exit 1) when
inventory, hygiene, any enforced check or any obligation is not satisfied,
`partial` (exit 0) when a run scoped by `--only` satisfies its built-ins and enforced
checks, `preflight` (exit 0) when a `--preflight` run satisfies its built-ins and covered enforced
checks, and `accepted_with_exceptions` (exit 0) when every obligation and enforced check is
satisfied but at least one finding passes only through a baseline entry or an advisory check does
not pass, and `accepted` (exit 0) otherwise. Partial and preflight runs evaluate no obligations. The checks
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
reasons.commits = "not derived: chosen in GM2 without measuring map cost; derivation is queue row GTD"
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
python3 -I qg.py check --map repo-map.json
python3 -I qg.py --repo DIR survey --map repo-map.json
```

`check --map PATH` writes the repository map for that run to `PATH`. The flag also works
with `--json`. This repository's `make check` writes the map to `/dev/null` in its full gate run
and fails if projection fails.

`survey --map PATH` maps a Git work tree from tracked files without reading its
`quality-gate.toml`. It assigns every tracked file, including Gitlinks, to its
top-level folder, with top-level files in `root`, and reports only structural
module-graph rules. It measures history over up to 500 first-parent commits. It
writes the map to `PATH` and exits 0 when the snapshot is written, including when
the graph reports findings.

The `repo-map/1` snapshot records the revision, dirty state, policy digest, `state`, `decision`, run scope,
diff base, failed checks, and checks whose evidence is missing. It preserves unresolved edges,
global layer debt, clone groups, and the baseline entries reported by the result. Its
module → file → function tree includes the full check inventory with file classes and line counts.
It carries findings with source spans and measured CRAP, cyclomatic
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
Each module node reports `size` as its file count, text file count, and total text lines.
Its `fan_in` lists the other modules that depend on it, based on recorded graph edges.
Its `public_definitions` counts CRAP function rows marked `public: true`. Python CRAP checks each
dot-separated name component for a leading underscore, with an exception for double-underscore
special names. Emacs Lisp CRAP treats names containing `--` as private. Shell CRAP omits the flag.
If any row lacks the flag, the module reports `not measured` and lists the check IDs for those
rows in sorted order. A module with no function rows reports zero.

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

### Fix guidance

The gate bundles its fix order, general principles, and adapter-specific guidance in
[`quality_gate/guidance.toml`](quality_gate/guidance.toml). The JSON run document and repository-map
snapshot include guidance for every reported adapter. Rejected checks print the general guidance
and the recommended and refused fixes for each failing check. Every registered adapter must have
a guidance table for the gate to run.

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

    [checks.module-graph]
    adapter = "module_graph"
    tier = 1
    enforcement = "enforced"
    classes = ["python", "test"]

    [checks.lint]
    adapter = "lint"
    tier = 1                              # 1-4
    enforcement = "enforced"              # enforced or advisory

    [checks.clones]
    adapter = "clones"
    tier = 1
    enforcement = "enforced"
    min_tokens = 50                       # optional; this is the default
    reasons.min_tokens = "jscpd's default minimum clone size (its --min-tokens default); the gate pins jscpd"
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
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

    [checks.crap]
    adapter = "python_crap"
    tier = 1
    enforcement = "enforced"
    requires = "tests"                    # an earlier python_tests check id
    threshold = 6                         # optional; finite; this is the default
    reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"
    baseline = "quality-gate-crap.toml"   # optional; must name an existing file

    [checks.shape]
    adapter = "shape"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # optional; changed or tree
    base = "HEAD"                         # required; the diff base
    crap_check = "crap"                   # required; the id of a python_crap or elisp_crap check
    max_chain = 6                         # optional; this is the default
    reasons.max_chain = "not derived: no recorded origin; derivation is queue row GTD"
    clone_min_tokens = 30                 # optional; 20-49; this is the default
    reasons.clone_min_tokens = "not derived: no recorded origin; derivation is queue row GTD"
    clone_similarity = 0.95               # optional; 0.5-1.0; this is the default
    reasons.clone_similarity = "not derived: no recorded origin; derivation is queue row GTD"

    [checks.mutation]
    adapter = "mutation"
    tier = 1
    enforcement = "enforced"
    scope = "changed"                     # only changed
    base = "HEAD"                         # required; the diff base
    mutant_seconds = 10                   # optional; this is the default
    reasons.mutant_seconds = "allow up to 10 seconds for one mutant's tests"
    function_mutants = 20                 # optional; this is the default
    reasons.function_mutants = "cap the example at 20 mutants per function"
    run_seconds = 300                     # optional; this is the default
    reasons.run_seconds = "cap the whole mutation check at five minutes"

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

Give each explicitly configured nonzero numeric key in a check or in `[history]`
a non-empty entry in its `reasons` table, as shown by `reasons.min_tokens` above.
`tier` sets ordering and needs no reason. A zero threshold allows no findings and
needs no reason. Consumers add these reasons at their next gate pin bump. The
editor adds them at EHC.

Notes:

* `pattern` is matched with `fnmatch.fnmatchcase` against the repository-relative path. `*` matches
  slashes too, so `*.py` matches Python files at any depth.
* Every enumerated file must match exactly one rule, and every rule must match at least one file.
* With module contracts enabled, every inventoried code file must match exactly one declared
  module. Module `files` patterns use the same case-sensitive repository-relative matching as inventory rules. Every module pattern
  must match code, and multiple patterns may match the same file within one module. Entry points
  are exact owned code paths. Dependency allowances name declared modules. Use an explicit empty
  `[modules]` table for a code-free tree.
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
* A `python_tests` check needs `run` and a one-group `tests_pattern`; `skipped_pattern` is optional
  with one group. Its `{python}` and `{python-prefix}` tokens are described in [Per-test CPU budgets](docs/checks/test_cost.md#per-test-cpu-budgets).
  Coverage defaults to `coverage = "line"`. Set `coverage = "branch"` to score untaken branches
  in the dependent Python CRAP check. The tests result reports the coverage mode and the cores used,
  or gives a reason when the core registry cannot be read. Python CRAP baselines use
  `python-lines/1` for line coverage and `python-lines-branches/1` for branch coverage.
  Pytest-xdist uses a gate-owned scratch directory when no `--basetemp` is configured.
  Coverage includes registered datasets from local pytest-xdist workers. Unsupported worker
  options and unregistered coverage datasets fail the check.
  Test-cost confirmation runs a single pytest node ID in a fresh process without xdist workers.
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
  not count. An added file-wide suppression fails unless a baseline entry covers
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
extra occurrences) and, for measuring adapters, an optional `baseline` path. A check with no entries
needs no `baseline` key: without it the check accepts no baseline entries. A baseline begins with the
check's identity and then holds `[[entry]]` tables:

    check = "clones"
    metric_version = "jscpd-clone-occurrences/1"

    [[entry]]
    subject = "76c7cbddc2677be2"
    bound = 1
    files = ["src/a.el", "src/b.el"]
    reason = "the two front ends deliberately mirror each other"
    accepted = true
    expires = 2026-12-31

* `check` and `metric_version` must match the policy's check id and metric version. A missing or
  mismatched header is a configuration error; migration is a hand edit.
* `--record` and `--prune` write exactly this layout: the two header keys, one blank line, then the
  entries. The writer adds no comment lines.
* Two checks may not name the same baseline path, including `./PATH` aliases. That is a configuration
  error, because pruning one would drop the other's subjects.
* A `baseline` key must name a real file; one naming a missing file is a configuration error when
  the policy loads, naming the check, the key and the path. A consumer whose policy still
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
* An entry without `accepted` records debt. Its `reason` is optional and may be empty.
* `accepted = true` records a deliberate bound, such as an achieved minimum floor. It requires a
  `reason` containing non-whitespace text. `accepted = false` and other values are refused.
  Accepted entries appear in per-check `accepted` counts and are excluded from debt totals and
  worklist rows. Both kinds bound their subjects in the same way. Prune preserves the entry kind
  and reason of every entry it keeps. The writer emits `accepted` only when true and `reason` only
  when non-empty.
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
A finding above its `max` threshold passes if its value is within the subject's unexpired
baseline bound. A `min` finding passes if its value is at or above the subject's unexpired
baseline bound. Such a finding keeps its raw value and is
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

`--prune` drops resolved entries and tightens bounds for repeatable measurements to the measured
value (lowers a `max` ceiling, raises a `min` floor). It keeps surviving bounds for sampled
measurements, such as test cost, because values can vary between runs on the same tree.
It never weakens a bound or adds an entry, and it refuses (exit 1, writing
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
ruff 0.17.0, coverage 7.16.2, shfmt 3.14.1, betterleaks 1.10.1, mypy 1.18.2 (with mypy_extensions,
pathspec and typing_extensions), and pytest 9.0.2 (with iniconfig, packaging, pluggy, pygments,
pytest_xdist and execnet for the gate's own test suite), including the archive URL, SHA-256,
payload SHA-256, archive format and binary path.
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
* `module-graph` is enforced at tier 1.
  The graph rejects dependency cycles across the configured Python, Emacs Lisp, and shell classes.
  The tree rejects cyclic file edges, bypassed folder interfaces, and folder cycles across
  the full source inventory. The JSON reports record the dependency locations.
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
pushed commit's first parent. Earlier commits in the push were judged by their
own landing gates. If the pushed commit has no parent, CI fails and names the
commit. Approval lets the candidate program and policy run together when a push
introduces a baseline format or metric version the base program cannot read.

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
tip of the push after it lands on `main`.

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

In every layer, a hand-written accepted entry requires a reason. Pruning removes resolved entries
and tightens surviving bounds.
