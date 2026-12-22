# code-quality-gate

A reusable, offline code-quality gate for repositories that want every file classified, every
reason recorded, and every check declared by policy.
Its core is one standard-library Python 3.12 command plus pinned external tools; the Python test
and CRAP adapters also load the pinned coverage wheel from the tools cache. A consuming repository pins it as a git
submodule and keeps its own `quality-gate.toml`. The policy and result contract is
[`docs/SCHEMA.md`](docs/SCHEMA.md). The gate judges the tree it checks using that tree's own
policy and tool configuration. This README explains how to use it.

See [docs/checks/](docs/checks/) for each check's documentation.

The gate is deliberately narrow. It owns the orchestration no maintained tool owns end to end:

* **inventory** - every tracked or stageable file matches exactly one class rule, with a reason;
* **hygiene** - tracked ignored files require an explicit publication policy, forbidden
  paths and oversized files fail, and enumeration errors fail;
* **checks** - checks are declared in policy and run in policy order; adapters measure, the core decides;
* **tools** - external tools are pinned by version, URL, archive SHA-256 and payload SHA-256,
  and fetched explicitly;
* **result** - `check --json` writes one machine-readable schema-3 result that separates execution,
  the adapter’s raw outcome and policy satisfaction, and carries diagnostics.

Test runs and per-function CRAP scores are measured evidence. Each [CRAP check](docs/checks/crap.md)
uses `adapter = "crap"` and names one language sub-table.

| Language | CRAP sub-table | Coverage evidence |
| --- | --- | --- |
| Python | `[checks.<id>.python]` | Measured with coverage.py during the Python suite |
| Emacs Lisp | `[checks.<id>.lisp]` | Measured with Edebug during the ERT suite |
| Shell | `[checks.<id>.bash]` | Measured with Bash xtrace during the required test suite |

The archived implementation can be inspected with
`git show archive/result-reuse-2026-10-30:PATH`, or by checking out that tag.
The archived owners adapter can be inspected with
`git show archive/owners-2026-10-31:PATH`.
The baseline ratchet archive tag is `archive/baseline-ratchet-2026-12-12`.
Restore its tree with `git checkout archive/baseline-ratchet-2026-12-12` or check out
commit `654d8e7e64a49ee09ff7436ad16680b6a87c2cd8` directly. See the
[removal audit](docs/RATCHET-REMOVAL.md) for the deleted definitions.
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
configured check naming its adapter and that
adapter’s keys, including its threshold when applicable. The shape is in
[Configuration](#configuration) and [`docs/SCHEMA.md`](docs/SCHEMA.md).

**Tools.** `tools fetch` installs the pinned tools once, and every later run is offline and verifies
each install before it is used. See [tools](#tools).

**Run.** `python3 -I qg.py check` runs inventory, hygiene, and the
configured checks in policy order,
with `--json` for one result document and `--only` for a partial run. See [check](#check) and
[Run identity](#run-identity).

**Result.** The run reports a decision, an exit code and, with `--json`, one machine-readable result
document. See [Exit codes](#exit-codes) and [the result contract](docs/SCHEMA.md).

**Languages.** A language plugs in through an adapter, or through the generic `command` adapter for
any tool that reports its result through an exit status. See [Configuration](#configuration).

The three consumers differ in language, in how `[code]` is detected, in their classes and checks, and
in how each one invokes the gate.

| Consumer | Language | `[code]` | Classes, then checks | How it runs the gate |
| --- | --- | --- | --- | --- |
| This repository | Python, with Emacs Lisp helpers and a Git hook | `*.py`, `*.sh`, `*.el`; shebangs `sh`, `bash`, `python*` | `python`, `entry`, `test`, `hooks`, `elisp`, `elisp-suite`, `config`, `ci`, `make-toml`, `doc`, `fixture`. Checks in policy order are `secrets`, `module-graph`, `module-depth`, `surface-owner`, `api-shape`, `lint`, `names`, `types`, `untyped-interior`, `clones`, `source-chars`, `path-scope`, `comments`, `swallowed_errors`, `compat_shims`, `speculative_generality`, `env_surface`, `tests`, `crap`, `shell-crap`, `test-only`, `shape`, `native-shape`, `variant-dispatch`, `verification`, `elisp-tests`, `elisp-crap`, `test-cost`, and `fails-first`. | `make check` runs `python3 -I qg.py check --full`. CI runs on pushes to `main` and on manual dispatch. |
| A shell and Python agent harness | Shell and Python | `*.py`, `*.sh`; shebangs `sh`, `bash`, `python*` | `python`, `test`, `shell-tested`, `shell-sourced`, `shell-probe`, `config`, `build`, `doc`, `gate`; command checks for Ruff, ShellCheck and JSON, `clones`, `tests` (`tests` with a Python runner), `crap` (Python `crap`), `verification` | A runner gates each candidate with `check --full` on the candidate tree |
| An Emacs Lisp editor configuration | Emacs Lisp, with shell helpers | Emacs Lisp sources and their shell helpers | `modules`, `tools`, `suites`, `startup`, `shell`, `config`, `data`, `docs`, `fixture`, `gate`; `emacs-tests`, `tooling-tests` (`tests` with a Lisp runner), `emacs-crap`, `tooling-crap` (Lisp `crap`), byte compilation, Checkdoc, `shellcheck` (`command`) | Ran beside its own older gate, recording parity first |

### Standard profile and consumer migration

Every consuming repository runs the gate's standard profile for the languages detected in its
inventory. Each [check document](docs/checks) states its standard profile rule and its catalog rules.
Each rule is repository-wide or names a language evidence driver, and the runner records and
prints `{prefix}: {language}: not measured (no {driver} reader)` once per selected language
without that driver.
The gate's own policy uses the standard thresholds.

Policy loading fails if a required adapter lacks its standard coverage, if a required rule
reads code in a language it has no driver for, if no required per-file rule has a driver for a
language with code, or if a check loosens a standard threshold. An unmeasured language's error names
the rule, the language (`unknown language` when none is detected) and one file with its class. A
coverage error names the adapter and, when applicable,
the language and file count, and the first unselected file with its class. A threshold error
names the check, configured threshold and standard.
The gate owns the Ruff floor: a Ruff configuration that sets `select` must include `E`, `F`, `W`,
`B`, `N`, `ANN`, `RUF100`, `PLR0124`, `FBT`, `PLR0913` and `D100`–`D103`, and any Ruff
configuration sets `line-length` and `lint.pycodestyle.max-line-length` to at most 110 and
`lint.pylint.max-args` to at most 5. A consumer may add rules (including with `extend-select`) and
tighten any limit; a narrowed selection or loosened limit is refused while the policy loads and
names the rule or limit. A Ruff configuration also may not exempt a name or a floor rule:
`ignore-names`/`extend-ignore-names` entries and ignores of floor rules are refused while the
policy loads, naming the setting and entry. Names a framework imposes are accepted only under
a verified `@override`.
The gate also owns the naming minimums: `[names].banned` must include `x`, `tmp`, `temp`, `data`,
`obj`, `res`, `val`, `ret`, `foo`, `bar`, `baz`, `l` and `s`, and `min_length` must be at least 2.
A consumer may add banned names and raise the length; a missing banned name or a shorter length is
refused while the policy loads.
Bash requires the available shell checks. `lint`, `tests` and `verification` are required for Python,
Emacs Lisp and Bash. When upgrading the gate pin, each consumer with shell files selects them in
`lint` and `verification`, installs ShellCheck, and deletes its own ShellCheck `command` check.

The candidate policy must cover the candidate tree.
When upgrading the gate pin, add a `secrets` check to every consumer policy and install
the pinned Betterleaks scanner. Consumers with Python also need a `types` check assigned
to their Python classes. They also need an [`untyped_interior` check](docs/checks/untyped_interior.md#untyped-data-entry)
selecting Python. Consumers with Python or Emacs Lisp must configure
the [naming policy](docs/checks/names.md#source-names), assign `names` and `api_shape` checks
to their source classes, and declare the package error root under `[api_shape]`.
The editor repository's next pin bump must satisfy these requirements and the rest of the profile.

The `secrets` check scans a private snapshot directory offline and
scans any root scanner ignore files separately so their contents are checked and their rules
cannot suppress findings.

A class-scoped check selecting zero files reports `not_applicable` and `0 files`. The JSON
result records the outcome and the summary counts it separately, as in
`check: passed with 1 not applicable`. If a required check selects zero files while its inventory
contains a language it covers, the check fails and names the classes and the detected file count.

### Upgrading consumer pins for module contracts

At the next gate pin bump, delete `[checks.module-contracts]`. With a `[modules]` declaration, include
every class that contains owned code in the graph check. Update the policy
together with the gate pin.

## Requirements

* Python 3.12 or later (the command uses `tomllib` and coverage uses `sys.monitoring`).
* Git.
* Perl with its core `CPAN::Meta::YAML` and `JSON::PP` modules for this repository's workflow tests.
* Emacs 30.1 or later for the Emacs Lisp checks.
* ShellCheck 0.7 or later for Bash lint.
* The pinned jscpd binary in the tools cache for clone checks.
* The pinned ruff binary in the tools cache for Python lint.
* The pinned coverage 7.16.2 wheel for the running interpreter in the tools cache for the Python
  adapters: `coverage_cp312` on Python 3.12 and `coverage_cp313` on Python 3.13, Linux x86_64. On any
  other interpreter the Python adapters are unsupported and name the running version and the pins.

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
`tools.py` owns the pinned tool lock and extraction, `ratchet.py` evaluates measured findings against thresholds,
`clones.py` measures jscpd clones, `suites.py` dispatches test runners, and `python_tests.py` and
`covrun.py` run tests under coverage,
`python_crap.py` joins coverage with `ast` complexity, `shell_crap.py` scores Bash trace evidence
with complexity from shfmt, `crap.py` defines the score for all three languages,
`mutation.py` mutates changed functions and refuses a change whose tests survive,
`variant_dispatch.py` refuses a
vocabulary listed in two places and a format guessed by trial, `elisp_tests.py` and
`elisp/qg-elisp-child.el` run an ERT suite with Edebug coverage, `elisp_crap.py` and
`elisp/qg-elisp-complexity.el` join that coverage with the Emacs Lisp decision rules,
`elisp_lint.py` and `elisp/qg-elisp-lint.el` run byte compilation and checkdoc,
`verification.py` measures test counts and source exclusions,
`source_chars.py` rejects invisible control characters in selected source,
`path_scope.py` detects hard-coded home and checkout paths and escaping relative paths,
`coverage_tool.py` loads and combines the pinned wheel's data,
`checks.py` runs every adapter and assembles the
result, `gate_result.py` computes the decision, `identity.py` owns run identity (the policy,
tools lock and Ruff configuration captured before and after the checks), and `cli.py` holds the
argument parser and dispatch. `qg.py` is only the entry point.

Define a new check's `ADAPTER` in its own module and add it to the tuple in `adapters.py`.

An adapter is a descriptor, not a branch in the core. It declares its name, configuration keys and
parser, run function, location coverage, number display, subject noun, failure wording,
and budget. It also declares whether the check runs a test suite or other repository code
(`runs_suite`). Checks with `runs_suite` run alone.
The parser declares each configured check's evidence. A check produces tests exactly when that evidence
includes `tests`.
The registry is the only list of supported adapters, and it is also the rule catalog. Each adapter
descriptor names its rules: a rule id unique within the adapter plus the exact languages its evidence
drivers read. Every distinct kind of finding is its own rule, and the built-in `inventory` and
`hygiene` checks are catalog entries in the same form. A rule id is `<adapter>/<rule>`. For a
delegated analyser the rule is the analyser run for its language: Ruff and mypy for Python,
ShellCheck for Bash, and the Emacs byte compiler and Checkdoc for Emacs Lisp. The optional adapters
`command`, `mutation`, `module_depth` and `test_cost` run only when a consumer's policy enables them.
Every finding in result JSON carries `rule`, one catalog rule id of its check's adapter, and finding
lines print it. Registration refuses a rule that lists a language its adapter's drivers do not read or
omits one they do. A test adapter reports how many tests ran and
were skipped, and its outcome. A metric adapter returns findings. Verification's
test prerequisite is every earlier check with `tests` evidence: `tests`,
and `command` checks with `tests_pattern`; a policy lists every Python `crap` check before its
`verification` check, and checks run in policy order.

Independent checks can run concurrently in forked workers. Adjacent `module_graph` checks
share a worker when dispatched concurrently, and results and output are delivered in policy
order. At CLI startup, the worker pool is half the detected worker count rounded down, with
a minimum of one. In-process calls that pass `argv` keep checks sequential. The CLI's `workers:`
line reports the worker count and the dispatch limit.

The parent process decodes JSON evidence documents and tool results through one strict loader before
validating their adapter-specific shape. Duplicate object names at any depth are invalid, even when
their values agree; the diagnostic names the duplicated name with a bounded excerpt. `NaN`, `Infinity`
and `-Infinity` are invalid JSON too. Each reader reports these through its existing invalid-JSON path,
so a later object member cannot erase an earlier failure or measurement.

The descriptor's `subject_noun` labels subjects in failure messages: `"clone"` gives
`new clone X` for subject X. The default empty noun prints the bare subject. Its
`failure_wording` defaults to `"metric"` for `value X exceeds threshold Y`. The `"occurrences"` form used
by clones prints `occurs X time(s), exceeding threshold Y`. These choices come from
the descriptor, including when it is registered under another name.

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

### Worker count

The worker count defaults to the number of logical CPUs in the process's affinity mask, capped by
the effective cgroup CPU quota. Run `python3 -I qg.py check --cpu-unit physical` to count the
physical cores represented in the affinity mask under the same quota. Physical mode requires
readable, consistent CPU sibling masks from Linux sysfs.

The gate sets no memory limit of its own. The enclosing cgroup bounds memory: the agent sandbox,
a jail scope's `MemoryMax`, or a CI container.

The CLI reports the worker count and the check pool once on stderr at startup:
`workers: <W> <unit> workers; checks run up to <P> at once`.

### inventory

    python3 -I qg.py inventory
    python3 -I qg.py --repo /path/to/repo inventory
    python3 -I qg.py inventory --list python
    python3 -I qg.py inventory --listing

The first form prints a summary such as `inventory: 42 files match 7 rules`, followed by one line
`allowance <id> <kind> <key> <subject>` for every policy allowance entry, every entry the Ruff
configuration exempts, and every inventory classification rule whose class is not code or is a test
class. Classification entries have kind `classification`, key `rule`, and subject
`<pattern>:<class>`. A Ruff configuration that cannot be read is an error. Each stable `id` is the
SHA-256 of the kind, the policy key and the subject, in sorted
order, so two checkouts or working directories list the same ids for the same tree and one added
entry adds one id. `--list CLASS` prints the
files of one class, one per line, and prints nothing for a known but empty class. It exits 2 for an
unknown class, so a Makefile can use it as the single source of file lists:

    python_files=$(python3 -I qg.py inventory --list python)

`--listing` prints only the allowance lines and exits 0 for land-time comparison, without deciding a
gate result. It lists every check whose adapter this gate does not know as one entry of kind
`unknown-check`, key `checks.<id>.adapter`, and subject `<id>:<adapter>`, followed by every other
allowance entry. Plain `inventory` and `check` still refuse an unknown adapter at load.

Inventory fails (exit 1) and prints every violation when a file matches no rule, a file matches more
than one rule, a rule matches no file, a rule has an empty reason, a rule names a class that does not
exist, or a code file (by pattern or shebang) is placed in a class whose `code` is not true.

A `[classes.NAME].checks` list is refused at load, naming the key: each check selects files by the kinds its adapter judges, narrowed by its optional `classes` key.
A code file is detected by fnmatch against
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
environment access, swallowed errors, names, module edges, CRAP, and native suites.
Each measurement field of a language record is one capability.
Registration refuses a check whose profile rule names anything else, and the standard profile, file
selection, and execution all look the reader up in the same record.
[The adapter composition](quality_gate/adapters.py) owns the immutable driver table for Python (`python`),
Emacs Lisp (`lisp`), shell (`bash`), Makefiles (`make`), TOML (`toml`), and YAML (`yaml`).
The Makefile, TOML, and YAML records supply only comments, and `profile=False` keeps their files
outside the standard profile. A check that requests an unavailable
measurement reports the language and measurement as unmeasured.

To add a language, bind one record in the language registry. Put its measurement
functions in a language-owned module and declare that module in the gate's module
map. Name the language in `SourceLanguage` in `quality_gate/files.py` with its suffixes
and namespaces, and add any new interpreter name to the table beside it. Use `None` for unavailable measurements. Check modules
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
install against them before importing it, so a coverage upgrade is checked by the same
descriptor in the parent and the child. A mismatch or an invalid tree makes the check `unsupported`; the
message names the tool, the install directory, and the expected and actual digests, and nothing from
that install runs. Reinstall the pinned tools with `tools fetch`
after upgrading the gate. Existing installs made before payload pinning, or with a `__pycache__`
directory, fail this verification and must be reinstalled with `tools fetch`.
Imports of the installed coverage package run with bytecode writing disabled in the gate process,
`covrun.py` and the children it starts, so a verified install stays byte-identical after use.
covrun starts coverage through its API (`coverage.Coverage(..., check_preimported=False)`), not
`coverage run`, so no start warns about already-imported files: covrun imports nothing from the
measured program before the start.

An archive without `format` is a tar archive. `format = "wheel"` marks a Python wheel: it is a zip, so
it is extracted with `zipfile` under the same safety rules. The wheel's install directory is what the
Python adapters put on `sys.path`; for coverage that is `coverage_cp312-7.16.2/` on Python 3.12 and
`coverage_cp313-7.16.2/` on Python 3.13, and its `binary` entry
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
    python3 -I qg.py check --map repo-map.json
    python3 -I qg.py check --progress
    python3 -I qg.py check --base main --json
    python3 -I qg.py check --only lint clones
    python3 -I qg.py check --preflight --diff-base REV

`check` runs `inventory` and `hygiene`, followed by the configured checks in policy order.
It prints progress on stdout and failures on stderr. When inventory fails, hygiene still runs
and subsequent checks report that inventory blocked them. A policy with `[modules]` requires
a `[checks.module-graph]` table. See the [module declaration schema](docs/checks/module_graph.md#module-contracts-and-consumer-cutover).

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
corpus membership, runtime inputs, dependency binding, and input identity changes,
and their Preflight answer column says what `check --preflight` answers for each case.

A plain `qg.py check` gives the tree's compliance status in the JSON result's
`state` field. The gate judges a change only with `--diff-base REV`. Without that flag,
the fails-first change check is `not_applicable` and diff-sensitive state checks
use their configured bases. `--base` sets the scope reference independently.
When findings fail in multiple layers, the check summary identifies the first failing layer
and names the later layers whose findings wait for it. A targeted pass has the same decision as
full verification with the same current inputs and judged change. Full verification
requires an explicit `--full` run
with `scope: full` and a decision of `accepted`.

When a finalized check has a resolved base, `change_cost` reports additions and removals
from that commit to the candidate revision. It counts lines, definitions, files, modules,
outgoing import edges, policy keys, environment reads, and tool pins.
The check prints a single `check: change cost:` line with the nonzero counts. The JSON
result includes zeros and a reason for each unavailable measurement. Cost is review
information and has no effect on check outcomes, the decision, or the exit code.
See [change cost in the result schema](docs/SCHEMA.md#change-cost) for base selection
and counting rules.

A rejected run's stderr summary lists only its **root** failures. A failure is a consequence when the
gate itself can name its cause: an unsatisfied check whose dependency is unsatisfied. A check's dependency is its `requires`
check; a test-measuring check without `requires` depends on every earlier check that produces
`tests` evidence.
Chains resolve to their roots, and a consequence can name several, deduplicated in summary order:
the order of the checks in the policy.
The rule is decided from the policy and the results' satisfied status, never from message text.
The final line `check: failed (...)` names the roots in the usual order. When consequences exist, the preceding line is
`check: consequences (ENTRY because CAUSE[, CAUSE...]; ...)`, where each entry is spelled as the
summary spells it and `CAUSE` is a root check id. A consequence still rejects and still exits 1.

`check --only CHECK [CHECK ...]` runs inventory and hygiene, then the selected checks and their
requirements in policy order. It remains partial when combined with `--base`, which records the
scope reference for diagnostics. The
suite runner uses the policy's configured arguments in both cases. An unknown or repeated check id
is a usage error. `--full` excludes `--only` and `--base`.

`make preflight DIFF_BASE=<sha>` runs the gate on changed files and never passes a change by
itself.

`check --preflight --diff-base REV` runs inventory and hygiene, then every configured check in
policy order, including every check that runs a test suite or consumes suite evidence, and
reports `scope: preflight`.
`--diff-base REV` is required, and `resolved_base` and `changed_paths` come from it. Without it, the
run is a usage error naming `--preflight` and `--diff-base`. `--preflight` cannot be combined with
`--base`, `--full` or `--only`. Each conflict names both flags
before any check runs. A preflight
never decides `accepted`. Its result has `preflight.changed_only`, `preflight.widened` and
`preflight.selected`, in policy order. A check skipped because inventory
failed is reported in its own check row instead. Its passing summary line starts with
`check: preflight passed`.

A file-local check reads each file alone with only policy inputs: `comments`, `names`,
`source_chars`, `swallowed_errors` and `untyped_interior`. In a preflight it measures only the
changed files, and the result lists it in `preflight.changed_only`.
It measures every file and records `{id, reason}` in `preflight.widened` when the changed paths
include the policy, tool lock, gate source or gate checkout. The reason names each path.
These fields describe the plan. If inventory failed, the check's own row records the skip.

The suite-evidence checks `fails-first`, each CRAP check, `test-cost` and `verification` consume
the suite run the preflight already selects. They judge only the changed files and the selected
tests, and the result lists each in `preflight.changed_only`. A CRAP check whose files did not
change is not applicable. When no test runs, changed Python code scores as unexecuted, and test-cost
has nothing to judge. A changed script that no selected test starts is reported as not measured.
In a preserving commit range, `fails-first` also blocks every public name added or removed since the
base, because such a range changes the public interface and must be labelled behaviour change.

A preflight runs a `tests` check with a Python runner only on the files that reach the change. It selects the
files the check selects that are changed paths or that transitively import a changed path through
the edges the policy's `module_graph` check measured earlier in the same run, whatever their names,
and lists `{id, files}` in `preflight.selected`. A unittest command, or the shared unittest runner,
loads each selected file that its discovery would load, under the `-s` start directory and matching
the `-p` pattern, by module name with the standard unittest loader, so the file contributes exactly
what unittest loads from that module. A pytest command collects as it does in full and keeps the
items whose collecting file is selected. The test count is the check result's own.
When no selected file reaches the change, or the runner reports with exit status 5 that it
discovered no test in the selected files, no test runs, the check passes, and its reason says
`no test file imports the change: no test ran`. The suite runs whole instead, with
`{id, reason}` in `preflight.widened`, when the policy has no `module_graph` check that the preflight
runs or orders it after the suite check, the graph was not extracted or has an unresolved import or
a reader refusal, a changed path is not a module in the graph or no longer exists, a changed path is
the policy file, the tool lock, a gate source file or in the gate checkout, the command built for
the suite cannot carry a selection, a unittest command is not discovery with `-s` or passes a positional discovery argument, a package
`__init__.py` at or below its start directory on the way to a selected file defines `load_tests`, or
the suite runner has no file selection: the Emacs Lisp runner, or a `command` check with
`tests_pattern`.
A preflight never refuses to run a suite. A selected failing test rejects
the preflight as it rejects the full run.

Ownership is static: a test that reaches changed code without a static import, for example through
a subprocess or a data file, is not selected. The full gate is the final check.

Gate-authored Git inspection suppresses optional Git writes, including index
stat refreshes. This guarantee excludes policy checks and their
subprocesses, Git-configured external helpers, partial-clone lazy fetching, and concurrent writers.

`check --json` writes exactly one JSON result to stdout and sends all human-readable lines to stderr.
The result schema is `3`. Its
top-level keys are `schema`, `gate_version`, `revision`, `dirty`, `policy_sha256`, `decision`, `state`,
`checks`, `ledger`, `rules`. A `decision = "error"` document also has `error`, a
`check --only` document has `selected`, and a finalized `check --preflight` document has
`preflight`. The `rules` object has `ran` and `not_run` arrays of catalog rule ids. A clean result
proves every rule that ran found nothing, and it names the rules that did not run. The final
`check: passed` line lists both groups too. A rule ran when a check of its adapter measured a file in
a language the rule reads; a repository-wide rule ran when its check completed with a verdict.

`checks` contains inventory, hygiene, and the configured
checks, in that order. Each [check document](docs/checks) states its catalog rules on one `Rules:` line.
Each check has `id`,
`kind` (`inventory`, `hygiene` or `check`), `adapter`,
`evidence` (the evidence names the adapter produces), `metric_version`, `execution`, `outcome`,
`satisfied`, `caused_by`, `duration_seconds`, `budget_seconds`, `diagnostics`, `findings`,
`location_coverage` and `reason` (a structured explanation of
a non-passing adapter verdict, null otherwise); a measuring check may also carry a `measurement`
object (for example `{"tests": 12}`). Any adapter can report its measured tool identity as
`tool`, an object with string `name` and `version` fields; it is absent when no identity is reported.

The top-level `ledger` array records what each check measured, not measured or excluded. Besides the
per-check language rows, every policy allowance entry appears as an `excluded` row with its `id`,
`kind`, `key`, `subject` and `paths`; inventory prints the same ids. Dynamic evaluation of data is a
`not measured` row naming its file and line: Python `eval` and `exec`, Bash `eval` and a non-literal
`bash -c` or `sh -c` argument, and Emacs Lisp `eval`. A file or Ruff configuration the gate cannot read
for these rows is `not measured` too. For `surface-owner` alone, so is a process launch whose program the
source does not spell out. A check with a `not measured` row never passes.
The ledger makes allowances visible and countable and refuses none of them.

With `[modules]`, `module-graph` reports ownership, extraction and interface findings in `findings`.
A `module-interface` finding includes the file edge with its line and kind, both module owners,
the failed conditions and the destination's sorted public entry points. If inventory failed,
the contract has `caused_by = ["inventory"]`.

`execution` is `completed`, `budget` (a budget expired), `signal` or `error`.
The adapter's raw `outcome` is `pass`, `fail`, `not_applicable`, `unsupported` or `error`.
Later bounded and proof adapters add `proved`, `no_counterexample` and `unknown`. `satisfied` is true when the
policy requirement is met. A failed check keeps `outcome = "fail"` and
blocks the whole-tree judgement. Missing evidence is `unsupported`. The policy checks have one wall-clock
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
prerequisites.

Every finding in result JSON carries `rule`, a catalog rule id of its adapter, and finding lines
print that rule id. A numeric finding has `subject`, `rule`, `value`, `threshold`, `blocking`,
`location` and `locations`.
Python CRAP findings carry `cc`, `statements`, `executed` and `excluded_lines` in `measurement`.
Emacs Lisp CRAP findings carry `cc`, `points` and `hits`. The gate compares unrounded values.
A value at its threshold passes.

Test failure findings use value `1` and threshold `0` and are blocking.
Their display location is `unittest` for Python or the configured suite path for ERT.
Source spans are unavailable, so `locations` is null. Failure details stay in the check's log.

### catalog

    python3 -I qg.py catalog [--fixtures DIR] [--complete] [--gate DIR]

`catalog` proves catalog rules against fixtures, the TOML files of `tests/fixtures/catalog/` or of the
directory that `--fixtures` names. A fixture names its `rule`, its `language`, whether the gate must
`flag` or `pass` it, and the `files` of a minimal consumer tree with its policy. A rule that judges
history or a diff base also lists `commits`; its first commit is the base and each later commit is the
candidate, so a diff-sensitive check judges from that base. [The schema](docs/SCHEMA.md#catalog-fixtures)
defines each field.

The command commits each tree to a temporary repository, runs this gate's `check` limited to the rule's
check, and prints the rule id, language, expected verdict and outcome. It exits 1 and names each case on
stderr when

* a `flag` fixture gives no blocking finding of its rule;
* a `pass` fixture gives any blocking finding;
* a fixture is not measured;
* a fixture names a rule this catalog lacks, or a language the rule does not read;
* `--complete` is given and a rule lacks a `flag` or a `pass` fixture for a language it reads,
  naming the rule, the missing verdict and, when the gate records why the fixture cannot be built,
  the reason.

A malformed fixture, or a directory without fixtures, is a usage error.

`--gate DIR` runs `DIR/qg.py check --json` on each tree instead and judges that document here, so a trusted
gate can judge a candidate without running the candidate's own `catalog`. A fixture for which the
candidate's document cannot be read is not measured.

This repository has fixtures for every rule and language of `shape`, `speculative_generality`,
`api_shape`, `variant_dispatch`, `untyped_interior`, `compat_shims`, `swallowed_errors`, `comments`,
`names`, `crap`, `clones`, `source_chars`, `path_scope`, `module_graph`, `module_depth`,
`surface_owner`, `env_surface` and `secrets`, for the rules of `tests`, `test_cost`, `fails_first`,
`mutation` and `verification` that a fixture tree can prove, for the `profile/ruff-floor` and
`profile/names-floor` refusals, and for the `inventory/classification` and `inventory/unknown-check`
allowance kinds. For a rule with a standard bound, the
`flag` fixture is the nearest case that the bound flags and the `pass` fixture the nearest that it
allows, so a raised bound fails the `flag` fixture. Fixtures are data only. A rule is not proven for a
language when a fixture tree cannot hold its minimal case, such as invalid UTF-8 or a tracked symlink,
when it runs an analyser that the gate does not pin, when its finding is only non-blocking, or when the
language's reader cannot complete with a finding of the rule. `catalog --complete` fails on each such
rule and names the reason, and the gate's suite fails when any other rule or language lacks a fixture.

A passing run proves that each listed rule flags its fixtures and holds its bound. It does not prove that
the rule flags every instance of its defect kind.

### External surface ownership

`surface_owner` groups external surfaces by role and spelling across production Python, Emacs Lisp and
shell files, and reports each one that several modules use. Its Command role covers process launches.

- In shell, every simple command is a launch except shell builtins, functions defined in measured files
  and the POSIX utilities. That list is gate data from the
  [Open Group Utilities index](https://pubs.opengroup.org/onlinepubs/9799919799/idx/utilities.html).
- In Python and Emacs Lisp, a launch counts for every program that the literal data it reads may supply,
  such as each row of a launch table.
- A launch whose program the source does not spell out is a `not measured` ledger row naming its file and
  line, so the check does not pass.

The check proves that each program has one owning module. It does not judge which role may call that
module: a rule such as "Opus never builds from scratch" stays a test in the repository's own suite.
[Launches read, limits and finding format](docs/checks/surface_owner.md)

### Fixed debt burn-down order

The gate uses the same order for every repository.

1. **Elimination**. The `test-only` check reports definitions reachable from tests
   whose production callers are also test-only. [Test-only definitions](docs/checks/test_only.md)
2. **Architecture** (`module_graph`, `surface_owner`). Module boundaries decide where code lives and which module owns an external operation.
3. **Interface** (`module_depth`, `variant_dispatch`, `env_surface`, `untyped_interior`, `clones`, `names`). This layer measures variants, inputs, duplication and names.
   [Module depth](docs/checks/module_depth.md) allows a production file at most 18 names that other
   files use: only module-level definitions count, and a use counts only when it resolves to the
   defining file through an import or sibling path load (existing feature and source resolution for
   Emacs Lisp and shell). The bound is the 90th percentile over the gate's and the harness's
   production files, rounded down; it was re-derived from the resolved counts, superseding the
   name-matching bound of 31. A policy may lower the bound and may not raise it. Names that a change
   moves out of a file still count toward that file. The rule judges one change, so it does not catch
   a split followed by growth in a later change. A file over the bound fails the check. The check
   also reports each declared module's interface width, size and parts.
4. **Shape** (`shape`, `speculative_generality`). Function boundaries and signatures determine the units measured by detail checks.
5. **Detail** (CRAP, verification, comments, source characters and lint). These checks measure the code left after the earlier fixes.

The active layer is the first with findings. The order prioritizes work. Test runners
and secrets are correctness checks. A command check may declare its
layer in policy. [Layer ledger](docs/SCHEMA.md#fixed-debt-burn-down-order)

### worklist

    python3 -I qg.py worklist
    python3 -I qg.py worklist --json
    python3 -I qg.py worklist CHECK

`worklist` reports findings in the active layer by default. With check IDs it covers the
specified checks. It runs selected checks and their prerequisites in the repository, in policy
order. `--json` writes one structured report. See the [worklist result schema](docs/SCHEMA.md#result-worklist---json).

The command exits 0 after writing the report, 1 when a prerequisite fails or a reported check could
not be measured, and 2 when a check ID is unknown or repeated.

### Locations

The `crap`, `mutation`, `variant_dispatch` and `clones` adapters provide
complete locations: respectively the entire function range (including Python decorators), the mutated
function's range, every owner range of a vocabulary and a trial reader's caller, and both ranges of
every clone in a fingerprint group.
CRAP's module subject uses the span from its first to last outside-function node; that conservative
span can include intervening functions. Verification supplies every inline and file-wide suppression
line, one location per directive, but its test-count metrics have no source location. Python test
checks report partial location coverage. Findings for failed or errored pytest items name the
defining file and line, or line 1 of the item's collecting test file when the definition lies
outside the repository. Command checks, inventory and hygiene have no complete source locations.

Each result's `location_coverage` is `complete`, `partial` or `none`. A finding's `locations` is an
array of `{path, start_line, end_line}` ranges, or null when its locations are incomplete.

Every check carries `caused_by`: the list of root check ids for a consequence, or
null for a root and for a satisfied entry. A satisfied check has null there even when it has a
`requires` check.

The decision is `error` (exit 2) for invalid policy, usage or configuration, when the run exceeds
its limit, when the run directory cannot be removed, or when a test check cannot remove its temporary
suite directory, `rejected` (exit 1) when
inventory, hygiene or any check is not satisfied,
`partial` (exit 0) when a run scoped by `--only` satisfies its built-ins and
checks, `preflight` (exit 0) when a `--preflight` run satisfies its built-ins and every
configured check, and `accepted` (exit 0) otherwise. With `--json`,
usage errors (unknown options, bad arguments) still write one error document with `decision = "error"`
and exit 2. An argument containing NUL is a configuration error.

### Run identity

The gate judges the tree it checks using that tree's own policy file and configuration files, and
runs the tools its own lock pins. It reads that lock once, when the run starts, and resolves
every tool from those pins. Before the checks run and again after they finish, the gate captures
the identity of its inputs (the policy file and each lint check's Ruff configuration file), the
lock it reads, the resolved tools, and the gate program's own files. An input or lock that is not a
regular file, lies under a symlinked directory or cannot be read is refused before the run, and so is
a policy file that no longer holds the bytes the run decoded. A file the gate opened through its
regular-file guard and then could not read, in the inventory or in any check, or an input or gate file
that is added, removed or changed during the run, makes the decision `error` (exit 2). `inventory` refuses the same inputs and changes with exit 2 and an empty stdout.
The result fields are in [`docs/SCHEMA.md`](docs/SCHEMA.md). Test-process measurements are trusted,
and a consumer's pinned gate commit travels with the candidate tree it judges.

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

`check --progress` streams machine-readable progress events to stderr and can be combined with
`--map` and `--json`. See the [progress event schema](docs/SCHEMA.md#progress-events).

`survey --map PATH` maps a Git work tree from tracked files without reading its
`quality-gate.toml`. It assigns every tracked file, including Gitlinks, to its
top-level folder, with top-level files in `root`, and reports only structural
module-graph rules. It measures history over up to 500 first-parent commits. It
writes the map to `PATH` and exits 0 when the snapshot is written, including when
the graph reports findings. It needs the tools lock only when the graph resolves a pinned tool,
and then uses the pins the lock held when the survey started.

`survey --map PATH --progress` also streams progress events for `inventory` and
`module-graph` to stderr. See the [progress event schema](docs/SCHEMA.md#progress-events).

The `repo-map/3` snapshot records the revision, dirty state, policy digest, `state`, `decision`, run scope,
diff base, failed checks, and checks whose evidence is missing. It preserves unresolved edges,
layer counts and clone groups reported by the result. Its
module → file → function tree includes the full check inventory with file classes and line counts.
It carries findings with source spans and measured CRAP, cyclomatic
complexity and coverage. The map reads measurement fields declared by each adapter. Paths and
messages are literal JSON strings.

`outline` prints the Repository Map rows saved in the snapshot as plain text.
The Status section shows which revision and files were checked, the result, and
which layer to fix first, with up to three ranked items to start with. It names
checks that were skipped or otherwise unmeasured and summarizes checks, problems,
and limits. Expand **How to read this map** for explanations of each layer and
module board column. The snapshot also provides the board labels and meanings
in `board_columns`.

For example, from this repository:

```sh
python3 -I qg.py check --map repo-map.json
NAME=app
python3 -I qg.py outline repo-map.json --module "$NAME" --depth 2
```

Use one of `--section N` (1–5), `--module NAME`, or `--file PATH` to open that node,
or omit the node option to print the map from the root.
Use `--depth N` with an integer of at least 1 to open rows below the addressed node,
folding rows at depth N, or omit it to use the editor's default folds.

The snapshot carries `check_states`, `check_groups`, `check_findings`, and matching
`findings` on each ranked row in a layer's worklist.
It also carries `metrics` for modules, folders, files, and functions, `tree` and
`findings` for each module, `finding_counts` for folders, and a `name` for each function.
Module nodes carry `uses` and `used_by`, file nodes carry `imports`, `imported_by`,
and `changes_with`, and the snapshot carries `module_rows` and ordered `coupling`.

Each check's `findings` array supplies its finding total. A finding appears once per distinct
file it names and once per function overlapping any of its spans in that file. Findings without
locations appear in `unlocated_findings`. The result’s blocking flag sets each row’s
`kind` to `blocking` or `measurement`. For rows without the flag, a raw failure counts as blocking.
Files and modules report counts by kind. A finding contributes once to each module it touches,
and to its check's layer count for each owning module. Files with no owner go under
`unassigned`. The saved result supplies file paths from ownership, graph evidence, selections,
changed paths, and finding and function locations.
Each module node reports `size` as its file count, text file count, and total text lines.
Its `fan_in` lists the other modules that depend on it, based on recorded graph edges.
Its `public_definitions` counts CRAP function rows marked `public: true`. Python counts a row public
only when each dot-separated name component is a Python identifier and none is underscore-private,
preserving double-underscore special names; module and lambda rows are never public. Emacs Lisp CRAP
treats names containing `--` as private. Shell CRAP omits the flag.
If any row lacks the flag, the module reports `not measured` and lists the check IDs for those
rows in sorted order. A module with no function rows reports zero.

The `plan` lists the gate's layers in order and marks each `done`, `active`, or `waiting`.
Check entries report counts and reasons for failures and findings. A check that could not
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

Each adapter descriptor in the registry carries its own principle, fixes and refusals, and the
built-in `inventory` and `hygiene` checks carry theirs in the same form. The gate refuses to
register an adapter whose guidance is incomplete or advises gaming a check, such as
raising a threshold or fragmenting code. The JSON run document and repository-map snapshot include
guidance for every reported adapter. Rejected checks print the general fix order and principles,
and the recommended and refused fixes for each failing check.

### Exit codes

* `0` - the command passed;
* `1` - a check failed or a missing tool made a check unsupported;
* `2` - missing or invalid configuration, invalid command line, a repository that is not the top
  level of a git work tree, an unknown inventory class, a malformed tool lock, an
  input, tool payload or gate file that changed during the run, a run or
  test temporary directory that cannot be removed, or an invalid outline snapshot or node.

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

    [classes.python]
    code = true                           # may hold code files
    description = "Python programs and tests"

    [classes.test]
    code = true
    test = true                           # true when the class holds test files
    description = "Python tests"

    [classes.config]
    code = false
    description = "Configuration and pinned data"

    [checks.module-graph]
    adapter = "module_graph"
    classes = ["python", "test"]  # optional: narrows the files the adapter judges to these classes

    [checks.lint]
    adapter = "lint"

    [checks.clones]
    adapter = "clones"
    min_tokens = 50                       # optional; this is the default
    reasons.min_tokens = "jscpd's default minimum clone size (its --min-tokens default); the gate pins jscpd"

    [checks.source-chars]
    adapter = "source_chars"
    scope = "all"                         # optional; all or changed
    base = "HEAD^"                        # optional; used with changed
    include_untracked = true              # optional; used with changed
    # allow = ["tab", "lf", "crlf", "form-feed-at-line-start"]
    # deny = ["nul", "bare-cr", "esc", "del", "c1", "bidi"]

    [checks.tests]
    adapter = "tests"

    [checks.tests.python]
    run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"
    skipped_pattern = "skipped=(\\d+)"  # optional; one capture group
    budget_seconds = 900                  # optional; this is the default
    reasons.budget_seconds = "allow up to 15 minutes for the configured command"

    [checks.crap]
    adapter = "crap"
    requires = "tests"                    # an earlier tests check with a Python runner id
    threshold = 6                         # optional; finite; this is the default
    reasons.threshold = "owner 2026-11-14: CRAP at most 6, with no baselines"

    [checks.crap.python]

    [checks.shape]
    adapter = "shape"
    scope = "changed"                     # optional; changed or tree
    base = "HEAD"                         # required; the diff base
    crap_check = "crap"                   # required; the id of a CRAP check
    max_chain = 6                         # optional; this is the default
    reasons.max_chain = "not derived: no recorded origin; derivation is queue row GTD"
    clone_min_tokens = 30                 # optional; 20-49; this is the default
    reasons.clone_min_tokens = "not derived: no recorded origin; derivation is queue row GTD"
    clone_similarity = 0.95               # optional; 0.5-1.0; this is the default
    reasons.clone_similarity = "not derived: no recorded origin; derivation is queue row GTD"

    [checks.mutation]
    adapter = "mutation"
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
    scope = "tree"                        # optional; tree or changed
    base = "HEAD"                         # optional; used with changed

    [checks.verification]
    adapter = "verification"
    requires = "tests"                    # optional; an earlier test-producing check

    [[rule]]
    pattern = "*.py"                      # fnmatch on the repository-relative path
    class = "python"
    reason = "Python source and tests"

    [[rule]]
    pattern = "*.toml"
    class = "config"
    reason = "configuration"

This example is a shape, not a universal inventory: delete a rule if your repository has no matching
file, and add a rule for every other file it does have (for example a README or a Makefile).
The configuration file itself is enumerated, so it needs a rule too.

Give each explicitly configured nonzero numeric key in a check or in `[history]`
a non-empty entry in its `reasons` table, as shown by `reasons.min_tokens` above.
A zero threshold allows no findings and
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
* No class declares a `checks` list; a policy carrying one is refused at load, naming the key.
* A command check's `run` is an argument list. The token `{files}` expands in place to the sorted files
  this check selects, as separate arguments. A selected path beginning with `-` is
  passed as `./PATH`, so it cannot become a tool option. The token `{tool:NAME}` expands to the binary
  of a tool pinned in `tools.lock.toml`; an unknown or unfetched tool makes the check `unsupported`
  and names `qg.py tools fetch`. The standalone token `{workers}` expands to the gate's worker count;
  embedding `{workers}` inside a longer argument is a usage error. A check using `{files}` with no selected files reports
  `not_applicable` and does not run its command. A command check without `tests_pattern` produces `static` evidence; with a one-group
  `tests_pattern` it produces `tests` evidence, counts executed tests as `ran - skipped`, and fails when
  none executed. Its recorded ran and skipped counts are available to verification.
* Clone checks take every inventory code file, and source character checks take every file their adapter judges (all kinds). The character table is fixed;
  `allow` and `deny` may restate it but cannot change it. `scope` defaults
  to `all`; `changed` uses `base` (default `HEAD^`) and includes untracked files unless
  `include_untracked = false`. A file that is not valid UTF-8 reports `PATH:decode`. For a
  `changed` scope, the caller's judged-diff override replaces `base`. The check's measurement
  reports the judged commit and its source.
* The `tests` adapter requires exactly one runner sub-table per check, either
  `[checks.<id>.python]` or `[checks.<id>.lisp]`. See [Test suites](docs/checks/tests.md).
* The Python runner needs `run` and a one-group `tests_pattern`; `skipped_pattern` is optional
  with one group. Its `{python}` and `{python-prefix}` tokens are described in [Per-test CPU budgets](docs/checks/test_cost.md#per-test-cpu-budgets), and standalone `{workers}` expands to the gate's worker count.
  Test-cost confirmation can re-run a single pytest node ID with the suite's configured xdist options.
  `coverage = "line"` (the default) or `coverage = "branch"` chooses what the dependent Python `crap`
  check scores; any other value is a configuration error. Line mode runs coverage's sysmon core;
  branch mode runs its C tracer and also measures branches. Branch mode refuses two cases: coverage
  fails the suite when it cannot import its C tracer, and the CRAP check fails when the combined
  data has no arcs. The tests and CRAP measurements report `coverage_mode`. See
  [CRAP scoring](docs/checks/crap.md#scoring) for the formula.
  Pytest's base temporary directory is `pytest-basetemp` in the check's data directory, and a `--basetemp` given before the first `--` in `run` is kept unchanged.
  Coverage includes local pytest-xdist workers: each worker measures itself with the pinned coverage
  package and saves `.coverage.WORKER_ID` in the data directory. A worker that finds another
  `coverage` package already imported or a coverage session already active refuses to start, and a
  worker that ran tests without saving its dataset fails the check. `--tx` values other than `popen`
  or `N*popen`, and any `--px`, are usage errors.
* A `crap` check names exactly one language sub-table: `python`, `lisp` or `bash`.
  At check level, `requires` names an earlier `tests` check, `threshold` is finite and defaults
  to 6. A check takes the production files its adapter judges for its language.
* The Lisp runner needs a repository-relative `suite` file. The `load_path` and
  `budget_seconds` settings are optional. It instruments the production Emacs Lisp files it selects, never test-flagged ones.
* `lint` selects the code and test-flagged files its adapter judges. It accepts `budget_seconds`,
  and the Emacs Lisp setting `load_path`.
* Python and Bash CRAP use a Python suite. Lisp CRAP uses an ERT suite with a Lisp runner. For Lisp and Bash, every
  selected file must be instrumented by the required suite.
* A `shape` check measures findings against threshold zero. It requires `base`
  and `crap_check`, and accepts `scope` (`changed` or `tree`, default `changed`), `max_chain`
  (default 6), `clone_min_tokens` (20-49, default 30) and `clone_similarity` (0.5-1.0, default
  0.95). Its files are the production files its adapter judges, and CPF's limit is the
  `threshold` of the `crap` check `crap_check` names. CPF also flags an added non-method function
  whose only production call site is in its own file, with no direct test or value reference, when
  caller CC + helper CC - 1 is at most that limit; a helper whose inlining would exceed the limit
  is not flagged. `--diff-base` replaces `base` in both scopes. The check's measurement names the
  judged commit and its source.
* A `mutation` check enforces every finding. `scope` is
  `changed`; `base` is required. `mutant_seconds` (default 10), `function_mutants` (default 20)
  and `run_seconds` (default 300) are positive integers. Its files are the production files its
  adapter judges; test-flagged files are excluded. `requires` names the test check that covers those files.
* A `variant_dispatch` check uses threshold zero. `scope` is
  `tree` (the default) or `changed`; `base` defaults to `HEAD` and is used with `changed`.
* A `verification` check’s optional `requires` names an earlier check with `tests` evidence:
  `tests`, or a `command` with `tests_pattern`.
  A reference to a check without test evidence is a configuration error; for a command the error
  identifies its missing `tests_pattern`. Without `requires` every earlier test-producing check is used. It
  measures skipped tests and every suite test file no executed test accounts for
  (`tests:ID:not-run:FILE`, see [verification](docs/checks/verification.md)), and inline `# noqa`
  comments and file-wide lint suppressions for the selected Python files, without running the tests
  again. The `no-cover` count is the lines CRAP's coverage excluded in the measured functions of the
  policy's Python `crap` checks: one `exclusions:FILE:no-cover` subject per file, with each distinct
  excluded line counted once even when several CRAP checks measure the file. It comes from the
  `excluded_lines` those checks reported, not from matching text and not from verification's file
  selection, so a file a CRAP check measures but verification's classes do not select is counted too.
  A policy must list every Python `crap` check before every `verification` check: loading one
  that does not is a configuration error naming both checks, because verification counts the
  exclusions of every CRAP check. Checks run in policy order, so a run and `--only verification`
  run every Python `crap` check before verification. A Python `crap` check
  that ran without a measurement leaves the exclusion count unmeasured: the check is an error
  naming that check, never 0. With no Python `crap` check there are no `no-cover` subjects. The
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
  not count. Inline and file-wide suppressions each have a threshold of zero.
* The lint check passes `--config ruff.toml` explicitly, or `--isolated` when that default file is
  absent, so Ruff cannot discover a different configuration file elsewhere.

## Pinned tools and this repository

`tools.lock.toml` in the gate repository pins the external check tools: jscpd 5.4.1,
ruff 0.17.0, coverage 7.16.2 (one Linux x86_64 wheel with the C tracer per supported Python:
`coverage_cp312` and `coverage_cp313`), shfmt 3.14.1, betterleaks 1.10.1, mypy 1.18.2 (with mypy_extensions,
pathspec and typing_extensions), and pytest 9.0.2 (with iniconfig, packaging, pluggy, pygments,
pytest_xdist and execnet for the gate's own test suite), including the archive URL, SHA-256,
payload SHA-256, archive format and binary path.
`tools fetch` accepts `--lock FILE` for testing or for a private mirror; `file://` URLs exercise
installation without a network.

`make check` is the single entry point and runs only `python3 -I qg.py check`; Ruff, the tests and
CRAP are policy checks, so the Makefile does not duplicate them.

The tests call the gate's command, `quality_gate.cli.main`, in-process on disposable fixture git
repositories. `tests/support.py`'s `run_qg` sets the environment the gate's children inherit, the working directory and
stdout/stderr for the call, uses a fixture gate copy's lock through a patched `default_lock_path`, restores
the temporary-directory cache and the run-limit signal handler, and turns an unexpected exception
into exit 1 with its traceback. Tests start `qg.py` as a process through `run_qg_process` only
where the property belongs to the process: the
equivalence test in `tests/test_support.py`, which runs both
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
diagnostics, the bounded runner’s group kill and output cap, JSON usage errors, removed-input
refusals, and run identity.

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
as unattributed. The declared decisions in `tests/mutate_gate.py` cover threshold
comparisons, gate decisions, input reading and run identity, the rule that an ERT run must
execute a test, and the rule that a test suite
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
destination's advertised commit as the base (`github.event.before`); the range
contains every landing in the push. If that commit is missing or all zeros, CI
fails and names the event and the base. Approval lets the candidate program and
policy run together when a push introduces a policy or metric change the base
program cannot read.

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

The gate judges the candidate tree with that tree's own program and policy. The approved push run judges the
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

## Planned later layers

The core gate is deliberately language-agnostic; adapters measure and the core decides. The test and
CRAP adapters described above are the first ones. The policy contract is fixed
at policy schema 2 (result schema 3) so later evidence, such as property,
fuzzing, bounded or proof evidence, arrives as adapters without reworking the core.
