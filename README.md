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

* **inventory** - the gate's fixed convention table classifies every tracked or stageable file by language, test discovery, CI location, documentation, configuration or submodule;
* **hygiene** - tracked ignored files, forbidden paths and oversized files fail, and
  enumeration errors fail;
* **checks** - checks are declared in policy and run in policy order; adapters measure, the core decides;
* **tools** - external tools are pinned by version, URL, archive SHA-256 and payload SHA-256,
  and fetched explicitly;
* **result** - `check --json` writes one machine-readable schema-3 result that separates execution,
  the adapter’s raw outcome and policy satisfaction, and carries diagnostics.

Test runs and per-function CRAP scores are measured evidence. Each [CRAP check](docs/checks/crap.md)
uses `adapter = "crap"` and names one language sub-table.
A passing test must execute an assertion: Python counts `assert` statements, calls to assertion
functions the inventory does not list whose own name starts with `assert` in any case, and context
checks that run on exit. An assertion implemented in C and called directly is not seen.

| Language | CRAP sub-table | Coverage evidence |
| --- | --- | --- |
| Python | `[checks.<id>.python]` | Measured with coverage.py during the Python suite |
| Emacs Lisp | `[checks.<id>.lisp]` | Measured with Edebug during the ERT suite |
| Shell | `[checks.<id>.bash]` | Measured with Bash xtrace during the required test suite |

## Adopting the gate

Any repository adopts the gate by meeting the same six-part protocol; this repository's own
configuration is one instance of it.

**Pin.** The gate is a submodule at a commit, so the revision a consumer uses is recorded in that
consumer's own tree. The [quick start](#quick-start-in-a-consuming-repository) adds it; the gate's
convention table classifies the submodule as `submodule`.

**Policy.** `quality-gate.toml` supplies only what the gate cannot know: test suites and
their commands, time limits with a reason, import and load paths, the package error root,
untyped-data sources beyond the gate's own, and checks outside the standard. The
[standard profile](docs/checks/profile.md) supplies every required check and its settings. The gate owns the file convention table, the
standard settings and the refactor label. The shape is in
[Configuration](#configuration) and [`docs/SCHEMA.md`](docs/SCHEMA.md).

**Tools.** `tools fetch` installs the pinned tools once, and every later run is offline and verifies
each install before it is used. See [tools](#tools).

**Run.** `python3 -I qg.py check` runs inventory, hygiene, and the
configured checks in policy order,
with `--json` for one result document and `--only` for a partial run. See [check](#check) and
[Run identity](#run-identity).

**Result.** The run reports a decision, an exit code and, with `--json`, one machine-readable result
document. See [Exit codes](#exit-codes) and [the result contract](docs/SCHEMA.md).

**Languages.** A language plugs in through an adapter. See [Configuration](#configuration).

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

A repository needs only the tools of the languages it uses. If a required tool is missing,
the check fails and names both the language and the tool.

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
`tools.py` owns the pinned tool lock and extraction, `thresholds.py` evaluates measured findings against thresholds,
`clones.py` measures jscpd clones, `suites.py` dispatches test runners, `test_results.py` runs and
judges every suite, and `python_tests.py` supplies the Python coverage command and report reader,
with `covrun.py` running tests under coverage,
`python_crap.py`, `elisp_crap.py` and `shell_crap.py` report only their language's CRAP facts:
functions with complexity and suite evidence, and why a file or function could not be measured.
`crap.py` runs the shared CRAP steps and decides the check, and `crap_evidence.py` holds the facts
and driver types they exchange. `python_crap.py` joins coverage with `ast` complexity,
`shell_crap.py` reads Bash trace evidence with complexity from shfmt, and `elisp_crap.py` with
`elisp/qg-elisp-complexity.el` joins Edebug coverage with the Emacs Lisp decision rules.
`variant_dispatch.py` refuses a
vocabulary listed in two places, a variant reached outside its dispatch table, and a format
guessed by trial. It blocks a sequence every variant of a slot repeats. `elisp_tests.py` supplies the ERT
command and report reader, and `elisp/qg-elisp-child.el` runs an ERT suite with Edebug coverage,
`elisp_lint.py` and `elisp/qg-elisp-lint.el` run byte compilation and checkdoc.
The gate's own Emacs Lisp readers live as `.el` source files under `quality_gate/elisp/`
and are judged by the same Emacs Lisp checks as consumer code; Python only launches them.
The embedded-program check reads Python, Emacs Lisp and shell literals through separate
drivers and asks each program parser of a language in use about the extracted strings in a batch.
A language is in use when a judged file of the repository is written in it or the repository's
code visibly launches its interpreter. A computed command whose interpreter the launch reader
cannot identify adds no language. The gate does not look for a program in a string of a language
the repository neither holds nor visibly launches.
`verification.py` measures test counts and source exclusions,
`source_chars.py` rejects invisible control characters in selected source,
`path_scope.py` detects hard-coded home paths and escaping relative paths outside test files,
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
`hygiene` checks are catalog entries in the same form. A rule or check whose verdict needs the base
declares what it compares in its registration. Only rules marked `comparison_only` require a
change to produce a finding. The catalog tests judge each broken tree against both the earlier
commit and the tree itself. Both runs must report every tree rule, including the tree conditions
of mixed rules such as CPF and test cost. A rule id is `<adapter>/<rule>`. For a
delegated analyser the rule is the analyser run for its language: Ruff and mypy for Python,
ShellCheck for Bash, and the Emacs byte compiler and Checkdoc for Emacs Lisp. The optional adapters
`module_depth` and `test_cost` run only when a consumer's policy enables them.
Every finding in result JSON carries `rule`, one catalog rule id of its check's adapter, and finding
lines print it. Registration refuses a rule that lists a language its adapter's drivers do not read or
omits one they do. A test adapter reports how many tests ran and
were skipped, and its outcome. A metric adapter returns findings. Verification's test prerequisite is every earlier check with `tests` evidence: `tests`; a policy lists every Python `crap` check before its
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

A submodule is a gitlink: the convention table places every gitlink in `submodule`, no check selects
it, and it is never opened, read for a shebang, or sized. A dotfile such as `.gitmodules` is `config`.
No policy table declares either class.

`check` never downloads a tool. If a configured check needs a pinned tool and it is missing, the check's
outcome is `unsupported` and the message names `python3 -I code-quality-gate/qg.py tools fetch`.

## Commands

All commands accept the repository selector before the command:

    python3 -I qg.py [--repo DIR] COMMAND

`DIR` defaults to the current directory and must be the top level of a git work tree. Configuration is
`DIR/quality-gate.toml`. The gate's commands are:

| Command | Question it answers | Used by | For |
| --- | --- | --- | --- |
| `check` | what does the gate find in a tree, or in the named change from its base? | worker | run inventory, hygiene and the configured checks against a work tree or judged change |
| `tools` | which pinned tool operation does the caller want? | person | reach fetch or path through one command group |
| `tools fetch` | are the pinned tools installed and verified, or must they be fetched? | harness | install or verify the pinned tool cache offline |
| `tools path` | where is a pinned tool's binary installed? | person | locate a pinned tool binary for a script or inspection |
| `survey` | what is the structural map of a work tree without reading its policy? | editor | map tracked files and module structure for an editor |
| `mutate` | which production functions survive mutation tests? | person | judge production functions by running their reaching tests against mutants |
| `catalog` | does every catalog rule and language pass its fixture? | maintainer | prove catalog rules against fixture repositories |
| `standard` | what code standard does the gate judge by? | worker | print the general principles and each enabled check's standard before a change |

Staged entries come from `git ls-files -s -z` and untracked names from
`git ls-files --others --exclude-per-directory=.gitignore -z`; the two record types are parsed
separately. The gate checks tracked files and untracked files outside the repository's `.gitignore`
rules. An untracked name shaped like a staged record cannot become a gitlink. A path named only by
`.git/info/exclude` or `core.excludesFile` is judged and makes the checkout dirty.
Tracked entries deleted from the working tree
(`git ls-files --deleted -z`) are excluded: a deletion is not inspected, sized or classified. A tracked path whose worktree entry was replaced
by something else (for example a directory) is not deleted and keeps its usual handling. Only staged
records carry a git mode; mode `160000` identifies a gitlink, which the convention table places in
`submodule` and no check selects; it is never opened or measured as a file. Every other entry is
inspected with `lstat`. FIFOs, sockets and devices are rejected with a message. Code detection by shebang
reads at most 4096 bytes from a regular file, including the regular target of a symlink.
A recognized interpreter takes precedence over the filename.

Git inspections pin the work tree to the checkout. Diff, log and status calls use an empty
attribute source and a temporary Git directory linked to the live object store, refs and index.
This keeps private attributes and excludes out of the result without copying the work tree.
Diff readers disable external diff and textconv helpers and set rename handling, context and
prefixes explicitly. Neither `diff.interHunkContext`, `diff.renames`, `core.excludesFile` nor
`core.worktree` changes the files or lines the gate judges.

### Worker count

The worker count defaults to the number of logical CPUs in the process's affinity mask, capped by
the effective cgroup CPU quota. Run `python3 -I qg.py check --cpu-unit physical` to count the
physical cores represented in the affinity mask under the same quota. Physical mode requires
readable, consistent CPU sibling masks from Linux sysfs.

The gate bounds every program it starts at 4 GiB of private writable address space. The kernel
enforces the data limit on each process. The gate uses `/usr/bin/prlimit` from util-linux for
external commands and sets the same limit on forked check workers. Both the soft and hard limits
respect any smaller inherited soft limit. Descendants inherit the limit. No policy key, flag or
environment variable changes the gate constant. The caller's control group bounds the sum across
processes, whether that is the agent sandbox, a jail scope's `MemoryMax`, or a CI container.

An allocation failure reported by a program fails its check. The gate reports the effective
bound and the running test when known; a suite command that fails before naming a test gives its
last error output and the bound in its reason. Test processes and mutation copies start with
`OMP_NUM_THREADS=1`, which a suite may change before loading its libraries. Linux returns
allocation errors to the program. A program that handles the error internally and reports success
gives the gate no failure to observe.

The CLI reports the worker count and the check pool once on stderr at startup:
`workers: <W> <unit> workers; checks run up to <P> at once`.

### inventory

Inventory is a built-in check of `check`. `check --json` reports the class and language of every
tracked or stageable file. The gate classifies files by a fixed convention table it owns: language by extension and content,
tests by the test runner's discovery convention, CI by its location, documentation and licences by
name, and configuration and submodules by their standard forms. See the
[convention table](docs/checks/inventory.md#convention-table). A file that is not code takes no
inventory failure for its suffix: a binary file, or a file with no known language suffix or name, no
interpreter and no executable mode, is recorded in `other` with `code` false, and the result still
lists it. The programming-language suffixes are the `programming` entries of github-linguist's
`languages.yml`, taken 2026-12-25, in lower case under the MIT licence, kept in
`quality_gate/files.py`. A recognized shebang takes precedence. An unambiguous suffix for a supported
language selects its reader, so Shell jobs ending in `.sbatch` or `.slurm` need no shebang.
[TeX documents](docs/checks/inventory.md#convention-table) include BibTeX styles and LaTeX classes.
For a TeX suffix on the programming list, the opening content must identify the document.
An Apex or Visual Basic `.cls` file therefore remains unclassified. Inventory fails and names
the file and suffix for unrecognized text with a programming suffix and no reader.
Some programming suffixes are also used by formats that are not code. Such a file passes when its
first 4096 bytes are JSON or XML, or match a github-linguist rule for a format that is not code.
Otherwise it is refused, and the message names the shared suffix and the kinds considered; a `.spec`
file is then read as Python. Text whose suffix only programming languages use is refused whatever
its content unless the gate has a reader for it.
A file whose content is code is placed in a code class and nowhere else, so a classification cannot
hide code. A file is the repository's own when the inventory lists it, including a new file that
Git does not track yet while no ignore rule excludes it. A file with an unknown interpreter or
malformed shebang, or an executable non-binary file, without a known code language is reported as
unclassified, naming its kind, and fails inventory.

Inventory fails (exit 1) and prints every violation when the table places a file in no class, a code
file lies outside every declared `module_dirs` entry, a `module_dirs` entry contains no tracked file,
a path is unsupported or unreadable. The policy has no classification rules and no preserving
subject prefixes: a policy that sets `classes`, `rule`, a check's `classes` key, or a fails-first
`preserving_subjects` is refused at load, naming the key. Each check selects files by the kinds
its adapter judges and the languages its readers cover; no policy key narrows that selection. A
failed inventory does not stop the other checks: they judge the files whose class is known, and the
run still fails.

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

Hygiene is a built-in check of `check` that fails (exit 1) for tracked ignored files, paths matching a configured forbidden pattern,
files larger than 10485760 bytes, and FIFO, socket or device paths.
Enumeration and size measurement errors also fail. Git supplies the tracked ignored paths. Sizes use
`lstat`, including each symlink's own metadata.
See the [forbidden-path policy](docs/SCHEMA.md#hygiene-path-policy).

### Source language registry

[The language registry](quality_gate/languages.py) defines how checks resolve comments,
environment access, swallowed errors, names, module edges, module paths, test definitions,
interpreter contracts, CRAP, and native suites. Each field of a language record declares one
capability or language fact. A language file reports its language's facts and never decides a
check result; shared check code decides and names or reads no language; only the adapter
composition joins the two. Registration refuses a check whose profile rule names anything else,
and the standard profile, file selection, and execution all look the reader up in the same record.
[The adapter composition](quality_gate/adapters.py) owns the immutable driver table for Python (`python`),
Emacs Lisp (`lisp`), shell (`bash`), Makefiles (`make`), TOML (`toml`), and YAML (`yaml`).
The Makefile record supplies comments and recipe launches. TOML and YAML supply comments.
For these three records, `profile=False` keeps their files
outside the standard profile. Emacs Lisp data (`.eld`, `.dir-locals.el` and `.dir-locals-2.el`) is
`lisp-data`, plain data files (`.txt`, `.patch`, `.diff`, `.env`, `.conf`) are `plain-data`, and TeX
documents are `tex`. These data languages have no driver. Checks read them only as data where they
need it. A check that requests an unavailable
measurement reports the language and measurement as unmeasured. Programming-language suffixes the
gate has no reader for are declared once in `quality_gate/files.py`, the `programming`
entries of github-linguist's `languages.yml`, taken 2026-12-25, in lower case under the MIT licence.
The rules for a suffix shared with a format that is not code stand there too, from
github-linguist's `heuristics.yml` under the same licence.

To add a language, bind one record in the language registry and put its readers and facts in
files owned by that language. Name the language in `SourceLanguage` in `quality_gate/files.py`
with its suffixes and namespaces, and add any new interpreter name to the table beside it. Use
`None` for unavailable measurements. Shared checks receive the drivers through their run context.
For each suite language, its record in `tests/test_acceptance.py` supplies a clean application
and names the programs it needs, pinned or on PATH. The registry test runs each application
with only those programs and the common tools, with and without a diff base. Git and the
Python interpreter that runs the gate are common to all repositories.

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
because this build prints `(devel)` for `--version`.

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
    python3 -I qg.py check --diff-base REV --json
    python3 -I qg.py check --only lint clones
    python3 -I qg.py check --preflight --diff-base REV

`check` runs the inventory and hygiene built-in checks, followed by the configured checks in policy order.
Each passing check gets one line with the amount measured, elapsed time and omissions grouped by
reason. When individual test results are available, the log counts executed cases separately
from skipped and unfinished cases. Failures on stderr include the blocking findings and errors.
The gate lists the slowest
and highest-memory tests when their suite or a check that reads its results fails. The closing
line points to `--json` for the full evidence, including the ledger and unresolved locations.

When inventory fails, hygiene and the configured checks still run on the files whose class is known.
The inventory failure still decides the run, and
module structure is measured from the dependency graph without a declared module contract.

Bare `check` requests targeted verification against the local merge base with `main`.
`check --diff-base REV` judges the change from that commit and selects the changed-file scope from it. Git resolves and pins
the reference before checks run. The resulting path union includes changes committed since
that base, staged and unstaged changes, both names of a move, and inventory-visible
untracked files. A valid reference with no available merge base widens verification.
An invalid explicit reference is a usage error.

`check --full` requests full verification. The Makefile and CI use this flag.
`make check DIFF_BASE=REV` also passes `--diff-base REV`.
Targeted runs measure the current inputs on every invocation. Checks with a
configured changed-file scope measure the judged selection. Inventory, hygiene,
dependency checks, and other corpus-wide rules measure their current corpus.
Test suites, coverage, Emacs lint batches, and the pinned clone detector run over their ordinary inputs. This work still runs when the targeted path union
is empty. The result keeps `scope: targeted` and reports its widening reasons.

The [gate delta acceptance cases](docs/GATE-DELTA-CASES.md) exercise coverage,
corpus membership, runtime inputs, dependency binding, and input identity changes,
and their Preflight answer column says what `check --preflight` answers for each case.

A plain `qg.py check` gives the tree's compliance status in the JSON result's
`state` field. The gate pins the comparison commit once. Pass `--diff-base REV` to
choose it explicitly and set the changed-file scope of a targeted or partial run.
See [whole-tree comparison](docs/checks/change.md) for the default.
A rejected run ends with up to three fix-first items before the final verdict line. Each item names
its check, file and lines, what is wrong, its value and bound. Findings of the same diagnostic in
one file are one item with their count. Failed or unmeasured checks without a layer come before
layer items, and a check that failed only because of another one yields to it.
The report then prints once the principle, fixes and refusals of each check among the items. One
line counts the findings left in each layer and asks to run the check again before working
on them. The general standard is one line naming `qg.py standard`. A targeted pass has the same decision as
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
requirements in policy order. It remains partial when combined with `--diff-base`, which selects
the judged base and changed-file scope for diagnostics. The
suite runner uses the policy's configured arguments in both cases. An unknown or repeated check id
is a usage error. `--full` excludes `--only`. A repeated list option appends its values, so
`--only A --only B` selects the same checks as `--only A B`; repeating an option that takes one
value is a usage error naming the option.

`make preflight DIFF_BASE=<sha>` runs the gate on changed files and never passes a change by
itself.

A full check starts with the preflight as its first stage. The first stage holds
inventory and hygiene, every check that reads no suite, `fails-first`, the tests the change can
affect, and the test, cost, complexity and verification findings those tests settle. Tests the
change adds or alters run first also when the module graph cannot narrow the rest. Only findings
the remaining suites cannot cure end the run there: a failed test, a changed test over its cost, a
function whose complexity alone is over its bound, and any finding of a check that reads no suite.
A function a later test may still cover is not failed in the first stage. When the first stage fails,
it finishes all its checks, reports what did not start as `not run` with the first stage as its
reason in the print and JSON result, and rejects. When it passes, the second stage runs the
remaining tests, joins their evidence and coverage with the first stage, and runs each check once;
a test-cost confirmation rerun keeps its reading. A suite that cannot run a part of its tests runs
whole in the second stage and the result records which suite it was. The second stage runs what the
suite's own discovery finds outside the files of the first, so a test the inventory does not list
still runs. When the change can affect
every test file, its own tests still run first and the others in the second stage. Within a stage checks run side by side. A passing run keeps the verdict and findings of the full run.

`check --preflight --diff-base REV` is that first stage by itself: one definition for both. It
runs inventory and hygiene, the module graph, which the suites select their tests from, the
checks that read no suite, `fails-first`, the tests the change can affect, and the suite-evidence
checks on the evidence those tests settle, in policy order, and reports `scope: preflight`. The
order in which a policy lists its checks does not change the graph first, and neither does leaving
the graph check to the standard profile.
`--diff-base REV` is required, and `resolved_base` and `changed_paths` come from it. Without it, the
run is a usage error naming `--preflight` and `--diff-base`. `--preflight` cannot be combined with
`--full` or `--only`. Each conflict names both flags
before any check runs. A preflight
never decides `accepted`. Its result has `preflight.changed_only`, `preflight.widened` and
`preflight.selected`, in policy order, and `preflight.graph` with `incomplete` and `unresolved`:
whether the module graph the selection used is incomplete and how many unresolved rows it holds.
A complete staged run reports these first-stage fields as well. A check skipped because inventory
failed is reported in its own check row instead. Its passing summary line starts with
`check: preflight passed`.

A file-local check reads each file alone with only policy inputs: `comments`, `embedded_programs`,
`names`, `source_chars`, `swallowed_errors` and `untyped_interior`. In a preflight it measures only the
changed files, and the result lists it in `preflight.changed_only`.
It measures every file and records `{id, reason}` in `preflight.widened` when the changed paths
include the policy, tool lock, gate source or gate checkout. The reason names each path.
The affected `shape` check judges only findings the change can alter: definitions the change
replaces, helpers whose call or value references or direct tests the change adds or removes, and
chains or reused pairs those definitions belong to. The result lists it in `preflight.changed_only`,
and it widens with the same reason as a file-local check.
These fields describe the plan. If inventory failed, the check's own row records the skip.

The suite-evidence checks `fails-first`, each CRAP check, `test-cost` and `verification` consume
the suite run the preflight already selects. They judge only the changed files and the selected
tests, and the result lists each in `preflight.changed_only`. In verification, a test file that a
suite's selection sets aside is not reported as not run for any suite, and a test
file that the selection includes is still reported when no executed test accounts for it. A CRAP
check whose files did not change is not applicable. When no test runs, changed Python or Emacs Lisp
code scores as unexecuted, and test-cost
has nothing to judge. A changed script that no selected test starts is reported as not measured.
On a selection under an incomplete module graph, a CRAP finding for uncovered code records
`the module graph is incomplete with N unresolved rows; a test outside the selection may cover
the code` in its `message`.
In a preserving commit range, `fails-first` also blocks every public name added or removed since the
base, because such a range changes the public interface and must be labelled behaviour change.

The first stage runs a `tests` check only on the files that reach the change and the test files the
change adds or alters, for Python and Emacs Lisp alike. It selects the files the check selects that
are changed paths or that transitively import a changed path through the edges the `module_graph`
check measured first in the same run, whatever their names, and lists `{id, files}` in
`preflight.selected`. A unittest command, or the shared
unittest runner, loads each selected file that its discovery would load under the `-s` start
directory: a file matching the `-p` pattern, or a package `__init__.py` discovery visits. Standard
unittest discovery loads it, so the file contributes exactly what unittest loads from that module
or package initializer. A pytest command collects as it does
in full and keeps the items whose collecting file is selected. For Emacs Lisp the configured suite
entry point loads the whole suite in its own order, and only then are tests chosen: the ERT tests
defined in the selected test files run, and no others. Selection is by file, never by single test.
The test count is the check result's own.
When the selection holds no test file, or the runner reports with exit status 5 that it
discovered no test in the selected files, or the selected test files define no ERT test, no test
runs, the check passes, and its reason says
`no test file imports the change: no test ran`. Unresolved rows do not widen the selection: the
tests the graph knows reach the change run. The suite runs whole in the second stage, with
`{id, reason}` in `preflight.widened` saying so, when neither the policy nor the standard profile
gives the tree a `module_graph` check, the graph was not extracted or has a reader refusal, no
path changed since the diff base, a changed path is not a module in the graph or no longer exists, a changed code file is not reached
by any test file, a changed path is the policy file or the tool lock, a changed path is the suite's
entry point, the command built for
the suite cannot carry a selection, a unittest command is not discovery with `-s` or passes a positional discovery argument, or a package
`__init__.py` at or below its start directory on the way to a selected file defines `load_tests`. A changed code file no test file
reaches is named in the reason. A change to the gate's own source does not by itself run a suite
whole: the graph says which tests reach it. Changed tests always run in the first stage when the
suite can select them. A selected failing test rejects the run as it rejects the full run.

Ownership is static: a literal launch is a measured dependency edge, so a test that launches
changed code by a literal path is selected; a test that reaches code through a computed subprocess
launch or a data file is not selected. The full gate is the final check.

Gate-authored Git inspection compares tracked files by content, mode and existence even when their
recorded times are stale, and suppresses optional Git writes, including writes to the consumer's
index. This guarantee excludes policy checks and their
subprocesses, Git-configured external helpers, partial-clone lazy fetching, and concurrent writers.

`check --json` writes exactly one JSON result to stdout and sends all human-readable lines to stderr.
The result schema is `3`. Its
top-level keys are `schema`, `gate_version`, `revision`, `dirty`, `policy_sha256`, `decision`, `state`,
`checks`, `ledger`, `rules`. A `decision = "error"` document also has `error`, a
`check --only` document has `selected`, and a staged run or finalized `check --preflight` document
has `preflight`. The `rules` object has `ran` and `not_run` arrays of catalog rule ids. A clean result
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

The optional `summary` holds the check's measurement summary. The optional `output` retains
diagnostics that would otherwise be missing from the output tail. A fails-first finding's
`diagnostic` gives the explanation of the replay result.

The top-level `ledger` array records what each check measured, not measured or excluded. A check
hands the report each omission as a ledger row with its reason and count. The printed summary
uses those rows. Check-specific details stay in the check's JSON measurement. Besides the per-check
language rows, the JSON ledger records dynamic evaluation of data as a `not measured` row naming
its file and line: Python `eval` and `exec`, Bash `eval` and a non-literal `bash -c` or `sh -c`
argument, and Emacs Lisp `eval`. A file the gate cannot read for these rows is `not measured` too.
For `surface-owner` alone, so is a process launch whose program the source does not spell out. A check
with a `not measured` row never passes.

`execution` is `completed`, `budget` (a budget expired), `signal` or `error`.
The adapter's raw `outcome` is `pass`, `fail`, `not_applicable`, `unsupported` or `error`.
`satisfied` is true when the policy requirement is met. A failed check keeps `outcome = "fail"` and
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
enumeration and identity, lint and test suites, jscpd and test runs) uses one bounded runner: it starts in its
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
* an adapter lacks guidance, a measured quantity (its catalog rules), or bound text (its standard
  bound's reason);
* `--complete` is given and a rule lacks a `flag` or a `pass` fixture for a language it reads,
  naming the rule, the missing verdict and, when the gate records why the fixture cannot be built,
  the reason.

A malformed fixture, or a directory without fixtures, is a usage error.

`--gate DIR` runs `DIR/qg.py check --json` on each tree instead and judges that document here, so a trusted
gate can judge a candidate without running the candidate's own `catalog`. A fixture for which the
candidate's document cannot be read is not measured.

This repository has fixtures for every rule and language of `shape`, `speculative_generality`,
`api_shape`, `variant_dispatch`, `untyped_interior`, `compat_shims`, `swallowed_errors`, `comments`,
`embedded_programs`, `names`, `crap`, `clones`, `source_chars`, `path_scope`, `module_graph`,
`module_depth`, `surface_owner`, `env_surface` and `secrets`, for the rules of `tests`, `test_cost`,
`fails_first` and `verification` that a fixture tree can prove, and for the
`profile/ruff-floor` refusal. For a rule with a standard bound, the
`flag` fixture is the nearest case that the bound flags and the `pass` fixture the nearest that it
allows, so a raised bound fails the `flag` fixture. Fixtures are data only. A rule is not proven for a
language when a fixture tree cannot hold its minimal case, such as invalid UTF-8 or a tracked symlink,
when it runs an analyser that the gate does not pin, when its finding is only non-blocking, or when the
language's reader cannot complete with a finding of the rule. `catalog --complete` fails on each such
rule and names the reason, and the gate's suite fails when any other rule or language lacks a fixture.

A passing run proves that each listed rule flags its fixtures and holds its bound. It does not prove that
the rule flags every instance of its defect kind.

The gate reads code in a top-level block that only groups it (`if True:`, `(progn ...)`, `{ ...; }`) as
top-level code. The gate's suite judges each fixture of a source rule again after three rewrites that
change nothing: a block around the code, blank lines, and new names for local variables.

### standard

    python3 -I qg.py standard

`standard` prints the code standard the gate judges by, before any change is written. It prints plain
text deterministically and offline, without running any check and without per-file findings or run
state. It first prints the general fix order, principles and refusals. It then prints, for each check
the repository's policy enables, what the check measures (its catalog rules), the bound its policy
sets, and the guidance a failure of that check prints.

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

1. **Elimination**. The `unused` check reports definitions no live production code reaches,
   including test-only definitions and dead definitions that only call each other.
   [Unused definitions](docs/checks/unused.md)
2. **Architecture** (`module_graph`, `surface_owner`). Module boundaries decide where code lives and which module owns an external operation.
3. **Interface** (`module_depth`, `variant_dispatch`, `env_surface`, `untyped_interior`, `clones`, `names`). This layer measures variants, inputs, duplication and names.
   [Module depth](docs/checks/module_depth.md) allows a production file at most 18 names that other
   files use: only module-level definitions count, and a use counts only when it resolves to the
   defining file through an import or sibling path load (existing feature and source resolution for
   Emacs Lisp and shell). The bound is fixed by the standard and is not a policy key; setting `threshold` is refused as an unknown key. Names that a change
   moves out of a file still count toward that file. The rule judges one change, so it does not catch
   a split followed by growth in a later change. A file over the bound fails the check.
4. **Shape** (`shape`, `speculative_generality`). Function boundaries and signatures determine the units measured by detail checks.
5. **Detail** (CRAP, verification, comments, source characters and lint). These checks measure the code left after the earlier fixes.

The active layer is the first with findings. The order prioritizes work. Test runners
and secrets are correctness checks. [Layer ledger](docs/SCHEMA.md#fixed-debt-burn-down-order)

### Locations

The `crap`, `variant_dispatch` and `clones` adapters provide
complete locations: respectively the entire function range (including Python decorators), every
owner range of a vocabulary and a trial reader's caller, and both ranges of
every clone in a fingerprint group.
CRAP's module subject uses the span from its first to last outside-function node; that conservative
span can include intervening functions. Verification supplies every inline and file-wide suppression
line, one location per directive, but its test-count metrics have no source location. Python test
checks report partial location coverage. Findings for failed or errored pytest items name the
defining file and line, or line 1 of the item's collecting test file when the inventory does not
list the defining file. Inventory and hygiene have no complete source locations.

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
that is added, removed or changed during the run, makes the decision `error` (exit 2).
The result fields are in [`docs/SCHEMA.md`](docs/SCHEMA.md). Test-process measurements are trusted,
and a consumer's pinned gate commit travels with the candidate tree it judges.

Install the local pre-push hook with `make install-hooks`. It sets this repository's
`core.hooksPath` to `scripts`. For a push to `main`, the hook uses the destination's
advertised commit as the base. For other refs it uses the local
`refs/remotes/<remote>/main`. It runs the candidate's `make -k check` with
`DIFF_BASE` set to that commit, in a temporary detached worktree for each pushed
commit. A missing base or a failed check refuses the push. For a repository
without the landing harness, this hook judges its pushed changes. The owner
approves the CI run in GitHub.

### History

The report reads the measured
revision's first-parent history with one `git log --numstat --no-renames` whose fixed presentation
options ignore attributes files and repository diff settings, over up to 500 commits. A measured
report has `status: "measured"`, a `range` with the inclusive `newest` and `oldest` commit IDs and
the actual `commits` count, and `follow_renames: false`. History stays with literal paths across
renames. Short and shallow checkouts use the commits available locally. Git presents the shallow
boundary as a root diff. Merge commits use the diff against their first parent.

A Git or parsing failure gives `status: "not measured"` and records the `reason` and Git `command`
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

Coupling uses four fixed cutoffs: five eligible revisions, five shared revisions, 30 percent
coupling degree and changesets of at most 30 files. The degree is
`floor(100 × shared revisions / mean(file revisions))`. Changesets over the size
limit are excluded from both parts of the coupling calculation. The report records the number skipped
in `skipped_large_changesets` and includes those changesets in churn. Each `coupling` row gives the
`left` and `right` paths, `shared_revisions` and `degree`. See the
[history measurement fields](docs/SCHEMA.md#history-measurement).

### Command ledger

`check --json` reports a `commands` object for the run. It identifies every started command by its
question (program, arguments, folder, input and the content of files the gate wrote for it), with
random temporary names left out. Repeated questions list their count, the seconds of all but the
first occurrence, the checks that asked and up to ten costliest rows, with the remaining cost in
`other_seconds`; `seconds` is the total command time and `question_seconds` is the cost of taking the
questions. Commands that judge changing state on purpose, such as suites and timing runs, are not
repeats. Answers are shared only inside one run, never between runs. The printed log does not list
the ledger. The gate's own checkout is rejected when repeated seconds exceed one tenth of its command
time; other repositories only report the ledger. See the
[command ledger fields](docs/SCHEMA.md#command-ledger).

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

The snapshot saves the Repository Map rows and their board labels and meanings in
`board_columns`. The Status section shows which revision and files were checked, the result,
and which layer to fix first, with up to three ranked items to start with. It names checks that
were skipped or otherwise unmeasured and summarizes checks, problems, and limits.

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
raising a threshold or fragmenting code. It also refuses an adapter whose positive limit on a part
names no catalog rule that rejects the same work spread over more parts, and proves each named rule
with over-limit, spread and reduced catalog fixtures. The JSON run document and repository-map snapshot
include guidance for every reported adapter. A rejected check ends with up to three ranked next items,
which `check --json` also carries as `next_items` and the map plan ranks from the same function.
For each check among those items the report prints its principle, ordered fixes and refusals once,
and leaves out advice for later layers and other unselected checks. When a file of the active layer
has no churn, the value alone orders that layer's items and the report says so. The same holds
within a check without a layer. `qg.py standard` keeps the general fix
order, principles and refusals, without the sentence that referred to a plan it does not show.

### Exit codes

* `0` - the command passed;
* `1` - a check failed or a missing tool made a check unsupported;
* `2` - missing or invalid configuration, invalid command line, a repository that is not the top
  level of a git work tree, a malformed tool lock, an
  input, tool payload or gate file that changed during the run, a run or
  test temporary directory that cannot be removed.

## Configuration

`quality-gate.toml` is read with `tomllib`. A missing file or an invalid value exits 2, naming the
file, the key, and expected versus actual. Unknown keys anywhere are configuration errors naming the key
and the allowed keys. The smallest policy that works supplies the suite and the package error root:

    schema = 2

    [api_shape]
    error_root = "app.errors.AppError"

    [checks.tests]
    adapter = "tests"

    [checks.tests.python]
    run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
    tests_pattern = "^Ran (\\d+) tests? in"

Every standard check applies at its standard settings with no declaration. A policy holds only what
the gate cannot know; a key that a check table does not accept is refused as an unknown key, naming
the keys that are allowed, and no policy key changes a standard value.

The rules are in [`docs/SCHEMA.md`](docs/SCHEMA.md#policy-quality-gatetoml).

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
evidence-cleanup helper `run_evidence_check` starts `qg.py` itself to run it with fatal resource
warnings, and
`tests/test_python_crap.py`'s `test_settings_stay_canonical_after_validation` starts a modified
gate copy directly. The `run_qg_process` and evidence-cleanup subprocesses reuse the coverage
launcher's arguments so the `crap` check measures them. Clone-gate tests use a fake jscpd in a
temporary cache. One test requires the real pinned jscpd. The real ruff test runs only when the pinned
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

## Mutation testing the tree

Run `python3 -I qg.py mutate` to judge every production function of the repository, or only the
production files and directories named as PATH arguments. It uses the repository policy's test
suites and installed language drivers for Python, Emacs Lisp and shell functions; it requires no
mutation check entry in the policy and does not run as part of `qg.py check`.

    python3 -I qg.py mutate
    python3 -I qg.py mutate pkg/app.py pkg/other.py --budget-seconds 600
    python3 -I qg.py mutate --json --budget-seconds 60

`--budget-seconds` bounds the whole run (default 600 seconds), `--json` writes one result document,
and `--cpu-unit` selects the existing logical or physical worker limit. Mutants run side by side
through the gate worker pool; only the tests that reach a function run against each mutant. Before
mutants run, every unchanged test file that reaches the function runs once in a fresh copy of the
repository. A test file shared by several functions runs once and its answer serves all of them.
The unchanged files run in parallel within the worker count, and a function's mutants start once
its own files have answered, so a function reached by many files does not hold back one reached by
few. When an unchanged file fails, the command names that file once and counts every function it
reaches as `not reached`. Each mutant's time limit is derived from the measured time of those
unchanged tests. A function no test reaches is `untested`.

The result reports the counts of killed, survived, untested and not reached mutants, every survivor
with its file, line, function, operator and changed line, the elapsed time, and what the budget did
not reach. A mutant that times out or never starts is `not reached` and is never counted as killed;
survivors, untested functions and not reached work fail the command.

Finished answers, including unchanged test-file answers, are cached per commit under the
repository's Git directory. A later run on the same commit takes up the finished killed, survived,
untested and unchanged answers, while answers from another commit are not used. An unchanged test
file whose run did not complete is no answer, so a later run runs it again. `make mutation` and
the manually dispatched CI mutation job run the command over the whole tree.

## Continuous integration

Every push to `main` runs [`.github/workflows/check.yml`](.github/workflows/check.yml) on GitHub
Actions; the workflow can also be dispatched manually. Pull requests do not start CI, which keeps
Actions minutes for pushes to `main`. Jobs use the `ubuntu-latest` runner with the containers below.

The check matrix and mutation job use the following runtimes.

| Job | Container | Emacs | Python | Mirrors |
| --- | --- | --- | --- | --- |
| `debian13` | `debian:13` | Debian's 30.1 | Debian's 3.13 | The local Debian 13 machine |
| `ubuntu2604` | `ubuntu:26.04` | GNU release 30.1 | Standalone 3.12.13 | The Ubuntu image, using the local default Python version |
| `mutation` | `debian:13` | Debian's 30.1 | Debian's 3.13 | The local environment for mutation testing |

Ubuntu 26.04 ships Emacs 30.2 and Python 3.14, so its job installs both runtimes from pins.
The workflow's top-level `env` holds their versions, download URLs and SHA-256 digests. Each
archive is verified before unpacking; Emacs is built for batch use without GUI or native compilation.
Both installations are cached by image, architecture, version and digest. Every job asserts its
runtime versions before running checks; the standalone Python assertion includes the patch version.
The workflow itself is proven only by the CI run after landing, which the designer checks.

The container jobs set up packages, pinned runtimes, and caches as root. They then create an
unprivileged `gate` user, ask that user for its home directory instead of naming a path, and give it
ownership of the checkout and the cache in its home. Tool fetching, gate checks, and mutation runs
use that user through `runuser`. A restored tools cache keeps its modes and changes only
ownership, so read-only payloads stay read-only.

For every push to `main`, both check matrix entries wait for the owner's approval
in the GitHub environment `judge-change`. After approval, the candidate gate
fetches its own pinned tools and runs `make -k check` on the pushed tree, with no
explicit revision. The default branch determines the comparison. At its tip
a clean checkout gives an empty range. Each landing is judged on its exact range by the
landing harness before `main` moves, and a repository without the harness judges a
pushed change in its pre-push hook with `DIFF_BASE`. A push needs that record, and
CI adds a run of the whole tree on the other systems. Approval lets the candidate
program and policy run together when a push introduces a policy or metric change.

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

The gate judges the candidate tree with that tree's own program and policy. A
change is judged on its exact range by the landing harness before `main` moves,
or by the pre-push hook in a repository without the harness. The approved push
run judges the whole pushed tree after it lands on `main`. Its comparison starts at HEAD.

On manual dispatch the matrix runs `make -k check` on the checked-out tree without
a diff base. The separate Debian 13 mutation job runs only on manual dispatch and
restores the same Debian tools cache before running `qg.py mutate`.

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


## Whole-tree comparison

Run `python3 -I qg.py check --only change` for the [whole change](docs/checks/change.md).
The shared comparison defaults to the merge base with the remote default branch or,
without a remote, local main or master. On that branch only working edits differ.
Use `--diff-base REV` to pin another commit or supply missing history.
