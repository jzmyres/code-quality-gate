"""The gate's offered interface: commands, options, optional checks and policy keys."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class _Entry:
    """Describe one offered interface entry and the kind of user it serves."""

    kind: str
    question: str
    user: str
    purpose: str


TABLE: Mapping[str, _Entry] = MappingProxyType({
    "check": _Entry(
        "command",
        "what does the gate find in a tree, or in the named change from its base?",
        "worker",
        "run inventory, hygiene and the configured checks against a work tree or judged change",
    ),
    "tools": _Entry(
        "command",
        "which pinned tool operation does the caller want?",
        "person",
        "reach fetch or path through one command group",
    ),
    "tools fetch": _Entry(
        "command",
        "are the pinned tools installed and verified, or must they be fetched?",
        "harness",
        "install or verify the pinned tool cache offline",
    ),
    "tools path": _Entry(
        "command",
        "where is a pinned tool's binary installed?",
        "person",
        "locate a pinned tool binary for a script or inspection",
    ),
    "survey": _Entry(
        "command",
        "what is the structural map of a work tree without reading its policy?",
        "editor",
        "map tracked files and module structure for an editor",
    ),
    "mutate": _Entry(
        "command",
        "which production functions survive mutation tests?",
        "person",
        "judge production functions by running their reaching tests against mutants",
    ),
    "catalog": _Entry(
        "command",
        "does every catalog rule and language pass its fixture?",
        "maintainer",
        "prove catalog rules against fixture repositories",
    ),
    "standard": _Entry(
        "command",
        "what code standard does the gate judge by?",
        "worker",
        "print the general principles and each enabled check's standard before a change",
    ),
    "--repo": _Entry(
        "option",
        "which work tree should the command inspect?",
        "worker",
        "select the top level of a git work tree, defaulting to the current directory",
    ),
    "--tools-dir": _Entry(
        "option",
        "where is the pinned tool cache?",
        "harness",
        "select the cache directory for pinned tools",
    ),
    "--lock": _Entry(
        "option",
        "which tool lock supplies the pinned versions and digests?",
        "person",
        "fetch from an alternate lock file or private mirror",
    ),
    "--check": _Entry(
        "option",
        "are the cached tool installs already present and unmodified?",
        "person",
        "verify every pinned install offline without writing bytecode",
    ),
    "--cpu-unit": _Entry(
        "option",
        "does the worker pool count logical CPUs or physical cores?",
        "worker",
        "size the worker count for a check or mutation run",
    ),
    "--full": _Entry(
        "option",
        "does the run verify the whole tree?",
        "harness",
        "require full verification and an accepted decision",
    ),
    "--preflight": _Entry(
        "option",
        "does the run verify only the changed scope with graph-selected suites?",
        "worker",
        "try a change against its diff base without accepting it",
    ),
    "--diff-base": _Entry(
        "option",
        "which revision is the base of the judged change and its changed files?",
        "harness",
        "judge diff-sensitive checks and changed-file scope from one revision",
    ),
    "--map": _Entry(
        "option",
        "where does the run write its repository map?",
        "editor",
        "write the repository map snapshot to a path",
    ),
    "--progress": _Entry(
        "option",
        "does the run stream progress events?",
        "editor",
        "write machine-readable progress events to stderr",
    ),
    "--json": _Entry(
        "option",
        "does the command write one JSON result document?",
        "harness",
        "emit one machine-readable result on stdout instead of human lines",
    ),
    "--only": _Entry(
        "option",
        "which configured checks does this partial run execute?",
        "worker",
        "run named checks and their prerequisites without the whole gate",
    ),
    "--budget-seconds": _Entry(
        "option",
        "how long may the whole mutation run take?",
        "person",
        "bound the wall-clock time of a mutation run",
    ),
    "--fixtures": _Entry(
        "option",
        "which fixture directory proves the catalog?",
        "maintainer",
        "read catalog fixtures from a directory other than tests/fixtures/catalog",
    ),
    "--complete": _Entry(
        "option",
        "must every catalog rule and language have both fixture verdicts?",
        "maintainer",
        "refuse missing flag or pass fixtures",
    ),
    "--gate": _Entry(
        "option",
        "which gate checkout judges the catalog fixture trees?",
        "maintainer",
        "run another gate checkout to judge candidate documents",
    ),
    "mutate PATH": _Entry(
        "option",
        "which production files or directories does mutation judge?",
        "person",
        "limit mutation testing to named production paths",
    ),
    "tools path NAME": _Entry(
        "option",
        "which pinned tool should its binary path name?",
        "person",
        "name the pinned tool whose expected binary path is printed",
    ),
    "module_depth": _Entry(
        "check",
        "how many module-level names may other production files use from one file?",
        "worker",
        "bound each production file's module interface and reject a move that hides its count",
    ),
    "test_cost": _Entry(
        "check",
        "how much CPU time may a test take relative to the suite median?",
        "worker",
        "bound unchanged and changed test cost and leftover temporary entries",
    ),
    "adapter": _Entry(
        "policy",
        "which adapter measures this check's repository evidence?",
        "person",
        "declare the adapter for a check table",
    ),
    "allow": _Entry(
        "policy",
        "which code points may appear in source text?",
        "maintainer",
        "permit explicit source characters; the standard fixes it",
    ),
    "api_shape": _Entry(
        "policy",
        "which exception-root table configures API shape?",
        "person",
        "name the repository's API exception root",
    ),
    "banned": _Entry(
        "policy",
        "which source names does the repository forbid?",
        "maintainer",
        "declare forbidden names; the standard fixes the list",
    ),
    "bash": _Entry(
        "policy",
        "which Bash CRAP coverage table belongs to a check?",
        "person",
        "declare the Bash suite or coverage table a check reads",
    ),
    "budget_seconds": _Entry(
        "policy",
        "how long may a check or suite run?",
        "person",
        "set the wall-clock budget with its reason",
    ),
    "checks": _Entry(
        "policy",
        "which check tables does the policy declare?",
        "person",
        "declare the repository's configured checks in order",
    ),
    "clone_min_tokens": _Entry(
        "policy",
        "how many tokens qualify a clone for shape eligibility?",
        "maintainer",
        "set the shape clone token floor; the standard fixes it",
    ),
    "clone_similarity": _Entry(
        "policy",
        "how similar must two functions be to count as a shape clone?",
        "maintainer",
        "set the shape similarity cutoff; the standard fixes it",
    ),
    "crap_check": _Entry(
        "policy",
        "which CRAP check supplies shape scores?",
        "maintainer",
        "name the CRAP check shape reads; the standard fixes it",
    ),
    "deny": _Entry(
        "policy",
        "which code points does the repository reject in source text?",
        "maintainer",
        "reject explicit source characters; the standard fixes it",
    ),
    "error_root": _Entry(
        "policy",
        "which exception class roots the API shape hierarchy?",
        "person",
        "give the fully qualified root exception for API shape findings",
    ),
    "forbidden_paths": _Entry(
        "policy",
        "which tracked path patterns fail hygiene?",
        "person",
        "declare forbidden artifact path patterns",
    ),
    "hygiene": _Entry(
        "policy",
        "which hygiene settings apply to tracked files?",
        "person",
        "set forbidden paths; the standard fixes the size bound",
    ),
    "lisp": _Entry(
        "policy",
        "which Emacs Lisp suite or CRAP coverage table belongs to a check?",
        "person",
        "declare the Emacs Lisp suite or coverage table a check reads",
    ),
    "load_path": _Entry(
        "policy",
        "which directories hold the Emacs Lisp libraries a check loads?",
        "person",
        "name repository Lisp load directories",
    ),
    "max_bytes": _Entry(
        "policy",
        "what is the largest file hygiene allows?",
        "maintainer",
        "state the size bound; the standard fixes it",
    ),
    "max_chain": _Entry(
        "policy",
        "what is the longest shape call chain allowed?",
        "maintainer",
        "set the shape chain bound; the standard fixes it",
    ),
    "max_changed_test_cost_medians": _Entry(
        "policy",
        "what is the cost ceiling for a changed test?",
        "maintainer",
        "state the changed-test ceiling; the standard fixes it",
    ),
    "max_test_cost_medians": _Entry(
        "policy",
        "what is the cost ceiling for an unchanged test?",
        "maintainer",
        "state the absolute test-cost ceiling; the standard fixes it",
    ),
    "min_length": _Entry(
        "policy",
        "what is the shortest source binding name allowed?",
        "maintainer",
        "state the minimum name length; the standard fixes it",
    ),
    "min_tokens": _Entry(
        "policy",
        "how many tokens must a clone span to be reported?",
        "maintainer",
        "set the clone detector token floor; the standard fixes it",
    ),
    "module_dirs": _Entry(
        "policy",
        "which directories may hold production code?",
        "person",
        "declare where inventory expects production modules",
    ),
    "names": _Entry(
        "policy",
        "which name-policy table applies to source bindings?",
        "person",
        "declare source-name policy; the standard fixes its settings",
    ),
    "programs": _Entry(
        "policy",
        "which path patterns name program modules?",
        "person",
        "declare modules whose dependencies the graph checks",
    ),
    "python": _Entry(
        "policy",
        "which Python suite or CRAP coverage table belongs to a check?",
        "person",
        "declare the Python suite or coverage table a check reads",
    ),
    "python_import_roots": _Entry(
        "policy",
        "which roots resolve Python imports?",
        "person",
        "declare package roots for imports and type checking",
    ),
    "reasons": _Entry(
        "policy",
        "why does each configured numeric bound have its value?",
        "person",
        "give a reason for every configured nonzero numeric bound",
    ),
    "requires": _Entry(
        "policy",
        "which earlier suite supplies the evidence a check reads?",
        "person",
        "name the prerequisite check whose evidence this check consumes",
    ),
    "ruff_config": _Entry(
        "policy",
        "which Ruff configuration file does lint read?",
        "person",
        "point lint at the repository Ruff configuration file",
    ),
    "run": _Entry(
        "policy",
        "which command runs the repository Python suite?",
        "person",
        "declare the Python test command and its arguments",
    ),
    "schema": _Entry(
        "policy",
        "which policy format version does the file declare?",
        "person",
        "declare policy schema version 2",
    ),
    "settings_files": _Entry(
        "policy",
        "which Emacs Lisp settings files supply customization writes?",
        "person",
        "list extra settings files for speculative generality measurement",
    ),
    "skipped_pattern": _Entry(
        "policy",
        "which output pattern reads skipped test counts?",
        "person",
        "capture the skipped count reported by a suite",
    ),
    "sources": _Entry(
        "policy",
        "which data sources supply untyped interiors?",
        "person",
        "add dotted parser names whose untyped data interior is measured",
    ),
    "suite": _Entry(
        "policy",
        "which Emacs Lisp suite file does the check run?",
        "person",
        "name the repository ERT suite file a tests check runs",
    ),
    "tests_pattern": _Entry(
        "policy",
        "which output pattern reads executed test counts?",
        "person",
        "capture the executed test count reported by a suite",
    ),
    "threshold": _Entry(
        "policy",
        "what is the repository's numeric bound for a measured quantity?",
        "maintainer",
        "set a check's numeric threshold; the standard fixes it",
    ),
})
