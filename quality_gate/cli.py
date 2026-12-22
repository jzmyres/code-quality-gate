"""The command-line interface, check orchestration and main."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Never

from . import checks, runner
from .adapters import judging_files, load_config, candidate_policy
from .files import (
    CheckScope,
    Inventory,
    ReadRecord,
    Repository,
)
from .gate_result import RESULT_SCHEMA, RunDocument
from .identity import RunIdentity
from .outline import command_outline
from .policy import Builtin, Config, ConfigDocument, GateError, UsageError
from .survey import command_survey
from .tools import (
    RunTools,
    command_tools_fetch,
    command_tools_path,
    default_lock_path,
    deferred_tools,
    tool_cache_override,
)
from .worklist import command_worklist

_CHECK_COMMAND = "check"
_SURVEY_COMMAND = "survey"
_OUTLINE_COMMAND = "outline"
_TOOLS_COMMAND = "tools"
_CATALOG_COMMAND = "catalog"
_STANDARD_COMMAND = "standard"


class _Parser(argparse.ArgumentParser):
    """An argument parser whose errors are UsageError, not SystemExit."""

    def error(self, message: str) -> Never:
        raise UsageError(f"{self.prog}: {message}")


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="qg.py",
        description="Tiered policy checks, inventory, hygiene and pinned tools.",
    )
    parser.add_argument(
        "--repo",
        metavar="DIR",
        help="top level of the git work tree (default: current directory)",
    )
    parser.add_argument("--tools-dir", metavar="DIR", help="cache directory for pinned tools")
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=_Parser
    )

    inventory = commands.add_parser(Builtin.INVENTORY.value, help="classify every file")
    inventory_output = inventory.add_mutually_exclusive_group()
    inventory_output.add_argument(
        "--list", dest="list_class", metavar="CLASS", help="print one class's files"
    )
    inventory_output.add_argument(
        "--listing", action="store_true", help="print every allowance line"
    )
    commands.add_parser(Builtin.HYGIENE.value, help="check ignored and oversized files")
    tools = commands.add_parser(_TOOLS_COMMAND, help="manage pinned external tools")
    tool_commands = tools.add_subparsers(
        dest="tools_command", required=True, parser_class=_Parser
    )
    fetch = tool_commands.add_parser("fetch", help="install or verify pinned tools")
    fetch.add_argument("--lock", metavar="FILE", help="tool lock file")
    fetch.add_argument(
        "--check",
        action="store_true",
        help="verify cached installs offline (use python3 -BI for no bytecode writes)",
    )
    path = tool_commands.add_parser("path", help="print a pinned tool's binary")
    path.add_argument("name", metavar="NAME")
    check = commands.add_parser(_CHECK_COMMAND, help="run every configured check")
    check.add_argument(
        "--cpu-unit", choices=runner.Workers.UNITS, default=runner.Workers.LOGICAL,
        help="size the worker count by logical CPUs or physical cores (default: logical)",
    )
    check.add_argument("--base", metavar="REV", help="target the merge base with REV (default: main)")
    check.add_argument("--full", action="store_true", help="run full verification")
    check.add_argument(
        "--preflight", action="store_true",
        help="run every configured check on the changed scope against --diff-base",
    )
    check.add_argument("--diff-base", metavar="REV", help="judge diff-sensitive checks from REV")
    check.add_argument(
        "--map", dest="map_path", metavar="PATH", help="write this run's repository map to PATH",
    )
    check.add_argument("--progress", action="store_true", help="write progress events to stderr")
    check.add_argument(
        "--json",
        action="store_true",
        help="write one JSON result document to stdout",
    )
    check.add_argument(
        "--only",
        metavar="CHECK",
        nargs="+",
        help="run only these checks and their prerequisites as a partial run",
    )
    worklist = commands.add_parser(
        "worklist", help="report findings by layer"
    )
    worklist.add_argument(
        "--json",
        action="store_true",
        help="write one JSON worklist document to stdout",
    )
    worklist.add_argument(
        "check_ids",
        metavar="CHECK",
        nargs="*",
        help="check id (default: every layered check in the active layer)",
    )
    survey = commands.add_parser(_SURVEY_COMMAND, help="map a Git work tree using its tracked source files")
    survey.add_argument("--map", dest="map_path", metavar="PATH", required=True, help="write the map to PATH")
    survey.add_argument("--progress", action="store_true", help="write progress events to stderr")
    outline = commands.add_parser(_OUTLINE_COMMAND, prog="outline", help="read a repository map snapshot")
    outline.add_argument("snapshot", metavar="SNAPSHOT")
    node = outline.add_mutually_exclusive_group()
    node.add_argument("--section", type=int, choices=range(1, 6), metavar="N")
    node.add_argument("--module", metavar="NAME")
    node.add_argument("--file", metavar="PATH")
    outline.add_argument("--depth", type=int, metavar="N")
    catalog = commands.add_parser(
        _CATALOG_COMMAND, help="prove every catalog rule against its fixtures"
    )
    catalog.add_argument(
        "--fixtures", metavar="DIR", help="fixture directory (default: tests/fixtures/catalog)"
    )
    catalog.add_argument(
        "--complete", action="store_true", help="require every rule and language to have fixtures"
    )
    catalog.add_argument("--gate", metavar="DIR", help="run the gate checked out at DIR")
    commands.add_parser(
        _STANDARD_COMMAND, help="print the general principles and each enabled check's standard"
    )
    return parser


@dataclass
class _Options:
    repo: str | None = None
    tools_dir: str | None = None
    command: str = ""
    list_class: str | None = None
    listing: bool = False
    tools_command: str = ""
    lock: str | None = None
    check: bool = False
    name: str = ""
    base: str | None = None
    full: bool = False
    preflight: bool = False
    cpu_unit: str = runner.Workers.LOGICAL
    diff_base: str | None = None
    map_path: str | None = None
    progress: bool = False
    json: bool = False
    only: list[str] | None = None
    check_ids: list[str] = field(default_factory=list)
    snapshot: str = ""
    section: int | None = None
    module: str | None = None
    file: str | None = None
    depth: int | None = None
    fixtures: str | None = None
    complete: bool = False
    gate: str | None = None

    def check_scope(self) -> CheckScope | None:
        if self.command != _CHECK_COMMAND:
            return None
        return CheckScope.requested(
            full=self.full, only=self.only, base=self.base, preflight=self.preflight,
        )


@dataclass
class _Invocation:
    scope: CheckScope | None = None
    policy: ConfigDocument | None = None


def _read_options(raw: list[str]) -> tuple[_Options, UsageError | None]:
    """Validate argparse values, including defaults for unselected subcommands."""
    options = _Options()
    try:
        parsed = _build_parser().parse_args(raw, namespace=options)
    except UsageError as problem:
        return options, problem
    if not isinstance(parsed, _Options):
        raise UsageError("expected parsed command-line options")
    return parsed, None


def _error_document(message: str, policy_sha256: str | None) -> RunDocument:
    """Report a failure that prevented check evaluation as a result document."""
    return RunDocument(
        schema=RESULT_SCHEMA,
        gate_version="unknown: verification did not complete",
        revision=None,
        dirty=None,
        policy_sha256=policy_sha256,
        decision=runner.ExecutionOutcome.RUN_ERROR,
        state=runner.ExecutionOutcome.RUN_ERROR,
        checks=[],
        history={"status": "not measured", "reason": message},
        error=message,
    )


def _print_error_document(message: str, options: _Options, invocation: _Invocation) -> None:
    policy = invocation.policy
    document = _error_document(message, policy.sha256 if policy is not None else None)
    scope = invocation.scope or options.check_scope()
    if scope is not None:
        document = {**document, **scope.report()}
    print(
        json.dumps(
            document,
            indent=2,
            allow_nan=False,
        ),
        file=sys.stdout,
        flush=True,
    )


def _reject_nul(raw: list[str]) -> None:
    if any("\x00" in argument for argument in raw):
        raise UsageError(
            "qg.py: command line: expected an argument without NUL, "
            "got embedded NUL"
        )


def _run_check(
    root: Path, config: Config, tools: RunTools, args: _Options, invocation: _Invocation,
) -> int:
    return checks.command_check(
        root,
        config,
        tools,
        options=checks.CheckOptions(
            json_output=args.json,
            only_ids=args.only,
            scope=invocation.scope,
            map_path=args.map_path,
            progress=args.progress,
        ),
    )


def _run_inventory(
    root: Path, config: Config, tools: RunTools, args: _Options, _invocation: _Invocation,
) -> int:
    """Print the inventory only when the inputs that decided it are valid and stayed unchanged."""
    identity = RunIdentity.start(root, config, tools, judging_files(config))
    listing = io.StringIO()
    with contextlib.redirect_stdout(listing):
        code = Inventory(root, config).command(args.list_class, listing=args.listing)
    if changes := identity.changes():
        raise UsageError(f"inventory: error: {changes}")
    print(listing.getvalue(), end="")
    return code


_IDENTIFIED_COMMANDS = {
    _CHECK_COMMAND: _run_check,
    Builtin.INVENTORY: _run_inventory,
}


def _run_tools(args: _Options) -> int:
    lock = (
        Path(args.lock).expanduser()
        if args.lock
        else default_lock_path()
    )
    if args.tools_command == "fetch":
        return command_tools_fetch(lock, check=args.check)
    return command_tools_path(lock, args.name)


def _run_without_repository(args: _Options) -> int:
    if args.command == _TOOLS_COMMAND:
        return _run_tools(args)
    with runner.Scratch.run():
        return checks.command_catalog(args.fixtures, args.gate, complete=args.complete)


def _reject_preflight_options(args: _Options) -> None:
    if not args.preflight:
        return
    conflicts = {
        "--base": args.base is not None,
        "--full": args.full,
        "--only": args.only is not None,
    }
    for flag, present in conflicts.items():
        if present:
            raise UsageError(f"qg.py: --preflight: cannot be combined with {flag}")
    if args.diff_base is None:
        raise UsageError("qg.py: --preflight: requires --diff-base REV")


def _requested_check_scope(args: _Options, invocation: _Invocation) -> None:
    invocation.scope = args.check_scope()
    if invocation.scope is None:
        return
    _reject_preflight_options(args)
    if args.full and (args.only is not None or args.base is not None):
        raise UsageError("qg.py: --full: cannot be combined with --only or --base")


def _run_gate(root: Path, args: _Options, invocation: _Invocation) -> int:
    allow_unknown = args.command == Builtin.INVENTORY and args.listing
    invocation.policy = candidate_policy(root)
    config = load_config(root, invocation.policy, allow_unknown=allow_unknown)
    with RunTools.pinned(default_lock_path()) as tools:
        identified = _IDENTIFIED_COMMANDS.get(args.command)
        if identified is not None:
            return identified(root, config, tools, args, invocation)
        if args.command == "worklist":
            return command_worklist(root, config, args.check_ids, json_output=args.json)
        return int(not Inventory(root, config).hygiene().show())


def _report_cli_error(
    error: GateError, args: _Options, raw: list[str], invocation: _Invocation,
) -> int:
    if not isinstance(error, UsageError) and args.command not in (_CHECK_COMMAND, _SURVEY_COMMAND):
        raise error
    if args.command != _OUTLINE_COMMAND and "--json" in raw:
        _print_error_document(str(error), args, invocation)
    notes: tuple[str, ...] = tuple(vars(error).get("__notes__", ()))
    print(error, *notes, sep="\n", file=sys.stderr)
    return error.exit_code


def _resolve_check_scope(root: Path, args: _Options, invocation: _Invocation) -> None:
    if invocation.scope is not None:
        invocation.scope.resolve(root, args.base, args.diff_base)


def _run_recorded_command(args: _Options) -> int | None:
    """Run a command that only reads the repository, or return None for a gate command."""
    if args.command == _STANDARD_COMMAND:
        return checks.command_standard(Repository.resolve(args.repo).root)
    if args.command == _SURVEY_COMMAND:
        assert args.map_path is not None
        with deferred_tools(default_lock_path()):
            return command_survey(
                Repository.resolve(args.repo).root, args.map_path, progress=args.progress,
            )
    return None


def _main(raw: list[str], args: _Options) -> int:
    invocation = _Invocation()
    try:
        with tool_cache_override(args.tools_dir):
            if args.command in (_TOOLS_COMMAND, _CATALOG_COMMAND):
                return _run_without_repository(args)
            with ReadRecord().complete():
                recorded = _run_recorded_command(args)
                if recorded is not None:
                    return recorded
                with runner.Scratch.run():
                    _requested_check_scope(args, invocation)
                    root = Repository.resolve(args.repo).root
                    _resolve_check_scope(root, args, invocation)
                    return _run_gate(root, args, invocation)
    except runner.Scratch.CleanupError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except GateError as error:
        return _report_cli_error(error, args, raw, invocation)


def _configure_process(args: _Options, *, set_pool: bool) -> None:
    if args.command == _CHECK_COMMAND:
        runner.Workers.set_unit(args.cpu_unit)
    if set_pool:
        print(runner.Workers.set_pool(), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Run a gate command, sizing the check pool at CLI startup."""
    raw = list(sys.argv[1:] if argv is None else argv)
    args = _Options()
    try:
        _reject_nul(raw)
        args, error = _read_options(raw)
        if error is not None:
            raise error
        _configure_process(args, set_pool=argv is None)
        if args.command == _OUTLINE_COMMAND:
            return command_outline(args.snapshot, args.section, args.module, args.file, args.depth)
    except UsageError as error:
        return _report_cli_error(error, args, raw, _Invocation())
    return _main(raw, args)
