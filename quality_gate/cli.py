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
from .adapters import load_config
from .files import (
    STANDALONE_BUILTINS,
    CheckScope,
    command_hygiene,
    command_inventory,
    requested_scope,
    resolve_repo,
    resolve_scope,
)
from .gate_result import NAME_FIELD, PATH_FIELD, add_scope, error_document
from .outline import command_outline
from .policy import HYGIENE, INVENTORY, LAYER_ORDER, Config, GateError, UsageError
from .runner import ScratchCleanupError, scratch_run
from .survey import command_survey
from .tools import (
    TOOL_RESOLUTIONS,
    ResolvedTool,
    command_tools_fetch,
    command_tools_path,
    default_lock_path,
    load_tools,
    tool_cache_override,
)
from .trust import Trust, prepare_trust
from .worklist import command_debt, command_worklist

_CHECK_COMMAND = "check"
_SURVEY_COMMAND = "survey"
_OUTLINE_COMMAND = "outline"


class _Parser(argparse.ArgumentParser):
    """An argument parser whose errors are UsageError, not SystemExit."""

    def error(self, message: str) -> Never:
        raise UsageError(f"{self.prog}: {message}")


def _add_policy_from_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--policy-from",
        metavar="DIR",
        help="evaluate the working tree against an absolute trusted "
        "directory's policy and inputs",
    )


def _add_allow_protected_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-protected",
        metavar="PATH",
        action="append",
        default=[],
        help="authorize the candidate's version of a protected path",
    )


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

    inventory = commands.add_parser(INVENTORY, help="classify every file")
    inventory.add_argument(
        "--list", dest="list_class", metavar="CLASS", help="print one class's files"
    )
    _add_policy_from_argument(inventory)
    _add_allow_protected_argument(inventory)
    commands.add_parser(HYGIENE, help="check ignored and oversized files")
    tools = commands.add_parser("tools", help="manage pinned external tools")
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
    path = tool_commands.add_parser(PATH_FIELD, help="print a pinned tool's binary")
    path.add_argument(NAME_FIELD, metavar="NAME")
    check = commands.add_parser(_CHECK_COMMAND, help="run every configured check")
    check.add_argument(
        "--cpu-unit", choices=runner.CPU_UNITS, default=runner.LOGICAL_CPU_UNIT,
        help="size the worker count by logical CPUs or physical cores (default: logical)",
    )
    check.add_argument("--base", metavar="REV", help="target the merge base with REV (default: main)")
    check.add_argument("--full", action="store_true", help="run full verification")
    check.add_argument(
        "--preflight", action="store_true", help="run the checks that need no test suite against --diff-base",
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
    check.add_argument(
        "--prune",
        metavar="ID|all",
        action="append",
        default=[],
        help="tighten a check's baseline after it passes (repeatable; all selects every baseline)",
    )
    check.add_argument("--record", metavar="LAYER", help="record new exceptions for one debt layer")
    check.add_argument("--reason", metavar="TEXT", help="reason for each exception added by --record")
    _add_policy_from_argument(check)
    _add_allow_protected_argument(check)
    worklist = commands.add_parser(
        "worklist", help="rank baseline debt by churn x current value"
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
        help="check id (default: every check with a baseline)",
    )
    debt = commands.add_parser(
        "debt", help="report stored baseline debt and advisory findings"
    )
    debt.add_argument(
        "--revision",
        metavar="REV",
        help="read the policy and baselines at this commit",
    )
    debt.add_argument(
        "--json",
        action="store_true",
        help="write one JSON debt document to stdout",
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
    return parser


@dataclass(frozen=True)
class _Options:
    repo: str | None = None
    tools_dir: str | None = None
    command: str = ""
    list_class: str | None = None
    policy_from: str | None = None
    allow_protected: list[str] = field(default_factory=list)
    tools_command: str = ""
    lock: str | None = None
    check: bool = False
    name: str = ""
    base: str | None = None
    full: bool = False
    preflight: bool = False
    cpu_unit: str = runner.LOGICAL_CPU_UNIT
    diff_base: str | None = None
    map_path: str | None = None
    progress: bool = False
    json: bool = False
    only: list[str] | None = None
    prune: list[str] = field(default_factory=list)
    record: str | None = None
    reason: str | None = None
    check_ids: list[str] = field(default_factory=list)
    revision: str | None = None
    snapshot: str = ""
    section: int | None = None
    module: str | None = None
    file: str | None = None
    depth: int | None = None

    def check_scope(self) -> CheckScope | None:
        if self.command != _CHECK_COMMAND:
            return None
        return requested_scope(
            full=self.full, only=self.only, base=self.base, prune=bool(self.prune), preflight=self.preflight,
        )


@dataclass
class _Invocation:
    scope: CheckScope | None = None
    loaded_digest: str | None = None


def _read_options(raw: list[str]) -> tuple[_Options, UsageError | None]:
    """Argparse validates the values, including defaults for unselected subcommands."""
    namespace = argparse.Namespace()
    error = None
    try:
        _build_parser().parse_args(raw, namespace=namespace)
    except UsageError as problem:
        error = problem
    return _Options(**vars(namespace)), error


def _repo_hint(raw: list[str]) -> Path | None:
    for index, argument in enumerate(raw):
        if argument == "--repo" and index + 1 < len(raw):
            return Path(raw[index + 1]).expanduser()
        if argument.startswith("--repo="):
            return Path(argument.split("=", 1)[1]).expanduser()
    return None


def _print_error_document(
    root: Path | None,
    message: str,
    raw: list[str],
    options: _Options,
    invocation: _Invocation,
) -> None:
    root = root if root is not None else _repo_hint(raw)
    policy = root / "quality-gate.toml" if root is not None else None
    document = error_document(policy, message, loaded_digest=invocation.loaded_digest)
    scope = invocation.scope or options.check_scope()
    if scope is not None:
        add_scope(document, scope)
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


def _run_builtin(root: Path, config: Config, args: _Options) -> int:
    if args.command == INVENTORY:
        return command_inventory(root, config, args.list_class)
    return command_hygiene(root, config)


def _dispatch(root: Path, config: Config, args: _Options, scope: CheckScope | None) -> int:
    if args.command in STANDALONE_BUILTINS:
        return _run_builtin(root, config, args)
    return checks.command_check(
        root,
        config,
        options=checks.CheckOptions(
            json_output=args.json,
            prune_ids=args.prune,
            only_ids=args.only,
            scope=scope,
            map_path=args.map_path,
            progress=args.progress,
            record=(args.record, args.reason)
            if args.record is not None and args.reason is not None
            else None,
        ),
    )


def _run_tools(args: _Options) -> int:
    lock = (
        Path(args.lock).expanduser()
        if args.lock
        else default_lock_path()
    )
    if args.tools_command == "fetch":
        return command_tools_fetch(lock, check=args.check)
    return command_tools_path(lock, args.name)


def _load_trust(root: Path, args: _Options, invocation: _Invocation) -> Trust:
    assert args.policy_from is not None
    trust = prepare_trust(root, args.policy_from, args.allow_protected)
    invocation.loaded_digest = trust.config.policy_sha256
    return trust


def _run_trusted_check(root: Path, args: _Options, invocation: _Invocation) -> int:
    resolved_tools: dict[str, ResolvedTool] = {}
    token = TOOL_RESOLUTIONS.set(resolved_tools)
    try:
        trust = _load_trust(root, args, invocation)
        trust.resolved_tools = resolved_tools
        if args.prune and not trust.config.policy_from_trusted_directory:
            trust.close()
            raise UsageError("--prune: put the reviewed replacement policy in the trusted directory first")
        return checks.command_check(
            root,
            trust.config,
            trust=trust,
            options=checks.CheckOptions(
                json_output=args.json,
                prune_ids=args.prune,
                only_ids=args.only,
                scope=invocation.scope,
                map_path=args.map_path,
                progress=args.progress,
            ),
        )
    finally:
        TOOL_RESOLUTIONS.reset(token)


def _run_trusted_inventory(root: Path, args: _Options, invocation: _Invocation) -> int:
    trust = _load_trust(root, args, invocation)
    try:
        if trust.report_blocked():
            return 1
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = command_inventory(root, trust.config, args.list_class)
        code, _ = trust.finish(code, {})
        if code == 0:
            print(stream.getvalue(), end="")
        return code
    finally:
        trust.close()


_TRUSTED_COMMANDS = {
    _CHECK_COMMAND: _run_trusted_check,
    INVENTORY: _run_trusted_inventory,
}


def _reject_affected_prune(args: _Options) -> None:
    if args.base is not None and args.prune:
        raise UsageError("qg.py: --base: cannot be combined with --prune")


def _reject_preflight_options(args: _Options) -> None:
    if not args.preflight:
        return
    conflicts = {
        "--base": args.base is not None,
        "--full": args.full,
        "--only": args.only is not None,
        "--prune": bool(args.prune),
        "--record": args.record is not None,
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
    _validate_record_options(args)
    if args.full and (args.only is not None or args.base is not None):
        raise UsageError("qg.py: --full: cannot be combined with --only or --base")
    _reject_partial_options(args)


def _validate_record_options(args: _Options) -> None:
    if args.record is None:
        if args.reason is not None:
            raise UsageError("qg.py: --reason: requires --record")
        return
    _reject_record_conflicts(args)
    if not args.full:
        raise UsageError("qg.py: --record: requires --full")
    if not (args.reason or "").strip():
        raise UsageError("qg.py: --record: requires a non-empty --reason")


def _reject_record_conflicts(args: _Options) -> None:
    if args.record not in LAYER_ORDER:
        raise UsageError(
            f"qg.py: --record: unknown layer {args.record!r}; expected {', '.join(LAYER_ORDER)}"
        )
    conflicts = {
        "--base": args.base is not None,
        "--only": args.only is not None,
        "--policy-from": args.policy_from is not None,
        "--prune": bool(args.prune),
    }
    for flag, present in conflicts.items():
        if present:
            raise UsageError(f"qg.py: --record: cannot be combined with {flag}")


def _reject_partial_options(args: _Options) -> None:
    _reject_affected_prune(args)
    if not args.only:
        return
    if args.prune:
        raise UsageError("qg.py: --only: cannot be combined with --prune")


def _run_gate(root: Path, args: _Options, invocation: _Invocation) -> int:
    trusted = _TRUSTED_COMMANDS.get(args.command)
    if trusted is not None and args.policy_from is not None:
        return trusted(root, args, invocation)
    if args.allow_protected:
        raise UsageError(
            "qg.py: --allow-protected: expected --policy-from"
        )
    if args.command == "debt":
        return command_debt(root, args.revision, json_output=args.json)
    config = load_config(root)
    invocation.loaded_digest = config.policy_sha256
    load_tools(default_lock_path())
    if args.command == "worklist":
        return command_worklist(root, config, args.check_ids, json_output=args.json)
    return _dispatch(root, config, args, invocation.scope)


def _report_cli_error(
    error: GateError, root: Path | None, args: _Options, raw: list[str], invocation: _Invocation,
) -> int:
    if not isinstance(error, UsageError) and args.command not in (_CHECK_COMMAND, _SURVEY_COMMAND):
        raise error
    if args.command != _OUTLINE_COMMAND and "--json" in raw:
        _print_error_document(root, str(error), raw, args, invocation)
    notes: tuple[str, ...] = tuple(vars(error).get("__notes__", ()))
    print(error, *notes, sep="\n", file=sys.stderr)
    return error.exit_code


def _resolve_check_scope(root: Path, args: _Options, invocation: _Invocation) -> None:
    if invocation.scope is not None:
        resolve_scope(root, invocation.scope, args.base, args.diff_base)


def _main(raw: list[str], args: _Options) -> int:
    root: Path | None = None
    invocation = _Invocation()
    try:
        with tool_cache_override(args.tools_dir):
            if args.command == "tools":
                return _run_tools(args)
            if args.command == _SURVEY_COMMAND:
                assert args.map_path is not None
                return command_survey(resolve_repo(args.repo), args.map_path, progress=args.progress)
            with scratch_run():
                _requested_check_scope(args, invocation)
                root = resolve_repo(args.repo)
                _resolve_check_scope(root, args, invocation)
                return _run_gate(root, args, invocation)
    except ScratchCleanupError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except GateError as error:
        return _report_cli_error(error, root, args, raw, invocation)


def _configure_process(args: _Options, *, limit_memory: bool) -> None:
    if args.command == _CHECK_COMMAND:
        runner.set_cpu_unit(args.cpu_unit)
    if limit_memory:
        print(runner.apply_memory_limit(), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Run a gate command, applying the process-wide memory limit at CLI startup."""
    raw = list(sys.argv[1:] if argv is None else argv)
    args = _Options()
    try:
        _reject_nul(raw)
        args, error = _read_options(raw)
        if error is not None:
            raise error
        _configure_process(args, limit_memory=argv is None)
        if args.command == _OUTLINE_COMMAND:
            return command_outline(args.snapshot, args.section, args.module, args.file, args.depth)
    except UsageError as error:
        return _report_cli_error(error, None, args, raw, _Invocation())
    return _main(raw, args)
