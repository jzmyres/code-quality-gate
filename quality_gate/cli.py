"""The command-line interface, check orchestration and main."""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Never

from . import checks, runner
from .adapters import (
    MutationOptions, candidate_policy, language_drivers, load_config,
)
from .files import (
    CheckScope,
    ReadRecord,
    Repository,
)
from .gate_result import RESULT_SCHEMA, Measurement, RunDocument, measurement_payload
from .interface import table
from .policy import Config, ConfigDocument, GateError, UsageError
from .survey import command_survey
from .tools import (
    RunTools,
    command_tools_fetch,
    command_tools_path,
    default_lock_path,
    deferred_tools,
    tool_cache_override,
)

INTERFACE = table(
    name for name, driver in language_drivers().items()
    if driver.suite is not None or driver.crap is not None
)
_CHECK_COMMAND = "check"
_MUTATE_COMMAND = "mutate"
_SURVEY_COMMAND = "survey"
_TOOLS_COMMAND = "tools"
_CATALOG_COMMAND = "catalog"
_STANDARD_COMMAND = "standard"


_OPTION_SEEN = "_qg_option_seen"
type _OptionValue = str | float | Sequence[str | float] | None


class _OptionAction(argparse.Action):
    """Apply list accumulation and single-value refusal to every option."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: _OptionValue,
        option_string: str | None = None,
    ) -> None:
        if self.nargs not in (None, "?"):
            existing = vars(namespace).get(self.dest)
            added = list(values) if isinstance(values, list) else [values]
            items = [*existing, *added] if isinstance(existing, list) else added
            setattr(namespace, self.dest, items)
            return
        seen: dict[str, tuple[str | None, _OptionValue]] = vars(namespace).setdefault(
            _OPTION_SEEN, {}
        )
        if self.dest in seen:
            earlier_option, earlier_value = seen[self.dest]
            parser.error(
                f"{option_string}: expected one value, got {values!r} "
                f"after {earlier_option} {earlier_value!r}"
            )
        seen[self.dest] = (option_string, values)
        setattr(namespace, self.dest, values)


class _OptionParser(argparse.ArgumentParser):
    """An argument parser whose repeated options follow one rule and whose errors are UsageError."""

    def error(self, message: str) -> Never:
        raise UsageError(f"{self.prog}: {message}")

    def register(
        self,
        registry_name: str,
        value: str | None,
        object: type[argparse.Action] | Callable[[str], str],
    ) -> None:
        registered = (
            _OptionAction if registry_name == "action" and value in (None, "store") else object
        )
        super().register(registry_name, value, registered)


def _build_parser() -> argparse.ArgumentParser:
    parser = _OptionParser(
        prog="qg.py",
        description="Policy checks, inventory, hygiene and pinned tools.",
    )
    parser.add_argument(
        "--repo",
        metavar="DIR",
        help=INTERFACE["--repo"].question,
    )
    parser.add_argument("--tools-dir", metavar="DIR", help=INTERFACE["--tools-dir"].question)
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=_OptionParser
    )

    tools = commands.add_parser(_TOOLS_COMMAND, help=INTERFACE["tools"].question)
    tool_commands = tools.add_subparsers(
        dest="tools_command", required=True, parser_class=_OptionParser
    )
    fetch = tool_commands.add_parser("fetch", help=INTERFACE["tools fetch"].question)
    fetch.add_argument("--lock", metavar="FILE", help=INTERFACE["--lock"].question)
    fetch.add_argument(
        "--check",
        action="store_true",
        help=INTERFACE["--check"].question,
    )
    path = tool_commands.add_parser("path", help=INTERFACE["tools path"].question)
    path.add_argument("name", metavar="NAME", help=INTERFACE["tools path NAME"].question)
    check = commands.add_parser(_CHECK_COMMAND, help=INTERFACE["check"].question)
    check.add_argument(
        "--cpu-unit", choices=runner.Workers.UNITS, default=runner.Workers.LOGICAL,
        help=INTERFACE["--cpu-unit"].question,
    )
    check.add_argument("--full", action="store_true", help=INTERFACE["--full"].question)
    check.add_argument(
        "--preflight", action="store_true",
        help=INTERFACE["--preflight"].question,
    )
    check.add_argument("--diff-base", metavar="REV", help=INTERFACE["--diff-base"].question)
    check.add_argument(
        "--map", dest="map_path", metavar="PATH", help=INTERFACE["--map"].question,
    )
    check.add_argument("--progress", action="store_true", help=INTERFACE["--progress"].question)
    check.add_argument(
        "--json",
        action="store_true",
        help=INTERFACE["--json"].question,
    )
    check.add_argument(
        "--only",
        metavar="CHECK",
        nargs="+",
        help=INTERFACE["--only"].question,
    )
    mutate = commands.add_parser(_MUTATE_COMMAND, help=INTERFACE["mutate"].question)
    mutate.add_argument("paths", nargs="*", metavar="PATH", help=INTERFACE["mutate PATH"].question)
    mutate.add_argument(
        "--budget-seconds",
        dest="budget_seconds", type=float, default=MutationOptions.DEFAULT_SECONDS, metavar="SECONDS",
        help=INTERFACE["--budget-seconds"].question,
    )
    mutate.add_argument("--json", action="store_true", help=INTERFACE["--json"].question)
    mutate.add_argument(
        "--cpu-unit", choices=runner.Workers.UNITS, default=runner.Workers.LOGICAL,
        help=INTERFACE["--cpu-unit"].question,
    )
    survey = commands.add_parser(_SURVEY_COMMAND, help=INTERFACE["survey"].question)
    survey.add_argument(
        "--map", dest="map_path", metavar="PATH", required=True, help=INTERFACE["--map"].question,
    )
    survey.add_argument("--progress", action="store_true", help=INTERFACE["--progress"].question)
    catalog = commands.add_parser(
        _CATALOG_COMMAND, help=INTERFACE["catalog"].question
    )
    catalog.add_argument(
        "--fixtures", metavar="DIR", help=INTERFACE["--fixtures"].question,
    )
    catalog.add_argument(
        "--complete", action="store_true", help=INTERFACE["--complete"].question,
    )
    catalog.add_argument("--gate", metavar="DIR", help=INTERFACE["--gate"].question)
    commands.add_parser(
        _STANDARD_COMMAND, help=INTERFACE["standard"].question
    )
    return parser


@dataclass
class _Options:
    repo: str | None = None
    tools_dir: str | None = None
    command: str = ""
    tools_command: str = ""
    lock: str | None = None
    check: bool = False
    name: str = ""
    paths: list[str] | None = None
    budget_seconds: float | None = None
    full: bool = False
    preflight: bool = False
    cpu_unit: str = runner.Workers.LOGICAL
    diff_base: str | None = None
    map_path: str | None = None
    progress: bool = False
    json: bool = False
    only: list[str] | None = None
    fixtures: str | None = None
    complete: bool = False
    gate: str | None = None

    def check_scope(self) -> CheckScope | None:
        if self.command != _CHECK_COMMAND:
            return None
        return CheckScope.requested(
            full=self.full, only=self.only, preflight=self.preflight,
        )


@dataclass
class _Invocation:
    scope: CheckScope | None = None
    policy: ConfigDocument | None = None
    commands: Measurement = field(
        default_factory=lambda: measurement_payload(runner.Scratch.command_report()),
    )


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
        document = {**document, **scope.report(), "commands": invocation.commands}
    print(
        json.dumps(
            document,
            indent=2,
            allow_nan=False,
        ),
        file=sys.stdout,
        flush=True,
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


def _run_mutate(
    root: Path, config: Config, _tools: RunTools, args: _Options, _invocation: _Invocation,
) -> int:
    requested = list(args.paths or ())
    seconds = args.budget_seconds if args.budget_seconds is not None else MutationOptions.DEFAULT_SECONDS
    options = MutationOptions(seconds=seconds, paths=requested, json_output=args.json)
    return options.execute(root, config, language_drivers())


_IDENTIFIED_COMMANDS = {
    _CHECK_COMMAND: _run_check,
    _MUTATE_COMMAND: _run_mutate,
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
    if args.full and args.only is not None:
        raise UsageError("qg.py: --full: cannot be combined with --only")


def _report_cli_error(
    error: GateError, args: _Options, raw: list[str], invocation: _Invocation,
) -> int:
    if not isinstance(error, UsageError) and args.command not in (
        _CHECK_COMMAND, _SURVEY_COMMAND, _MUTATE_COMMAND,
    ):
        raise error
    if "--json" in raw and not isinstance(error, runner.Scratch.CleanupError):
        _print_error_document(str(error), args, invocation)
    notes: tuple[str, ...] = tuple(vars(error).get("__notes__", ()))
    print(error, *notes, sep="\n", file=sys.stderr)
    return error.exit_code


def _resolve_check_scope(root: Path, args: _Options, invocation: _Invocation) -> None:
    if invocation.scope is not None:
        invocation.scope.resolve(root, args.diff_base)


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
                    try:
                        _requested_check_scope(args, invocation)
                        root = Repository.resolve(args.repo).root
                        _resolve_check_scope(root, args, invocation)
                        invocation.policy = candidate_policy(root)
                        config = load_config(root, invocation.policy)
                        with RunTools.pinned(default_lock_path()) as tools:
                            return _IDENTIFIED_COMMANDS[args.command](root, config, tools, args, invocation)
                    except GateError:
                        invocation.commands = measurement_payload(runner.Scratch.command_report())
                        raise
    except GateError as error:
        return _report_cli_error(error, args, raw, invocation)


def _configure_process(args: _Options, *, set_pool: bool) -> None:
    if args.command in (_CHECK_COMMAND, _MUTATE_COMMAND):
        runner.Workers.set_unit(args.cpu_unit)
    if set_pool:
        print(runner.Workers.set_pool(), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Run a gate command, sizing the check pool at CLI startup."""
    raw = list(sys.argv[1:] if argv is None else argv)
    args = _Options()
    try:
        if "\x00" in "".join(raw):
            raise UsageError(
                "qg.py: command line: expected an argument without NUL, "
                "got embedded NUL"
            )
        args, error = _read_options(raw)
        if error is not None:
            raise error
        _configure_process(args, set_pool=argv is None)
    except UsageError as error:
        return _report_cli_error(error, args, raw, _Invocation())
    return _main(raw, args)
