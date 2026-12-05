#!/usr/bin/env python3
"""Start a Python program under the pinned coverage wheel.

Invoked by the python_tests adapter as:

    python -I covrun.py DATA_DIR SOURCE_ROOT COVERAGE_DIR VERSION PAYLOAD_SHA256
        CONFIG_FILE REGISTRY_DIR ARGS...

DATA_DIR receives one coverage dataset per invocation; SOURCE_ROOT is the
measured repository root; COVERAGE_DIR is the install directory of the pinned
coverage wheel, which must match VERSION and PAYLOAD_SHA256 from the effective
tool lock; CONFIG_FILE is the gate-owned coverage configuration; and
REGISTRY_DIR receives the invocation records.  ARGS is a script or
'-m MODULE' plus its arguments.  The adapter creates the configuration once
and every child consumes it.

This runner imports nothing from quality_gate: importing the gate would leave
its package in the measured program's sys.modules and shadow the program's own
package of the same name.  The payload verifier is loaded from its file by path
for the same reason.
"""
from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
import sys
import uuid
from collections.abc import Callable, Iterable
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import Protocol

sys.dont_write_bytecode = True

_NOTHING_RUNS = (
    "nothing from this install runs; run 'python3 -I qg.py tools fetch'"
)


def _fail(message: str) -> int:
    print(f"covrun: {message}", file=sys.stderr)
    return 2


def _usage() -> int:
    return _fail(
        "expected DATA_DIR SOURCE_ROOT COVERAGE_DIR VERSION PAYLOAD_SHA256 "
        "CONFIG_FILE REGISTRY_DIR and a Python command, for example: "
        "covrun.py DIR ROOT COVERAGE VERSION PAYLOAD CONFIG REGISTRY "
        "-m unittest discover -s tests"
    )


def _payload_verifier() -> ModuleType:
    path = Path(__file__).with_name("payload.py")
    spec = importlib.util.spec_from_file_location("_qg_payload_digest", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load the payload verifier at {path}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except OSError as error:
        raise ValueError(
            f"cannot load the payload verifier at {path}: {error}"
        ) from error
    return module


def _verify_coverage(
    coverage_dir: Path, version: str, payload_sha256: str
) -> None:
    verifier = _payload_verifier()
    digest: Callable[[Path], str] = verifier.payload_digest
    try:
        actual = digest(coverage_dir)
    except OSError as error:
        raise ValueError(
            f"coverage {version}: payload tree at {coverage_dir} is invalid: "
            f"{error}; expected {payload_sha256}, got invalid; "
            f"{_NOTHING_RUNS}"
        ) from error
    if actual != payload_sha256:
        raise ValueError(
            f"coverage {version}: payload digest mismatch at {coverage_dir}: "
            f"expected {payload_sha256}, got {actual}; {_NOTHING_RUNS}"
        )


def _remove_overrides() -> None:
    for name in list(os.environ):
        if name.startswith("COVERAGE_") and name != "COVERAGE_CORE":
            del os.environ[name]


def _program(command: list[str]) -> str:
    if command[0] == "-m":
        return " ".join(command[:2])
    return command[0]


def _register(record: Path, fields: dict[str, str]) -> None:
    record.parent.mkdir(parents=True, exist_ok=True)
    temporary = record.with_suffix(".tmp")
    temporary.write_text(json.dumps(fields), encoding="utf-8")
    temporary.replace(record)


class _Coverage(Protocol):
    start: Callable[[], None]

    def sys_info(self) -> Iterable[tuple[str, str]]:
        ...


type _RegisterTracer = Callable[[str], None]
type _CoverageCommand = Callable[[list[str], _RegisterTracer], int | str | None]


def _coverage_command(coverage_dir: Path) -> tuple[_CoverageCommand, None] | tuple[None, str]:
    try:
        module = import_module("coverage.cmdline")
        main = vars(module).get("main")
        if not callable(main):
            raise ImportError("coverage.cmdline.main is unavailable")
    except ImportError as error:
        return None, (
            f"cannot import coverage from {coverage_dir}: {error}; "
            "run 'python3 -I qg.py tools fetch'"
        )

    def execute(arguments: list[str], register: _RegisterTracer) -> int | str | None:
        """Preserve CLI error handling and record the core before the program can exit.

        Depends on pinned coverage.cmdline exposing its Coverage factory attribute;
        guarded by test_coverage_cores_match_the_pinned_tracer_in_both_modes.
        """
        namespace = vars(module)
        factory: Callable[..., _Coverage] = namespace["Coverage"]

        def coverage_instance(**options: str | bool | list[str] | None) -> _Coverage:
            instance = factory(**options)
            start = instance.start

            def start_and_register() -> None:
                start()
                register(dict(instance.sys_info())["core"])

            instance.start = start_and_register
            return instance

        namespace["Coverage"] = coverage_instance
        try:
            status: int | str | None = main(arguments)
            return status
        finally:
            namespace["Coverage"] = factory

    return execute, None


@dataclass(frozen=True, kw_only=True)
class _DatasetPaths:
    data_dir: Path
    source_root: Path
    config_file: Path
    registry: Path
    coverage_dir: Path


def _run_dataset(
    coverage_command: _CoverageCommand,
    command: list[str],
    *,
    paths: _DatasetPaths,
) -> int | str | None:
    dataset = f".coverage.{uuid.uuid4().hex}"
    fields = {
        "dataset": dataset,
        "program": _program(command),
        "coverage_package": str(paths.coverage_dir / "coverage" / "__init__.py"),
        "interpreter": f"{sys.executable} (Python {sys.version.split()[0]})",
    }
    registration = paths.registry / f"{uuid.uuid4().hex}.json"
    _register(registration, fields)
    data_file = paths.data_dir / dataset
    def register_tracer(core: str) -> None:
        fields["core"] = core
        _register(registration, fields)

    return coverage_command(
        [
            "run",
            f"--data-file={data_file}",
            f"--source={paths.source_root}",
            f"--rcfile={paths.config_file}",
            *command,
        ],
        register_tracer,
    )


def _prepared(
    argv: list[str],
) -> tuple[Path, Path, Path, Path, Path, list[str]]:
    data_dir = Path(argv[1])
    source_root = Path(argv[2])
    coverage_dir = Path(argv[3])
    version = argv[4]
    payload_sha256 = argv[5]
    config_file = Path(argv[6])
    registry = Path(argv[7])
    command = argv[8:]
    if not coverage_dir.is_dir():
        raise ValueError(
            f"coverage is not installed at {coverage_dir}; "
            "run 'python3 -I qg.py tools fetch'"
        )
    _verify_coverage(coverage_dir, version, payload_sha256)
    if not config_file.is_file():
        raise ValueError(
            f"coverage configuration is missing at {config_file}; "
            "the python_tests adapter creates it"
        )
    return data_dir, source_root, coverage_dir, config_file, registry, command


def _run(argv: list[str]) -> int | str | None:
    """Run coverage with the gate-owned metric settings."""
    if len(argv) < 9:
        return _usage()
    _remove_overrides()
    try:
        (
            data_dir,
            source_root,
            coverage_dir,
            config_file,
            registry,
            command,
        ) = _prepared(argv)
    except ValueError as error:
        return _fail(str(error))

    sys.path.insert(0, str(coverage_dir))
    os.environ["COVERAGE_CORE"] = "sysmon"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

    entry = _coverage_command(coverage_dir)
    if entry[0] is None:
        return _fail(entry[1])
    coverage_command, _ = entry
    return _run_dataset(
        coverage_command,
        command,
        paths=_DatasetPaths(
            data_dir=data_dir, source_root=source_root, config_file=config_file,
            registry=registry, coverage_dir=coverage_dir,
        ),
    )


if __name__ == "__main__":
    sys.exit(_run(sys.argv))
