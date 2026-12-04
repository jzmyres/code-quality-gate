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
import shlex
import sys
import uuid
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from types import FrameType, ModuleType
from typing import Protocol, TypedDict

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


def _register(registry: Path, dataset: str, program: str) -> None:
    registry.mkdir(parents=True, exist_ok=True)
    invocation = uuid.uuid4().hex
    temporary = registry / f"{invocation}.tmp"
    temporary.write_text(
        json.dumps({"dataset": dataset, "program": program}),
        encoding="utf-8",
    )
    temporary.replace(registry / f"{invocation}.json")


_CoverageMain = Callable[[list[str]], int | None]


def _coverage_main(coverage_dir: Path) -> tuple[_CoverageMain, None] | tuple[None, str]:
    sys.dont_write_bytecode = True
    try:
        module = import_module("coverage.cmdline")
        coverage_main = vars(module).get("main")
        if not callable(coverage_main):
            raise ImportError("coverage.cmdline.main is unavailable")
    except ImportError as error:
        return None, (
            f"cannot import coverage from {coverage_dir}: {error}; "
            "run 'python3 -I qg.py tools fetch'"
        )
    entry: _CoverageMain = coverage_main
    return entry, None


@dataclass(frozen=True, kw_only=True)
class _DatasetPaths:
    data_dir: Path
    source_root: Path
    config_file: Path
    registry: Path


def _dataset(paths: _DatasetPaths, program: str) -> Path:
    name = f".coverage.{uuid.uuid4().hex}"
    _register(paths.registry, name, program)
    return paths.data_dir / name


def _pytest_environment(data_dir: Path, source_root: Path) -> None:
    sys.path[1:1] = [str(data_dir), str(source_root)]
    options = os.environ.get("PYTEST_ADDOPTS", "")
    temporary = shlex.quote(str(data_dir / "pytest-tmp"))
    os.environ["PYTEST_ADDOPTS"] = (
        f"-p no:cov -p no:cacheprovider -p qg_pytest_coverage --basetemp {temporary} {options}"
    )
    (data_dir / "pytest-controller.json").write_text(
        json.dumps({"pid": os.getpid()}), encoding="utf-8",
    )


def _parent_pid(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    tail = stat.rsplit(")", 1)[-1].split()
    if len(tail) < 2 or not tail[1].isdigit():
        return None
    parent = int(tail[1])
    return parent if parent > 1 else None


def _active_context(data_dir: Path) -> str | None:
    pid: int | None = os.getppid()
    visited: set[int] = set()
    while pid is not None and pid > 1 and pid not in visited:
        visited.add(pid)
        try:
            context = (data_dir / f"context-{pid}.txt").read_text(encoding="utf-8")
        except OSError:
            pid = _parent_pid(pid)
            continue
        return context or None
    return None


def _driver_index(prefix: list[str]) -> int:
    index = 1
    while index < len(prefix):
        if prefix[index] == "-I":
            index += 1
        elif prefix[index] == "-X":
            index += 2
        else:
            return index
    raise ValueError("coverage prefix is missing the coverage driver path")


class _WorkerCoverage(Protocol):
    start: Callable[[], None]


def _start_worker(prefix: list[str]) -> _WorkerCoverage:
    """Start registered worker coverage before pytest loads initial conftests."""
    driver_index = _driver_index(prefix)
    data_dir, root, wheel, config, registry, command = _prepared([*prefix[driver_index:], "worker"])
    if command != ["--branch", "worker"]:
        raise ValueError("pytest worker requires the gate's branch coverage prefix")
    sys.path.insert(0, str(wheel))
    coverage = import_module("coverage")
    module_path = coverage.__file__
    if module_path is None or not Path(module_path).resolve().is_relative_to(wheel):
        raise ValueError("pytest worker imported coverage outside the pinned wheel")
    paths = _DatasetPaths(data_dir=data_dir, source_root=root, config_file=config, registry=registry)
    file = _dataset(paths, "pytest xdist worker")
    cover: _WorkerCoverage = coverage.Coverage(
        config_file=str(config), data_file=str(file), source=[str(root)],
    )
    cover.start()
    return cover


def _run_dataset(
    coverage_main: _CoverageMain,
    command: list[str],
    *,
    paths: _DatasetPaths,
) -> int | None:
    data_file = _dataset(paths, _program(command))
    context = _active_context(paths.data_dir)
    context_options = [f"--context={context}"] if context else []
    argv = [
        "run",
        f"--data-file={data_file}",
        f"--source={paths.source_root}",
        f"--rcfile={paths.config_file}",
        *context_options,
        *command,
    ]
    if context:
        return _run_with_reads(
            coverage_main, argv, dataset=data_file, context=context, root=paths.source_root,
        )
    return coverage_main(argv)


class _AuditReport(TypedDict):
    reads: dict[str, list[str]]
    subprocesses: list[str]


def _xdist_startup(*, controller: bool) -> bool:
    # The controller launches execnet. The worker reports its platform before collection.
    origin, owner, operation = (
        ("execnet.gateway_io", "xdist.workermanage", "setup_node") if controller
        else ("platform", "__channelexec__", "getinfodict")
    )
    frame: FrameType | None = sys._getframe(1)
    seen_origin = False
    while frame is not None:
        module = frame.f_globals.get("__name__")
        if module == owner and frame.f_code.co_name == operation:
            return seen_origin
        seen_origin = seen_origin or module == origin
        frame = frame.f_back
    return False


class _ReadAudit:
    """Accumulate paths by the active context without inspecting file contents."""

    def __init__(self, root: Path, *, controller: bool = False) -> None:
        self.root = root
        self.controller = controller
        self.context = ""
        self.reads: dict[str, set[str]] = {}
        self.subprocesses: set[str] = set()

    def install(self) -> None:
        """Install the audit hook in this interpreter."""
        sys.addaudithook(self.observe)

    def _read(self, path: object, flags: object) -> None:
        if not isinstance(path, (str, bytes)) or not isinstance(flags, int):
            return
        if flags & os.O_ACCMODE == os.O_WRONLY:
            return
        absolute = Path(os.path.abspath(os.fsdecode(path)))
        if absolute.is_relative_to(self.root):
            relative = absolute.relative_to(self.root).as_posix()
            if not self.context and absolute.suffix == ".py":
                frame: FrameType | None = sys._getframe(2)
                wrappers = {"pathlib", "pathlib._local", "io"}
                while frame is not None and frame.f_globals.get("__name__") in wrappers:
                    frame = frame.f_back
                reader = frame.f_globals.get("__name__") if frame is not None else None
                if reader in {"_frozen_importlib_external", "importlib._bootstrap_external",
                              "_pytest.assertion.rewrite"}:
                    return
            self.reads.setdefault(self.context, set()).add(relative)

    def observe(self, event: str, args: tuple[object, ...]) -> None:
        """Record supported audit events during the current test phase."""
        if event == "open":
            self._read(args[0], args[2])
        elif event in {"subprocess.Popen", "os.system", "os.fork", "os.posix_spawn", "os.exec"}:
            if (
                event == "subprocess.Popen" and not self.context
                and _xdist_startup(controller=self.controller)
            ):
                return
            self.subprocesses.add(self.context)

    def document(self) -> _AuditReport:
        """Return a deterministic view of the collected observations."""
        return {
            "reads": {key: sorted(paths) for key, paths in self.reads.items()},
            "subprocesses": sorted(self.subprocesses),
        }


def _run_with_reads(
    coverage_main: _CoverageMain, argv: list[str], *, dataset: Path, context: str, root: Path,
) -> int | None:
    audit = _ReadAudit(root)
    audit.context = context
    audit.install()
    try:
        return coverage_main(argv)
    finally:
        report = dataset.with_name(dataset.name + ".reads.json")
        report.write_text(json.dumps(audit.document(), sort_keys=True), encoding="utf-8")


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


def _run(argv: list[str]) -> int | None:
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
    if command[:1] == ["--branch"]:
        os.environ["COVERAGE_CORE"] = "pytrace"
        command = command[1:]
        if command[:1] == ["--pytest"]:
            _pytest_environment(data_dir, source_root)
            command = command[1:]
    else:
        os.environ["COVERAGE_CORE"] = "sysmon"
    if not command:
        return _usage()
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

    entry = _coverage_main(coverage_dir)
    if entry[0] is None:
        return _fail(entry[1])
    coverage_main, _ = entry
    return _run_dataset(
        coverage_main,
        command,
        paths=_DatasetPaths(
            data_dir=data_dir, source_root=source_root, config_file=config_file, registry=registry
        ),
    )


if __name__ == "__main__":
    sys.exit(_run(sys.argv))
