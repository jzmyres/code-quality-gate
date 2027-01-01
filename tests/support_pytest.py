"""Disposable pytest virtual environment backed by the pinned tool lock."""
from __future__ import annotations

import contextlib
import sys
import sysconfig
import venv
from collections.abc import Sequence
from functools import cache
from importlib import import_module
from pathlib import Path
from types import ModuleType
from unittest import mock

from support_python_tests import tests_config

from quality_gate import suite_probe, test_results
from quality_gate.runner import RunLimits, RunResult
from quality_gate.tools import installed_tool

__all__ = ()

PYTEST_RUN = '["{python}", "-m", "pytest", "-q", "tests"]'

PYTEST_TOOL_NAMES = (
    "pytest",
    "iniconfig",
    "packaging",
    "pluggy",
    "pygments",
    "pytest_xdist",
    "execnet",
)


def pinned_pytest_directories() -> tuple[Path, ...]:
    """Resolve and verify the pinned pytest tool directories from tools.lock.toml."""
    return tuple(installed_tool(name)[1] for name in PYTEST_TOOL_NAMES)


@cache
def _pytest_modules() -> dict[str, ModuleType]:
    """Load pytest once: loading it again under coverage crashes Python 3.12."""
    before = frozenset(sys.modules)
    import_module("pytest")
    return {name: sys.modules[name] for name in sys.modules.keys() - before}


def pytest_probes_in_process() -> contextlib.AbstractContextManager[mock.MagicMock]:
    """Run each pytest suite probe with the pinned pytest in this process, where coverage sees it."""
    directories = [str(directory) for directory in pinned_pytest_directories()]
    script = str(Path(suite_probe.__file__))

    def run(command: Sequence[str], *, cwd: Path, env: dict[str, str], limits: RunLimits) -> RunResult:
        arguments = [*command[command.index(script) + 1:]]
        with (contextlib.chdir(cwd), mock.patch.object(sys, "path", [*directories, *sys.path]),
              mock.patch.dict(sys.modules)):
            if "pytest" not in sys.modules:
                sys.modules.update(_pytest_modules())
            suite_probe._probe_main(arguments)
        return RunResult(tuple(command), "completed", 0)

    return mock.patch.object(test_results, "run", side_effect=run)


def create_pytest_venv(destination: Path) -> Path:
    """Create a pip-free virtual environment whose single .pth lists the pinned pytest wheels."""
    directories = pinned_pytest_directories()
    builder = venv.EnvBuilder(with_pip=False, symlinks=True)
    context = builder.ensure_directories(destination)
    builder.create(destination)
    purelib = Path(
        sysconfig.get_path(
            "purelib", scheme="venv", vars={"base": str(destination), "platbase": str(destination)},
        )
    )
    pth_file = purelib / "qg_pinned_pytest.pth"
    pth_file.write_text(
        "\n".join(str(directory) for directory in directories) + "\n",
        encoding="utf-8",
    )
    return Path(context.env_exe)


def pytest_config(*, run: str) -> str:
    """Build a minimal quality-gate.toml configured for a pytest suite."""
    return tests_config(run=run)
