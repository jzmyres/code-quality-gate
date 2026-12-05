"""Disposable pytest virtual environment backed by the pinned tool lock."""
from __future__ import annotations

import sysconfig
import venv
from pathlib import Path

from support_python_tests import tests_config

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
    base = tests_config(run=run, tests_pattern=r"(\d+) passed")
    extra = "\n".join(
        [
            "",
            "[classes.python]",
            "code = true",
            'description = "Python source"',
            'checks = ["tests"]',
            "",
            "[[rule]]",
            'pattern = "a.py"',
            'class = "python"',
            'reason = "fixture source"',
        ]
    )
    return base + extra + "\n"
