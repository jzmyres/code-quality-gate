"""Load and combine data from the pinned coverage wheel.

The core is standard library only. These helpers serve the Python adapters
and measurement of the gate's own processes; loading the pinned wheel imports
from the tools cache's coverage install and leaves sys.path as it was.
"""
from __future__ import annotations

import configparser
import errno
import os
import stat
import sys
from enum import StrEnum
from importlib import import_module
from pathlib import Path
from types import ModuleType

from .json_input import JsonObject, load_json
from .policy import GateError, UnsupportedError, UsageError
from .runner import type_name
from .tools import installed_tool


COVERAGE_CONFIG_NAME = "coverage.ini"
REGISTRY_NAME = "registry"
PRAGMA_NO_COVER = r"#[ \t]*pragma:[ \t]*no cover"
COVERAGE_TOOLS = ("coverage_cp312", "coverage_cp313")


class CoverageMode(StrEnum):
    """What the gate's coverage measures behind CRAP: statements only, or statements and branches."""

    LINE = "line"
    BRANCH = "branch"


_COVERAGE_CORES = {
    CoverageMode.LINE: "sysmon",
    CoverageMode.BRANCH: "ctrace",
}


def coverage_tool_name(version: tuple[int, ...] = sys.version_info[:2]) -> str:
    """The pinned coverage tool built for the interpreter VERSION, or UnsupportedError."""
    name = f"coverage_cp{version[0]}{version[1]}"
    if name not in COVERAGE_TOOLS:
        raise UnsupportedError(
            f"coverage: no pinned coverage tool for Python {version[0]}.{version[1]}; "
            f"expected one of {', '.join(COVERAGE_TOOLS)}, got {name}"
        )
    return name


def coverage_config_text(root: Path, mode: CoverageMode) -> str:
    """The one gate-owned coverage configuration for collection and analysis.

    Coverage splits at commas and line feeds, substitutes variables and
    strips whitespace. Analysis also recognizes every str.splitlines()
    separator.
    """
    source = str(root)
    for index, character in enumerate(source):
        if character in ",$\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029" or (
            character.isspace() and index in (0, len(source) - 1)
        ):
            raise UsageError(
                f"repository root {source!r} contains character {character!r}; "
                "coverage's 'source' setting cannot represent it unchanged"
            )
    return (
        "[run]\n"
        f"core = {_COVERAGE_CORES[mode]}\n"
        f"branch = {mode is CoverageMode.BRANCH}\n"
        "sigterm = true\n"
        f"source =\n    {source}\n"
        "[report]\n"
        f"exclude_lines = {PRAGMA_NO_COVER}\n"
    )


def _analysis_list(value: str) -> list[str]:
    """Read a list setting exactly as the analysis configuration does."""
    return [line.strip() for line in value.splitlines() if line.strip()]


def _settings_parser(settings: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(settings)
    return parser


def coverage_mode(settings: str) -> CoverageMode:
    """The coverage mode that the gate-owned SETTINGS measure."""
    branch = _settings_parser(settings).getboolean("run", "branch")
    return CoverageMode.BRANCH if branch else CoverageMode.LINE


def coverage_config_data(settings: str, data_file: Path) -> str:
    """The canonical configuration as coverage's in-memory `:data:` value."""
    parser = _settings_parser(settings)
    install = import_coverage()
    config = install.config.CoverageConfig()
    config.set_option("run:core", _COVERAGE_CORES[coverage_mode(settings)])
    config.set_option("run:branch", parser.getboolean("run", "branch"))
    config.set_option("run:sigterm", parser.getboolean("run", "sigterm"))
    config.set_option(
        "run:source",
        _analysis_list(parser.get("run", "source")),
    )
    config.set_option("run:data_file", str(data_file))
    config.set_option(
        "report:exclude_lines",
        _analysis_list(parser.get("report", "exclude_lines")),
    )
    config.set_option("report:partial_branches", [])
    config.post_process()
    serialized: str = config.serialize()
    return ":data:" + serialized


def coverage_config_path(data_dir: Path) -> Path:
    """Locate the gate-owned coverage configuration within a run's data directory."""
    return data_dir / COVERAGE_CONFIG_NAME


def _coverage_file_kind(mode: int) -> str:
    links_and_directories = {stat.S_IFLNK: "symlink", stat.S_IFDIR: "directory"}
    return type_name(mode) or links_and_directories.get(stat.S_IFMT(mode), "non-regular file")


def _open_coverage_config(path: Path) -> int:
    try:
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise GateError("expected a regular file, got symlink") from error
        try:
            mode = path.lstat().st_mode
        except OSError:
            raise error from None
        if not stat.S_ISREG(mode):
            raise GateError(f"expected a regular file, got {_coverage_file_kind(mode)}") from error
        raise


def coverage_config_problem(data_dir: Path, settings: str) -> str | None:
    """Identify missing or altered coverage settings before their data is consumed."""
    path = coverage_config_path(data_dir)
    try:
        descriptor = _open_coverage_config(path)
        try:
            mode = os.fstat(descriptor).st_mode
            if not stat.S_ISREG(mode):
                raise GateError(f"expected a regular file, got {_coverage_file_kind(mode)}")
            with os.fdopen(descriptor, "r", encoding="utf-8", closefd=False) as stream:
                actual = stream.read()
        finally:
            os.close(descriptor)
    except GateError as error:
        return f"coverage configuration {path}: {error}"
    except (OSError, UnicodeDecodeError) as error:
        return f"coverage configuration {path} cannot be read: {error}"
    if actual != settings:
        return (
            f"coverage configuration {path} differs from the "
            "gate-owned configuration after the test run"
        )
    return None


def write_coverage_config(data_dir: Path, root: Path, mode: CoverageMode) -> Path:
    """Write the gate-owned settings for coverage MODE and return their path."""
    path = coverage_config_path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        path.write_text(coverage_config_text(root, mode), encoding="utf-8")
    except OSError as error:
        raise GateError(
            f"cannot write coverage configuration at {path}: {error}"
        ) from error
    return path


def _coverage_installation() -> Path:
    """The pinned coverage install directory, or UnsupportedError naming fetch."""
    _, directory = installed_tool(coverage_tool_name())
    return directory


def import_coverage() -> ModuleType:
    """Import the pinned coverage module from its install, leaving sys.path as it was."""
    installation = _coverage_installation()
    location = str(installation)
    sys.dont_write_bytecode = True
    added = location not in sys.path
    if added:
        sys.path.insert(0, location)
    try:
        coverage = import_module("coverage")
    except ImportError as error:
        raise UnsupportedError(
            f"coverage at {installation} cannot be imported: {error}; "
            "run 'python3 -I qg.py tools fetch'"
        ) from error
    finally:
        if added:
            sys.path.remove(location)

    return coverage


def registry_dir(data_dir: Path) -> Path:
    """The directory where coverage invocations register themselves."""
    return data_dir / REGISTRY_NAME


def _registry_dataset(path: Path, fields: JsonObject) -> str:
    dataset = fields.get("dataset")
    if dataset is None:
        raise UnsupportedError(
            f"coverage registry record {path} has no usable dataset"
        )
    if not isinstance(dataset, str) or not dataset or Path(dataset).name != dataset:
        raise UnsupportedError(
            f"coverage registry record {path} names an unsafe dataset "
            f"{dataset!r}"
        )
    return dataset


def _registered_datasets(data_dir: Path) -> list[tuple[str, str, Path]]:
    """Every dataset a registered invocation will write."""
    directory = registry_dir(data_dir)
    records = sorted(directory.glob("*.json"))
    if not records:
        raise UnsupportedError(
            f"no coverage invocation registered in {directory}"
        )
    datasets: list[tuple[str, str, Path]] = []
    for record in records:
        try:
            document = load_json(record.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise UnsupportedError(
                f"coverage registry record {record} is unreadable: {error}"
            ) from error
        fields = document if isinstance(document, dict) else {}
        dataset = _registry_dataset(record, fields)
        datasets.append((record.stem, str(fields.get("program", "")), data_dir / dataset))
    return datasets


def _check_combinable_datasets(data_dir: Path, combined_file: Path) -> None:
    coverage = import_coverage()
    for path in sorted(data_dir.glob(f"{combined_file.name}.*")):
        try:
            coverage.CoverageData(str(path)).read()
        except coverage.CoverageException as error:
            raise GateError(
                f"coverage dataset {path} is unreadable: {error}"
            ) from error


def write_unexecuted_coverage(combined_file: Path, settings: str, files: list[str]) -> None:
    """Write the dataset of a run that executed no line of the absolute paths FILES."""
    coverage = import_coverage()
    try:
        combined_file.parent.mkdir(parents=True, exist_ok=True)
        dataset = coverage.CoverageData(str(combined_file))
        record = dataset.add_arcs if coverage_mode(settings) is CoverageMode.BRANCH else dataset.add_lines
        record({})
        dataset.touch_files(files)
        dataset.close()
    except (coverage.CoverageException, OSError) as error:
        raise GateError(f"cannot write coverage data at {combined_file}: {error}") from error


def combine_coverage(
    data_dir: Path,
    combined_file: Path,
    settings: str,
) -> None:
    """Combine every registered dataset under DATA_DIR into COMBINED_FILE."""
    coverage = import_coverage()
    datasets = _registered_datasets(data_dir)
    for invocation, program, path in datasets:
        if not path.is_file():
            raise UnsupportedError(
                f"coverage invocation {invocation} ({program}) dataset "
                f"{path} is missing"
            )
        try:
            coverage.CoverageData(str(path)).read()
        except coverage.CoverageException as error:
            raise UnsupportedError(
                f"coverage invocation {invocation} ({program}) dataset "
                f"{path} is corrupt: {error}"
            ) from error
    _check_combinable_datasets(data_dir, combined_file)
    combined_file.parent.mkdir(parents=True, exist_ok=True)
    cover = coverage.Coverage(
        config_file=coverage_config_data(settings, combined_file)
    )
    try:
        cover.combine(data_paths=[str(data_dir)], strict=True)
        cover.save()
    except (coverage.CoverageException, OSError) as error:
        raise GateError(
            f"cannot combine coverage data from {data_dir}: {error}"
        ) from error
