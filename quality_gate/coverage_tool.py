"""Load and combine data from the pinned coverage wheel.

The core is standard library only. These helpers serve the Python adapters
and measurement of the gate's own processes; loading the pinned wheel puts
the tools cache's coverage install on sys.path first.
"""
from __future__ import annotations

import configparser
import errno
import json
import os
import stat
import sys
import uuid
from collections.abc import Collection
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from types import ModuleType

from .json_input import JsonObject, load_json
from .policy import GateError, UnsupportedError, UsageError
from .tools import installed_tool


COVERAGE_CONFIG_NAME = "coverage.ini"
REGISTRY_NAME = "registry"
PRAGMA_NO_COVER = r"#[ \t]*pragma:[ \t]*no cover"
_COVERAGE_FILE_KINDS = {
    "d": "directory",
    "p": "FIFO",
    "l": "symlink",
    "s": "socket",
    "c": "character device",
    "b": "block device",
}


def coverage_config_text(root: Path, *, branch: bool = False) -> str:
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
        f"branch = {branch}\n"
        "sigterm = true\n"
        f"source =\n    {source}\n"
        "[report]\n"
        f"exclude_lines = {PRAGMA_NO_COVER}\n"
    )


def _analysis_list(value: str) -> list[str]:
    """Read a list setting exactly as the analysis configuration does."""
    return [line.strip() for line in value.splitlines() if line.strip()]


def coverage_config_data(settings: str, data_file: Path) -> str:
    """The canonical configuration as coverage's in-memory `:data:` value."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(settings)
    install = import_coverage()
    config = install.config.CoverageConfig()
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
    config.post_process()
    serialized: str = config.serialize()
    return ":data:" + serialized


def coverage_config_path(data_dir: Path) -> Path:
    """Locate the gate-owned coverage configuration within a run's data directory."""
    return data_dir / COVERAGE_CONFIG_NAME


def _coverage_file_kind(mode: int) -> str:
    kind = _COVERAGE_FILE_KINDS.get(stat.filemode(mode)[0])
    if kind is not None:
        return kind
    return "non-regular file"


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


def _read_coverage_config(path: Path) -> str:
    descriptor = _open_coverage_config(path)
    try:
        mode = os.fstat(descriptor).st_mode
        if not stat.S_ISREG(mode):
            raise GateError(f"expected a regular file, got {_coverage_file_kind(mode)}")
        with os.fdopen(descriptor, "r", encoding="utf-8", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(descriptor)


def coverage_config_problem(data_dir: Path, settings: str) -> str | None:
    """Identify missing or altered coverage settings before their data is consumed."""
    path = coverage_config_path(data_dir)
    try:
        actual = _read_coverage_config(path)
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


def write_coverage_config(data_dir: Path, root: Path, *, branch: bool = False) -> Path:
    """Write the gate-owned settings and return their path."""
    path = coverage_config_path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        path.write_text(coverage_config_text(root, branch=branch), encoding="utf-8")
    except OSError as error:
        raise GateError(
            f"cannot write coverage configuration at {path}: {error}"
        ) from error
    return path


def _coverage_installation() -> Path:
    """The pinned coverage install directory, or UnsupportedError naming fetch."""
    _, directory = installed_tool("coverage")
    return directory


def import_coverage() -> ModuleType:
    """Import the pinned coverage module after putting its install on sys.path."""
    installation = _coverage_installation()
    location = str(installation)
    sys.dont_write_bytecode = True
    if location not in sys.path:
        sys.path.insert(0, location)
    try:
        coverage = import_module("coverage")
    except ImportError as error:
        raise UnsupportedError(
            f"coverage at {installation} cannot be imported: {error}; "
            "run 'python3 -I qg.py tools fetch'"
        ) from error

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


def _registry_text(path: Path, fields: JsonObject, key: str) -> str:
    value = fields.get(key)
    if not isinstance(value, str) or not value.strip():
        raise UnsupportedError(
            f"coverage registry record {path}: expected a non-empty {key}, got {value!r}"
        )
    return value


@dataclass(frozen=True)
class _Dataset:
    invocation: str
    program: str
    path: Path
    interpreter: str
    core: str
    coverage_package: str | None


def register_worker_coverage(
    data_dir: Path,
    *,
    dataset: str,
    worker: str,
    interpreter: str,
    core: str,
    coverage_package: str,
) -> None:
    """Publish a pytest-xdist worker's coverage record atomically in the run registry."""
    directory = registry_dir(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    record = directory / f"{dataset.lstrip('.')}.json"
    payload = json.dumps({
        "dataset": dataset,
        "program": f"pytest xdist worker {worker}",
        "interpreter": interpreter,
        "core": core,
        "coverage_package": coverage_package,
    })
    temporary = record.with_suffix(".tmp")
    temporary.write_text(payload, encoding="utf-8")
    temporary.replace(record)


def record_worker_refusal(data_dir: Path, message: str) -> None:
    """Persist a pytest worker or transport refusal so the structured check reason reports it."""
    directory = registry_dir(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    record = directory / f"refusal-{os.getpid()}-{uuid.uuid4().hex}.txt"
    temporary = record.with_suffix(".tmp")
    temporary.write_text(message, encoding="utf-8")
    temporary.replace(record)


def read_worker_refusals(data_dir: Path) -> list[str]:
    """Read deduplicated worker or transport refusal messages recorded during a pytest run."""
    directory = registry_dir(data_dir)
    if not directory.is_dir():
        return []
    messages: list[str] = []
    seen: set[str] = set()
    for record in sorted(directory.glob("refusal-*.txt")):
        text = record.read_text(encoding="utf-8").strip()
        if text and text not in seen:
            seen.add(text)
            messages.append(text)
    return messages


def _registry_records(data_dir: Path) -> list[tuple[Path, JsonObject]]:
    directory = registry_dir(data_dir)
    try:
        records = sorted(path for path in directory.iterdir() if path.suffix == ".json")
    except FileNotFoundError:
        records = []
    except OSError as error:
        raise UnsupportedError(f"coverage registry {directory} is unreadable: {error}") from error
    if not records:
        raise UnsupportedError(
            f"no coverage invocation registered in {directory}"
        )
    loaded: list[tuple[Path, JsonObject]] = []
    for record in records:
        try:
            document = load_json(record.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise UnsupportedError(
                f"coverage registry record {record} is unreadable: {error}"
            ) from error
        if not isinstance(document, dict):
            raise UnsupportedError(
                f"coverage registry record {record}: expected a JSON object, got {document!r}"
            )
        loaded.append((record, document))
    return loaded


def _registered_datasets(data_dir: Path) -> list[_Dataset]:
    """Every dataset a registered invocation will write."""
    datasets: list[_Dataset] = []
    for record, document in _registry_records(data_dir):
        dataset = _registry_dataset(record, document)
        package = (
            _registry_text(record, document, "coverage_package") if "coverage_package" in document else None
        )
        datasets.append(_Dataset(
            record.stem, _registry_text(record, document, "program"), data_dir / dataset,
            _registry_text(record, document, "interpreter"), _registry_text(record, document, "core"),
            package,
        ))
    return datasets


def registered_coverage_package(data_dir: Path) -> Path:
    """Read the pinned package location registered by the pytest controller."""
    packages = sorted({
        _registry_text(record, document, "coverage_package")
        for record, document in _registry_records(data_dir)
        if "coverage_package" in document
    })
    if len(packages) != 1:
        actual = ", ".join(repr(package) for package in packages) or "none"
        raise UnsupportedError(
            f"coverage registry {registry_dir(data_dir)}: expected one pytest coverage package, got {actual}"
        )
    return Path(packages[0])


def _dataset_cores(datasets: list[_Dataset]) -> tuple[str, ...]:
    return tuple(sorted({dataset.core for dataset in datasets}))


def reported_coverage_cores(data_dir: Path) -> tuple[str, ...]:
    """Read tracer names even when failing tests prevent coverage combination."""
    return _dataset_cores(_registered_datasets(data_dir))


def _check_datasets(datasets: list[_Dataset], *, branch: bool) -> None:
    coverage = import_coverage()
    for dataset in datasets:
        path = dataset.path
        subject = f"coverage invocation {dataset.invocation} ({dataset.program})"
        if not path.is_file():
            raise UnsupportedError(
                f"{subject} dataset "
                f"{path} is missing"
            )
        try:
            measured = coverage.CoverageData(str(path))
            measured.read()
            if branch and not measured.has_arcs():
                raise GateError(
                    f"{subject} produced no branch data with {dataset.interpreter} "
                    f"and coverage core {dataset.core}: {path}"
                )
        except coverage.CoverageException as error:
            raise UnsupportedError(
                f"{subject} dataset "
                f"{path} is corrupt: {error}"
            ) from error


def combine_coverage(
    data_dir: Path,
    combined_file: Path,
    settings: str,
    *,
    branch: bool = False,
    required_workers: Collection[str] = (),
) -> tuple[str, ...]:
    """Combine the run's datasets and report the cores that produced them."""
    coverage = import_coverage()
    datasets = _registered_datasets(data_dir)
    _check_datasets(datasets, branch=branch)
    registered_programs = {dataset.program for dataset in datasets}
    for worker in sorted(set(required_workers)):
        expected_program = f"pytest xdist worker {worker}"
        if expected_program not in registered_programs:
            raise UnsupportedError(
                f"missing coverage dataset for {expected_program}: "
                f"expected a registered dataset in {registry_dir(data_dir)}"
            )
    combined_file.parent.mkdir(parents=True, exist_ok=True)
    cover = coverage.Coverage(
        config_file=coverage_config_data(settings, combined_file)
    )
    try:
        registered = {str(dataset.path.absolute()) for dataset in datasets}
        for path in coverage.data.combinable_files(str(combined_file), [str(data_dir)]):
            if path not in registered:
                raise UnsupportedError(
                    f"unregistered coverage dataset {path}: "
                    f"expected only datasets registered in {registry_dir(data_dir)} "
                    "(a child interpreter's own coverage installation may have written this file)"
                )
        cover.combine(data_paths=sorted(registered), strict=True)
        cover.save()
    except (coverage.CoverageException, OSError) as error:
        raise GateError(
            f"cannot combine coverage data from {data_dir}: {error}"
        ) from error
    return _dataset_cores(datasets)
