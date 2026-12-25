"""Rewrite one catalog partition and report what the gate measured."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest import mock

import support_rewrites as rewrites

from quality_gate import (
    adapters,
    checks,
    elisp,
    elisp_lang,
    env_surface,
    files,
    gate_result,
    python_types,
)
from quality_gate.elisp_rules import DEFAULT_RULES
from quality_gate.json_input import JsonValue
from quality_gate.languages import EnvironmentFinding
from quality_gate.runner import RunLimits, RunResult, Scratch, run

_TOOLS_DIR = Path(__file__).resolve().parent.parent

_WAYS = ("block", "layout", "rename")
_READER_COMMANDS: dict[str, Callable[[], list[str]]] = {
    "api_shape": elisp.api_command,
    "compat_shims": elisp.shims_command,
    "embedded_programs": lambda: elisp.list_command("(qg-elisp-list--string-values-main)"),
    "names": elisp.names_command,
    "speculative_generality": elisp.generality_command,
    "surface_owner": elisp.surface_owner_command,
    "swallowed_errors": lambda: elisp.swallowed_command("(qg-elisp-swallowed--main)"),
    "variant_dispatch": lambda: elisp.variant_command(
        "(progn (require 'qg-elisp-variant) "
        "(setq qg-elisp-variant--fixed-positions '()) (qg-variant--main))"
    ),
}
_SHAPE_ADAPTERS = frozenset({"module_depth", "shape", "unused"})
_EMPTY_MYPY = RunResult((), "completed", 0, stdout=b"")


def _source_rule(identifier: str) -> bool:
    adapter_name, _, rule_name = identifier.partition("/")
    descriptor = adapters.ADAPTERS.get(adapter_name)
    if descriptor is None:
        return False
    driver = descriptor.profile_rule.driver
    if driver is None or (descriptor.needs_suite and driver != "crap"):
        return False
    rule = next((candidate for candidate in descriptor.rules if candidate.id == rule_name), None)
    return rule is not None and not rule.delegated


def _source_fixtures() -> dict[str, checks._CatalogFixture]:
    fixtures: dict[str, checks._CatalogFixture] = {}
    for path in sorted((_TOOLS_DIR / "tests" / "fixtures" / "catalog").glob("*.toml")):
        fixture = checks._read_fixture(path)
        if fixture.language in rewrites.REWRITES and _source_rule(fixture.rule):
            fixtures[path.name] = fixture
    return fixtures


def _rewrite_files(files: dict[str, str], way: str) -> dict[str, str]:
    rewritten: dict[str, str] = {}
    for path, content in files.items():
        language = rewrites.source_language(path)
        rewritten[path] = (
            content if language is None else rewrites.rewrite_source(language, way, content)
        )
    return rewritten


def _rewrite_fixture(fixture: checks._CatalogFixture, way: str) -> checks._CatalogFixture:
    commits = tuple((message, _rewrite_files(files, way)) for message, files in fixture.commits)
    return replace(fixture, commits=commits)


def _removed_reason(fixture: checks._CatalogFixture) -> str | None:
    names: set[str] = set()
    for path, content in fixture.commits[-1][1].items():
        language = rewrites.source_language(path)
        if language is not None:
            names |= rewrites.local_binding_names(language, content)
    with Scratch.directory(prefix="qg-catalog-") as directory:
        root = Path(directory)
        base = checks._build_fixture(root, fixture)
        adapter_name = fixture.rule.partition("/")[0]
        check_id, only = checks._fixture_check(root, adapter_name)
        document = checks._run_this_gate(root, only, base)
    row = checks._result_row(document, check_id)
    findings = row.get("findings")
    if not isinstance(findings, list):
        return None
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("rule") != fixture.rule:
            continue
        measurement = finding.get("measurement")
        if not isinstance(measurement, dict):
            continue
        measured = measurement.get("name")
        if isinstance(measured, str) and measured in names:
            return (
                f"{fixture.rule} {fixture.language}: local rename changed binding {measured!r}; "
                "the rewrite removed the defect"
            )
    return None


def _fixture_weight(fixture: checks._CatalogFixture) -> int:
    adapter_name = fixture.rule.partition("/")[0]
    descriptor = adapters.ADAPTERS[adapter_name]
    if descriptor.needs_suite:
        return {"lisp": 18, "python": 14}.get(fixture.language, 2)
    multiplier = 3 if len(fixture.commits) > 1 else 1
    if any(path.endswith((".el", ".sh", ".bash")) for _, files in fixture.commits for path in files):
        multiplier *= 2
    return multiplier


def _partition(
    fixtures: dict[str, checks._CatalogFixture], anchors: tuple[str, ...], slot: int,
) -> list[tuple[str, checks._CatalogFixture, tuple[tuple[str, checks._CatalogFixture], ...]]]:
    anchor_set = set(anchors)
    bins: list[list[tuple[str, checks._CatalogFixture]]] = [[] for _ in anchors]
    loads = [0 for _ in anchors]

    def place(index: int, name: str, fixture: checks._CatalogFixture) -> None:
        bins[index].append((name, fixture))
        loads[index] += _fixture_weight(fixture)

    for index, name in enumerate(anchors):
        place(index, name, fixtures[name])
    remaining = [
        (name, fixture, _fixture_weight(fixture))
        for name, fixture in fixtures.items()
        if name not in anchor_set
    ]
    remaining.sort(key=lambda item: (-item[2], item[0]))
    for name, fixture, _weight in remaining:
        target = min(range(len(anchors)), key=loads.__getitem__)
        place(target, name, fixture)
    return [(name, fixture, _non_identical(fixture)) for name, fixture in bins[slot]]


def _non_identical(fixture: checks._CatalogFixture) -> tuple[tuple[str, checks._CatalogFixture], ...]:
    pairs: list[tuple[str, checks._CatalogFixture]] = []
    for way in _WAYS:
        rewritten = _rewrite_fixture(fixture, way)
        if rewritten.commits != fixture.commits:
            pairs.append((way, rewritten))
    return tuple(pairs)


def _write_unique_lisp(directory: Path, prefix: str, contents: set[bytes]) -> list[tuple[bytes, str]]:
    items: list[tuple[bytes, str]] = []
    for index, content in enumerate(sorted(contents)):
        path = directory / f"{prefix}-{index}.el"
        path.write_bytes(content)
        items.append((content, str(path)))
    return items


def _run_emacs_jobs(
    jobs: list[tuple[tuple[str, ...], Path]], directory: Path,
) -> list[list[JsonValue]]:
    command = [*elisp.BATCH_PREFIX, "--eval", "(setq vc-handled-backends nil)"]
    loaded: set[str] = set()
    load_paths: set[str] = set()
    for part, manifest in jobs:
        index = 0
        while index < len(part):
            flag = part[index]
            if flag == "-L" and part[index + 1] not in load_paths:
                load_paths.add(part[index + 1])
                command.extend(("-L", part[index + 1]))
            elif flag == "-l" and part[index + 1] not in loaded:
                loaded.add(part[index + 1])
                command.extend(("-l", part[index + 1]))
            index += 2 if flag in ("-L", "-l", "--eval") else 1
        command.extend((
            "--eval",
            f"(let ((command-line-args-left (list {json.dumps(str(manifest))}))) {part[-1]} (terpri))",
        ))
    result = run(command, cwd=directory, limits=RunLimits(budget_seconds=30, capture_limit=None))
    lines = elisp_lang._reader_output(result).decode("utf-8").splitlines()
    if len(lines) != len(jobs):
        raise ValueError(f"expected {len(jobs)} batched Emacs reports, got {len(lines)}")
    reports: list[list[JsonValue]] = []
    for line in lines:
        rows = json.loads(line)
        if not isinstance(rows, list):
            raise ValueError("expected a JSON list from batched Emacs helper")
        reports.append(rows)
    return reports


def _collect_batch_inputs(
    items: list[tuple[str, checks._CatalogFixture, tuple[tuple[str, checks._CatalogFixture], ...]]],
) -> tuple[dict[tuple[str, ...], set[bytes]], set[bytes]]:
    by_command: dict[tuple[str, ...], set[bytes]] = {}
    shape_contents: set[bytes] = set()
    for _name, _fixture, pairs in items:
        for _way, rewritten in pairs:
            adapter_name = rewritten.rule.partition("/")[0]
            lisp = {
                text.encode("utf-8")
                for _, files in rewritten.commits
                for path, text in files.items()
                if path.endswith(".el")
            }
            if not lisp:
                continue
            factory = _READER_COMMANDS.get(adapter_name)
            if factory is not None:
                by_command.setdefault(tuple(factory()), set()).update(lisp)
            if adapter_name in _SHAPE_ADAPTERS:
                shape_contents.update(lisp)
    return by_command, shape_contents


def _prime_readers(
    items: list[tuple[str, checks._CatalogFixture, tuple[tuple[str, checks._CatalogFixture], ...]]],
) -> tuple[dict[tuple[tuple[str, ...], bytes], list[JsonValue]], dict[bytes, list[JsonValue]]]:
    by_command, shape_contents = _collect_batch_inputs(items)
    reader_cache: dict[tuple[tuple[str, ...], bytes], list[JsonValue]] = {}
    shape_cache: dict[bytes, list[JsonValue]] = {}
    if not by_command and not shape_contents:
        return reader_cache, shape_cache
    with Scratch.directory(prefix="qg-elisp-batch-") as temporary:
        directory = Path(temporary)
        jobs: list[tuple[tuple[str, ...], Path]] = []
        written_lists: list[tuple[tuple[str, ...], list[tuple[bytes, str]]]] = []
        for slot_index, (command, contents) in enumerate(by_command.items()):
            written = _write_unique_lisp(directory, f"reader-{slot_index}", contents)
            manifest = directory / f"reader-{slot_index}.json"
            manifest.write_text(json.dumps([path for _, path in written]), encoding="utf-8")
            jobs.append((command, manifest))
            written_lists.append((command, written))
        shape_written: list[tuple[bytes, str]] = []
        if shape_contents:
            shape_written = _write_unique_lisp(directory, "shape", shape_contents)
            payload: dict[str, JsonValue] = {
                "sources": [[path, path] for _, path in shape_written],
                "rules": [[name, list(forms)] for name, forms in DEFAULT_RULES.items()],
            }
            manifest = directory / "shape.json"
            manifest.write_text(json.dumps(payload), encoding="utf-8")
            jobs.append((tuple(elisp.shape_command()), manifest))
        reports = _run_emacs_jobs(jobs, directory)
        for (command, written), rows in zip(written_lists, reports[:len(written_lists)], strict=True):
            for (content, _path), row in zip(written, rows, strict=True):
                if isinstance(row, list) and len(row) == 3 and row[2] is None:
                    reader_cache[(command, content)] = row
        if shape_written:
            for (content, _path), row in zip(shape_written, reports[-1], strict=True):
                if isinstance(row, list) and len(row) == 7 and row[4] is None:
                    shape_cache[content] = row
    return reader_cache, shape_cache


type _ReaderCall = Callable[[Path, list[str], list[str], float], bytes]
type _RunCall = Callable[..., RunResult]
type _EnvFindings = tuple[list[EnvironmentFinding], list[str]]
type _EnvCall = Callable[[Path, list[str], int], _EnvFindings]


def _cached_reader(
    reader_cache: dict[tuple[tuple[str, ...], bytes], list[JsonValue]],
    original: _ReaderCall,
) -> _ReaderCall:
    def read(root: Path, files: list[str], command: list[str], budget: float) -> bytes:
        key = tuple(command)
        blobs = [(rel, (root / rel).read_bytes()) for rel in files]
        if all((key, blob) in reader_cache for _, blob in blobs):
            rows = [[rel, reader_cache[(key, blob)][1], None] for rel, blob in blobs]
            return json.dumps(rows).encode("utf-8")
        result = original(root, files, command, budget)
        decoded = json.loads(result.decode("utf-8"))
        if isinstance(decoded, list) and len(decoded) == len(blobs):
            for (_rel, blob), row in zip(blobs, decoded, strict=True):
                if isinstance(row, list) and len(row) == 3 and row[2] is None:
                    reader_cache[(key, blob)] = row
        return result

    return read


def _cached_shape_run(
    shape_cache: dict[bytes, list[JsonValue]],
    original: _RunCall,
) -> _RunCall:
    shape_helper = str(Path(elisp.__file__).with_name("qg-shape.el"))
    list_helper = str(Path(elisp.__file__).with_name("qg-elisp-list.el"))
    list_cache: dict[bytes, RunResult] = {}

    def invoke(argv: list[str], *, cwd: Path, limits: RunLimits) -> RunResult:
        if list_helper in argv:
            key = Path(argv[-1]).read_bytes()
            if key not in list_cache:
                list_cache[key] = original(argv, cwd=cwd, limits=limits)
            return list_cache[key]
        if shape_helper not in argv:
            return original(argv, cwd=cwd, limits=limits)
        manifest = json.loads(Path(argv[-1]).read_text(encoding="utf-8"))
        entries = manifest.get("sources")
        if not isinstance(entries, list):
            return original(argv, cwd=cwd, limits=limits)
        blobs = [(str(path), Path(source).read_bytes()) for path, source in entries]
        if all(blob in shape_cache for _, blob in blobs):
            rows = [[path, *shape_cache[blob][1:]] for path, blob in blobs]
            return RunResult((), "completed", 0, stdout=json.dumps(rows).encode("utf-8"))
        result = original(argv, cwd=cwd, limits=limits)
        if result.execution == "completed" and result.returncode == 0:
            decoded = json.loads(result.stdout.decode("utf-8"))
            if isinstance(decoded, list) and len(decoded) == len(blobs):
                for (_path, blob), row in zip(blobs, decoded, strict=True):
                    if isinstance(row, list) and len(row) == 7 and row[4] is None:
                        shape_cache[blob] = row
        return result

    return invoke


type _RecordsCall = Callable[[files.Repository, list[str], str], list[str]]


def _cached_shell_run(original: _RunCall) -> _RunCall:
    cache: dict[tuple[tuple[str, ...], bytes], RunResult] = {}

    def invoke(argv: list[str], *, stdin: bytes, limits: RunLimits) -> RunResult:
        flags = tuple(
            flag for flag in argv[1:] if flag in ("--to-json", "--from-json") or flag.startswith("-ln=")
        )
        key = (flags, stdin)
        if key not in cache:
            cache[key] = original(argv, stdin=stdin, limits=limits)
        return cache[key]

    return invoke


def _cached_records(original: _RecordsCall) -> _RecordsCall:
    cache: dict[tuple[Path, tuple[str, ...]], list[str]] = {}

    def records(self: files.Repository, args: list[str], what: str) -> list[str]:
        key = (self.root, tuple(args))
        if key not in cache:
            cache[key] = original(self, args, what)
        return list(cache[key])

    return records


def _cached_env_findings(original: _EnvCall) -> _EnvCall:
    cache: dict[tuple[tuple[str, bytes], ...], _EnvFindings] = {}

    def read(root: Path, files: list[str], budget: int) -> _EnvFindings:
        key = tuple((path, (root / path).read_bytes()) for path in files)
        if key not in cache:
            cache[key] = original(root, files, budget)
        return cache[key]

    return read


def _stub_document(root: Path, policy_sha256: str | None) -> gate_result.RunDocument:
    return gate_result.RunDocument(
        schema=gate_result.RESULT_SCHEMA,
        gate_version="rewrite",
        repository=root.name,
        revision=None,
        dirty=False,
        policy_sha256=policy_sha256,
    )


def check_part(slot: int, anchors: tuple[str, ...]) -> list[tuple[str, str, str, str | None, str | None]]:
    """Rewrite one partition of source catalog fixtures and return each verdict."""
    catalog = checks._catalog_languages()
    rows: list[tuple[str, str, str, str | None, str | None]] = []
    with ExitStack() as stack:
        stack.enter_context(mock.patch("quality_gate.shell_syntax.run", _cached_shell_run(run)))
        items = _partition(_source_fixtures(), anchors, slot)
        reader_cache, shape_cache = _prime_readers(items)
        stack.enter_context(mock.patch.object(python_types, "run", return_value=_EMPTY_MYPY))
        stack.enter_context(mock.patch.object(gate_result, "run_document", _stub_document))
        stack.enter_context(mock.patch.object(
            files.Repository, "records", _cached_records(files.Repository.records),
        ))
        stack.enter_context(mock.patch.object(
            env_surface, "_elisp_findings", _cached_env_findings(env_surface._elisp_findings),
        ))
        stack.enter_context(mock.patch.object(
            elisp_lang, "_run_reader", _cached_reader(reader_cache, elisp_lang._run_reader),
        ))
        stack.enter_context(mock.patch(
            "quality_gate.elisp_lang.run", _cached_shape_run(shape_cache, run),
        ))
        for name, fixture, pairs in items:
            for way, rewritten in pairs:
                _, problem = checks._judge_fixture(rewritten, catalog, checks._run_this_gate)
                reason = None
                if (
                    problem is not None and way == "rename" and fixture.expect == "flag"
                    and problem == "expected flag, got no finding"
                ):
                    reason = _removed_reason(fixture)
                rows.append((name, fixture.rule, way, problem, reason))
    return rows
