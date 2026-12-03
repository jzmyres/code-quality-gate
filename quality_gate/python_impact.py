"""Select native tests and carry coverage from a trusted full ancestor."""
from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from .coverage_tool import import_coverage
from .files import SOURCE_LANGUAGE_BY_SUFFIX, MeasurementUnavailableError, read_regular, run_git, split_nul
from .impact_anchor import ImpactAnchor
from .json_input import array, field, load_json, mapping
from .languages import PYTHON
from .module_graph import PythonImports, callee_parts
from .pytest_evidence import REPORT_NAME, PytestEvidence, context_node, read_pytest_evidence
from .test_results import Outcome

class _CoverageData(Protocol):
    read: Callable[[], None]
    write: Callable[[], None]
    has_arcs: Callable[[], bool]
    contexts_by_lineno: Callable[[str], dict[int, list[str]]]
    measured_contexts: Callable[[], set[str]]
    measured_files: Callable[[], set[str]]
    set_query_contexts: Callable[[list[str]], None]
    add_arcs: Callable[[dict[str, list[tuple[int, int]]]], None]
    arcs: Callable[[str], list[tuple[int, int]] | None]


@dataclass(frozen=True)
class _Source:
    root: Path
    source_hashes: dict[str, str]
    read_hashes: dict[str, str]
    unbound_reads: tuple[str, ...]


def _text_map(raw: object, label: str) -> dict[str, str]:
    values = mapping(raw, label)
    if any(not isinstance(value, str) for value in values.values()):
        raise ValueError(f"{label}: expected string values")
    return {name: str(value) for name, value in values.items()}


def _sources(content: bytes) -> _Source:
    document = mapping(load_json(content.decode("utf-8")), "impact sources")
    root = _absolute_path(document["source_root"])
    return _Source(
        root, _text_map(document["source_hashes"], "source hashes"),
        _text_map(document["read_hashes"], "read hashes"),
        tuple(field(name, str, "unbound read") for name in array(document["unbound_reads"], "unbound reads")),
    )


def _absolute_path(value: object) -> Path:
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("impact source root must be absolute")
    return Path(value)


def _relative(name: str) -> str:
    path = PurePosixPath(name)
    if not path.parts or path.is_absolute() or ".." in path.parts or path.as_posix() != name:
        raise ValueError(f"invalid impact path {name!r}")
    return name


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _old_bytes(anchor: ImpactAnchor, filename: str) -> bytes:
    return run_git(
        anchor.authority.root, ["show", f"{anchor.revision}:{filename}"], "impact source",
    ).stdout


def _definition_names(nodes: Iterable[ast.stmt], prefix: str = "") -> set[str]:
    names = set()
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = prefix + node.name
            names.add(name)
            if isinstance(node, ast.ClassDef):
                names.update(_definition_names(node.body, name + "."))
    return names


def _retired_names(plan: _ImpactPlan, changed: dict[str, str], roots: tuple[str, ...]) -> set[str]:
    root = plan.anchor.authority.root
    source_paths = [
        path for path, status in changed.items()
        if status in ("D", "M") and path.endswith(".py") and path not in plan.suite.paths.values()
    ]
    identities = PythonImports.from_repository(root, roots).identities(source_paths)
    names = set()
    for path in source_paths:
        before = _definition_names(ast.parse(_old_bytes(plan.anchor, path), filename=path).body)
        current = read_regular(root, path) if changed[path] == "M" else None
        after = set() if current is None else _definition_names(ast.parse(current, filename=path).body)
        names.update(f"{module}.{name}" for module in identities[path] for name in before - after)
    return names


def _import_bindings(nodes: list[ast.AST], package: tuple[str, ...]) -> dict[str, set[str]]:
    bindings: dict[str, set[str]] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            prefix = ""
        elif isinstance(node, ast.ImportFrom) and node.level <= len(package):
            parent = package[:len(package) - node.level + 1] if node.level else ()
            parts = (*parent, node.module) if node.module else parent
            prefix = ".".join(parts) + "."
        else:
            continue
        for alias in node.names:
            bindings.setdefault(alias.asname or alias.name, set()).add(prefix + alias.name)
    return bindings


def _qualified_reference(node: ast.expr, bindings: dict[str, set[str]]) -> set[str]:
    if isinstance(node, ast.Call) and node.args and callee_parts(node.func)[-1:] == ("import_module",):
        return _qualified_reference(node.args[0], bindings)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    parts = callee_parts(node)
    if not parts:
        return set()
    owner, *suffix = parts
    qualified = {".".join((name, *suffix)) for name in bindings.get(owner, ())}
    return qualified | {".".join(parts)}


def _reference_paths(source: bytes, path: str, imports: PythonImports) -> set[str]:
    nodes = list(ast.walk(ast.parse(source, filename=path)))
    bindings = _import_bindings(nodes, imports.package(Path(path)))
    paths = {name for targets in bindings.values() for name in targets}
    for node in nodes:
        if isinstance(node, (ast.Name, ast.Attribute, ast.Constant)):
            paths.update(_qualified_reference(node, bindings))
        elif isinstance(node, ast.Call) and len(node.args) >= 2:
            member = node.args[1]
            if (callee_parts(node.func)[-1:] in (("getattr",), ("setattr",), ("object",))
                    and isinstance(member, ast.Constant) and isinstance(member.value, str)):
                paths.update(f"{owner}.{member.value}" for owner in _qualified_reference(node.args[0], bindings))
    return paths


def _add_retired_reference_tests(
    plan: _ImpactPlan, changed: dict[str, str], roots: tuple[str, ...],
) -> dict[str, set[str]]:
    names = _retired_names(plan, changed, roots)
    matches: dict[str, set[str]] = {}
    if not names:
        return matches
    root = plan.anchor.authority.root
    imports = PythonImports.from_repository(root, roots)
    for path in sorted(set(plan.suite.paths.values())):
        old = _old_bytes(plan.anchor, path)
        current = read_regular(root, path) if path in changed else old
        references = _reference_paths(old, path, imports)
        if current is not None and current != old:
            references.update(_reference_paths(current, path, imports))
        if found := names.intersection(references):
            matches[path] = found
    for node, path in plan.suite.paths.items():
        for name in matches.get(path, ()):
            plan.reasons.setdefault(node, set()).add(f"{path}: static reference to removed definition {name}")
    return matches


def _changes(anchor: ImpactAnchor) -> dict[str, str]:
    result = run_git(
        anchor.authority.root,
        ["diff", "--no-renames", "--name-status", "-z", anchor.revision, anchor.authority.revision],
        "impact diff",
    )
    if result.output_truncated:
        raise ValueError("impact diff was truncated")
    fields = split_nul(result.stdout)
    return {_relative(name): status for status, name in zip(fields[::2], fields[1::2], strict=True)}


def _infrastructure(path: str) -> bool:
    name = PurePosixPath(path).name
    return (
        name in {
            "conftest.py", "pytest.ini", ".pytest.ini", "pyproject.toml", "setup.cfg", "setup.py",
            "tox.ini", "Pipfile", "Pipfile.lock", "uv.lock", "poetry.lock", "tools.lock.toml",
            "quality-gate.toml", ".python-version",
        }
        or name.startswith(("requirements", "pytest_", "test_plugin"))
        or path.startswith((".github/", "plugins/"))
    )


@dataclass(frozen=True)
class _Body:
    label: str
    start: int
    end: int
    bounded: bool

    def covers(self, line: int) -> bool:
        return self.start <= line <= self.end


def _dynamic_body(node: ast.AST) -> bool:
    if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                         ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return True
    if isinstance(node, (ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
        return True
    return isinstance(node, ast.Call)


def _mask_bodies(tree: ast.Module, filename: str) -> tuple[_Body, ...]:
    bodies = []
    pending: list[tuple[ast.stmt, str]] = [(node, "") for node in tree.body]
    while pending:
        node, owner = pending.pop()
        if isinstance(node, ast.ClassDef):
            pending.extend((child, f"{owner}{node.name}.") for child in node.body)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0].lineno
            end = node.end_lineno or node.lineno
            if first <= node.lineno:
                continue
            bounded = not any(_dynamic_body(part) for statement in node.body for part in ast.walk(statement))
            bodies.append(_Body(f"{filename}:{owner}{node.name}", first, end, bounded))
            node.body = [ast.Pass()]
    return tuple(sorted(bodies, key=lambda item: item.start))


def _body_edits(filename: str, old: bytes, current: bytes) -> tuple[_Body, ...]:
    before, after = ast.parse(old), ast.parse(current)
    old_bodies, new_bodies = _mask_bodies(before, filename), _mask_bodies(after, filename)
    if old_bodies != new_bodies or ast.dump(before) != ast.dump(after):
        raise ValueError(f"{filename}: structural Python edit")
    left, right = old.splitlines(), current.splitlines()
    if len(left) != len(right):
        raise ValueError(f"{filename}: source line positions changed")
    changed = {line for line, (prior, fresh) in enumerate(zip(left, right, strict=True), 1) if prior != fresh}
    affected = tuple(body for body in old_bodies if any(body.covers(line) for line in changed))
    if changed - {line for body in affected for line in range(body.start, body.end + 1)}:
        raise ValueError(f"{filename}: edit outside a measured function body")
    if any(not body.bounded for body in affected):
        raise ValueError(f"{filename}: changed function dependencies are not bounded")
    return affected


def _readers(suite: PytestEvidence) -> dict[str, set[str]]:
    readers: dict[str, set[str]] = {}
    for context, paths in suite.reads.items():
        node = context_node(context)
        for path in paths:
            readers.setdefault(_relative(path), set()).add(node)
    return readers


@dataclass
class _ImpactPlan:
    """The selected nodes, retired contexts and coverage database for one suite."""

    anchor: ImpactAnchor
    suite: PytestEvidence
    database: Path
    source_root: Path
    reasons: dict[str, set[str]]
    changed_tests: set[str]
    touched: set[str]

    def write_request(
        self, path: Path, *, priority: list[str] | None = None, fail_fast: bool = False,
    ) -> None:
        """Pass the exact anchor collection and selected cases to pytest."""
        path.write_text(json.dumps({
            "collection": self.suite.paths,
            "selected": sorted(self.reasons),
            "changed_tests": sorted(self.changed_tests),
            "priority": priority or [],
            "fail_fast": fail_fast,
        }, sort_keys=True), encoding="utf-8")

    def report(self, observed: PytestEvidence) -> dict[str, object]:
        """Explain the selection and the post-run witnesses in the targeted verdict."""
        reasons = {node: sorted(reasons) for node, reasons in self.reasons.items()}
        for node in observed.paths.keys() - self.suite.paths.keys():
            reasons[node] = ["new test in an edited test file"]
        return dict(
            mode="delta", anchor=self.anchor.revision, anchor_sha256=self.anchor.digest,
            reasons=reasons, executed=[record.name for record in observed.records],
            removed=sorted(self.suite.paths.keys() - observed.paths.keys()),
            touched_definitions=sorted(self.touched),
        )


def _source_coverage(plan: _ImpactPlan, filename: str, bodies: tuple[_Body, ...]) -> None:
    dataset = _load_dataset(plan.database)
    contexts = dataset.contexts_by_lineno(str(plan.source_root / filename))
    for body in bodies:
        nodes = {
            context_node(context)
            for line in range(body.start, body.end + 1)
            for context in contexts.get(line, ())
        }
        if not nodes or "" in nodes:
            raise ValueError(f"{body.label}: no complete covering test attribution")
        for node in nodes:
            plan.reasons.setdefault(node, set()).add(body.label)
        plan.touched.add(body.label)


def _plain_test(node: ast.stmt) -> bool:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test_"):
        return False
    return (
        not node.decorator_list and not node.type_params and node.returns is None
        and not node.args.defaults and all(default is None for default in node.args.kw_defaults)
        and all(part.annotation is None for part in ast.walk(node.args) if isinstance(part, ast.arg))
    )


def _test_surface(content: bytes) -> str:
    module = ast.parse(content)
    module.body = [node for node in module.body if not _plain_test(node)]
    return ast.dump(module)


def _select_test_file(plan: _ImpactPlan, filename: str, status: str, nodes: set[str]) -> None:
    root = plan.anchor.authority.root
    current = read_regular(root, filename) if status == "M" else None
    if current is None or _test_surface(_old_bytes(plan.anchor, filename)) != _test_surface(current):
        raise ValueError(f"{filename}: structural edit to a test module")
    dataset = _load_dataset(plan.database)
    # A case in another module can also execute code from this test module.
    for context in dataset.contexts_by_lineno(str(plan.source_root / filename)).values():
        nodes.update(node for entry in context if (node := context_node(entry)))
    plan.changed_tests.add(filename)
    for node in nodes:
        plan.reasons.setdefault(node, set()).add(f"{filename}: changed test file")


def _track_change(plan: _ImpactPlan, filename: str, status: str, sources: _Source) -> None:
    if _infrastructure(filename):
        raise ValueError(f"{filename}: test infrastructure changed")
    nodes = {node for node, name in plan.suite.paths.items() if name == filename}
    if nodes:
        _select_test_file(plan, filename, status, nodes)
        return
    path = PurePosixPath(filename)
    if SOURCE_LANGUAGE_BY_SUFFIX.get(path.suffix) != PYTHON:
        if filename not in _readers(plan.suite):
            raise ValueError(f"{filename}: changed path has no runtime attribution")
        return
    if status != "M":
        raise ValueError(f"{filename}: production module added, deleted or renamed")
    old = _old_bytes(plan.anchor, filename)
    current = read_regular(plan.anchor.authority.root, filename)
    if current is None or sources.source_hashes.get(filename) != _digest(old):
        raise ValueError(f"{filename}: source evidence is missing or stale")
    _source_coverage(plan, filename, _body_edits(filename, old, current))


def _changed_reads(plan: _ImpactPlan, sources: _Source, changed: dict[str, str]) -> None:
    for filename, nodes in _readers(plan.suite).items():
        if filename not in changed:
            if filename not in sources.read_hashes and (plan.anchor.authority.root / filename).exists():
                raise ValueError(f"{filename}: unbound runtime read")
            continue
        known = sources.read_hashes.get(filename)
        if known is None or _digest(_old_bytes(plan.anchor, filename)) != known:
            raise ValueError(f"{filename}: runtime read hash is missing or stale")
        if "" in nodes:
            raise ValueError(f"{filename}: read outside a test phase")
        for node in nodes:
            plan.reasons.setdefault(node, set()).add(f"{filename}: runtime read")


def _validate_inputs(plan: _ImpactPlan, sources: _Source, changed: dict[str, str]) -> None:
    database = _load_dataset(plan.database)
    for filename in database.measured_files():
        path = Path(filename)
        if not path.is_relative_to(sources.root):
            raise ValueError("coverage file lies outside its source root")
        if path.relative_to(sources.root).as_posix() not in sources.source_hashes:
            raise ValueError("full impact anchor has unbound coverage sources")
    root = plan.anchor.authority.root
    hashes = sources.source_hashes | sources.read_hashes
    for name in hashes.keys() - changed.keys():
        content = read_regular(root, _relative(name))
        if content is None or _digest(content) != hashes[name]:
            raise ValueError(f"{name}: bytes differ from the recorded unchanged input")


def plan_suite(
    anchor: ImpactAnchor, identifier: str, directory: Path, *, import_roots: tuple[str, ...] = (".",),
) -> _ImpactPlan:
    """Select every affected native test or declare why complete measurement is required."""
    prefix = f"checks/{identifier}/"
    directory.mkdir()
    report = directory / REPORT_NAME
    report.write_bytes(anchor.read(prefix + REPORT_NAME))
    full = read_pytest_evidence(report, complete=True)
    if any(record.outcome != Outcome.PASSED for record in full.records) or full.deselected:
        raise ValueError("full impact anchor did not execute the entire pytest collection")
    if full.subprocesses:
        raise ValueError("test subprocess dependencies are not bounded")
    sources = _sources(anchor.read(prefix + "sources.json"))
    if sources.unbound_reads:
        raise ValueError("full impact anchor recorded unbound runtime reads")
    database = directory / ".coverage"
    database.write_bytes(anchor.read(prefix + ".coverage"))
    plan = _ImpactPlan(anchor, full, database, sources.root, {}, set(), set())
    changed = _changes(anchor)
    _validate_inputs(plan, sources, changed)
    references = _add_retired_reference_tests(plan, changed, import_roots)
    try:
        for filename, status in changed.items():
            _track_change(plan, filename, status, sources)
    except ValueError as error:
        if not references:
            raise
        files = ", ".join(sorted(references))
        raise ValueError(f"{error}; static references to removed definitions require {files}") from error
    _changed_reads(plan, sources, changed)
    if not plan.reasons:
        raise ValueError("no attributable changed test or source")
    if plan.reasons.keys() - full.paths.keys():
        raise ValueError("coverage names a test outside the full collection")
    return plan


def _load_dataset(path: Path) -> _CoverageData:
    coverage = import_coverage()
    dataset: _CoverageData = coverage.CoverageData(str(path))
    try:
        dataset.read()
    except coverage.CoverageException as error:
        raise MeasurementUnavailableError(f"invalid impact coverage dataset: {error}") from error
    if not dataset.has_arcs():
        raise MeasurementUnavailableError("impact branch coverage is missing")
    return dataset


def merge_impact(plan: _ImpactPlan, fresh: PytestEvidence, path: Path) -> None:
    """Replace selected or removed nodes' arcs and retain coverage from other tests."""
    if not plan.anchor.still_current():
        raise MeasurementUnavailableError("candidate identity changed during the targeted suite")
    removed = plan.suite.paths.keys() - fresh.paths.keys()
    expected = (plan.reasons.keys() | (fresh.paths.keys() - plan.suite.paths.keys())) - removed
    if set(fresh.selected) != expected or any(record.outcome != Outcome.PASSED for record in fresh.records):
        raise MeasurementUnavailableError("targeted suite omitted or skipped an expected test")
    if fresh.subprocesses:
        raise ValueError("targeted suite introduced an unbounded subprocess dependency")
    previous = _load_dataset(plan.database)
    new = _load_dataset(path)
    retired = expected | removed
    old_contexts = previous.measured_contexts()
    if any(context_node(context) not in plan.suite.paths.keys() | {""} for context in old_contexts):
        raise ValueError("full archive coverage has unexpected test contexts")
    retired_contexts = {context for context in old_contexts if context_node(context) in retired | {""}}
    if any(context_node(context) not in expected | {""} for context in new.measured_contexts()):
        raise ValueError("targeted coverage has unexpected test contexts")
    _touched_functions(plan, previous, retired | {""}, from_archive=True)
    _touched_functions(plan, new, expected | {""}, from_archive=False)
    excluded = "|".join(map(re.escape, sorted(retired_contexts)))
    if excluded:
        previous.set_query_contexts([rf"^(?!(?:{excluded})$)"])
    _carry_arcs(plan, previous, new)
    new.write()


def _touched_functions(
    plan: _ImpactPlan, database: _CoverageData, nodes: set[str], *, from_archive: bool,
) -> None:
    root = plan.source_root if from_archive else plan.anchor.authority.root
    for filename in database.measured_files():
        path = Path(filename)
        if not path.is_relative_to(root):
            raise ValueError("coverage file lies outside its source root")
        relative = path.relative_to(root).as_posix()
        lines = {
            line for line, contexts in database.contexts_by_lineno(filename).items()
            if any(context_node(context) in nodes for context in contexts)
        }
        if not lines:
            continue
        source = (
            _old_bytes(plan.anchor, relative)
            if from_archive else read_regular(root, relative)
        )
        if source is not None:
            regions = _mask_bodies(ast.parse(source), relative)
            plan.touched.update(
                region.label for region in regions if any(region.covers(line) for line in lines)
            )


def _carry_arcs(plan: _ImpactPlan, previous: _CoverageData, new: _CoverageData) -> None:
    # Both objects come from the already verified, pinned coverage installation.
    root = plan.anchor.authority.root
    for filename in previous.measured_files():
        path = Path(filename)
        if not path.is_relative_to(plan.source_root):
            raise ValueError("coverage file lies outside the full source root")
        relative = path.relative_to(plan.source_root)
        if (root / relative).is_file():
            new.add_arcs({str(root / relative): previous.arcs(filename) or []})
