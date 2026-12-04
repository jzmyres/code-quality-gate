"""Conservative static consumer analysis of private Python functions."""
from __future__ import annotations

import ast
import re
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from itertools import chain
from pathlib import Path
from typing import TypedDict

from . import policy, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor
from .env_surface import PYTHON_NAMESPACE_FIELDS
from .files import (
    GitFile,
    InventoryClasses,
    enumerate_entries,
    is_python_program,
    read_regular,
    select_files,
)
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    configuration_error,
    finish_ratchet,
    load_check_baseline,
    not_measured,
)
from .languages import is_test_path
from .policy import (
    GateError,
    ParsedSpec,
    PublicationTree,
    RawTable,
    baseline_path,
    config_error,
    reasoned_path_patterns,
)
from .python_lang import dotted, is_private_name, parse_tree
from .ratchet import BaselineEntry, Domain, Finding, Location
from .runner import mark_step

METRIC_VERSION = "dead-code/1"
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_WORDS = re.compile(r"\b_\w*\b")
_LOOKUP = frozenset({"getattr", "setattr", "hasattr", "delattr"})
_IMPORT = frozenset({"__import__", "import_module"})
_LOCAL_NAMESPACE = frozenset({"vars", "eval", "exec"})
_LOCAL = _LOCAL_NAMESPACE | {"globals", "locals"}
_NAMESPACE = PYTHON_NAMESPACE_FIELDS | {
    "__all__", "__subclasses__", "get_type_hints", "run_module", "run_path",
}
_FRAME = frozenset({
    "__closure__", "cell_contents", "currentframe", "f_back", "f_locals", "_getframe", "_current_frames",
    "ag_frame", "cr_frame", "gi_frame", "tb_frame", "getclosurevars", "getinnerframes", "getouterframes",
    "setprofile", "settrace", "stack",
})
_LITERAL_POSITION = dict.fromkeys(_LOOKUP, 1) | dict.fromkeys(_IMPORT, 0)
_REFLECTION = _LOCAL | _NAMESPACE | _FRAME | _LOOKUP | _IMPORT
_MANIFEST_SUFFIXES = frozenset({".cfg", ".ini", ".json", ".toml", ".yaml", ".yml"})


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Validate the native-source declarations and optional baseline for private consumer analysis."""
    if raw.get("direction") == "min":
        raise config_error(path, f"{key}.direction", "'max'", "'min'")
    native = reasoned_path_patterns(raw, path, "native_only", f"{key}.native_only")
    return ParsedSpec(
        native, METRIC_VERSION, ("static",), threshold=0, baseline=baseline_path(raw, root, path, key),
    )


def _symbol(node: ast.AST) -> str:
    match node:
        case ast.Name(id=name) | ast.Attribute(attr=name) | ast.alias(name=name):
            return name.rsplit(".", 1)[-1]
        case _:
            return ""


def _plain_string(node: ast.AST) -> bool:
    match node:
        case ast.Constant(value=str() as value):
            return value not in _REFLECTION
        case _:
            return False


def _literal_callee(node: ast.AST) -> ast.AST | None:
    if not isinstance(node, ast.Call):
        return None
    index = _LITERAL_POSITION.get(_symbol(node.func), len(node.args))
    args = node.args[:index]
    if index < len(node.args) and not any(isinstance(arg, ast.Starred) for arg in args):
        if _plain_string(node.args[index]):
            return node.func
    return None


def _namespace_operation(node: ast.AST, name: str, *, literal_call: bool) -> bool:
    if name in _NAMESPACE:
        return True
    if literal_call:
        return False
    if name in _LITERAL_POSITION:
        return True
    if isinstance(node, ast.Attribute):
        return False
    return name in _LOCAL_NAMESPACE


def _import_names(aliases: list[ast.alias]) -> Iterator[str]:
    for alias in aliases:
        if alias.asname is None:
            yield alias.name
            yield alias.name.partition(".")[0]
        else:
            yield alias.asname


def _module_bindings(node: ast.AST, names: set[str]) -> Iterable[str]:
    if isinstance(node, ast.Import):
        return _import_names(node.names)
    if isinstance(node, ast.ImportFrom):
        return (alias.asname or alias.name for alias in node.names if alias.name in names)
    return ()


def _static_receiver(node: ast.AST) -> ast.AST | None:
    match node:
        case ast.Attribute(value=receiver):
            return receiver
        case ast.Call(args=[receiver, *_]) if _symbol(node.func) in _LOOKUP:
            return receiver
        case _:
            return None


def _module_value(node: ast.AST, bindings: set[str]) -> str | None:
    match node:
        case ast.Name(ctx=ast.Load()) | ast.Attribute(ctx=ast.Load()):
            name = dotted(node)
            return name if name in bindings else None
        case ast.Call() if _symbol(node.func) in _IMPORT:
            return _symbol(node.func)
        case _:
            return None


def _escaped_modules(tree: ast.Module, names: set[str]) -> set[str]:
    bindings = set(chain.from_iterable(_module_bindings(node, names) for node in ast.walk(tree)))
    escaped: set[str] = set()
    for node in ast.walk(tree):
        receiver = _static_receiver(node)
        for child in ast.iter_child_nodes(node):
            if child is not receiver and (binding := _module_value(child, bindings)):
                escaped.add(binding)
    return escaped


@dataclass
class _References:
    names: set[str] = field(default_factory=set)
    direct_loads: set[str] = field(default_factory=set)
    local: set[str] = field(default_factory=set)
    namespace: set[str] = field(default_factory=set)
    frame: set[str] = field(default_factory=set)

    def record(self, node: ast.AST, *, literal_call: bool) -> None:
        match node:
            case ast.Constant(value=str() as value):
                self.names.update(_WORDS.findall(value))
                self.frame.update(_FRAME & {value})
                self.local.update(_LOCAL & {value})
            case ast.Constant(value=bytes() as value):
                self.names.update(_WORDS.findall(value.decode("ascii", errors="replace")))
            case ast.FunctionDef(name=("__getattr__" | "__dir__") as hook):
                self.namespace.add(hook)
            case _:
                self.record_symbol(node, literal_call=literal_call)

    def record_symbol(self, node: ast.AST, *, literal_call: bool) -> None:
        name = _symbol(node)
        self.names.update(_WORDS.findall(name))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            self.direct_loads.add(node.id)
        local = _LOCAL - {"eval"} if isinstance(node, ast.Attribute) else _LOCAL
        self.local.update(local & {name})
        self.frame.update(_FRAME & {name})
        if _namespace_operation(node, name, literal_call=literal_call):
            self.namespace.add(name)


def _references(nodes: Iterable[ast.AST], exclude: frozenset[ast.AST] = frozenset()) -> _References:
    facts = _References()
    pending = [(node, False) for node in nodes if node not in exclude]
    while pending:
        node, literal_call = pending.pop()
        facts.record(node, literal_call=literal_call)
        literal = _literal_callee(node)
        pending.extend(
            (child, child is literal) for child in ast.iter_child_nodes(node) if child not in exclude
        )
    return facts


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    args = node.args
    annotations = (arg.annotation for arg in ast.walk(args) if isinstance(arg, ast.arg))
    expressions = [*args.defaults, *args.kw_defaults, *annotations, node.returns]
    return (value for value in expressions if value is not None)


def _inert_definition(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return (not node.decorator_list and not node.type_params
            and all(isinstance(value, ast.Constant) for value in _signature(node)))


def _eligible(node: ast.FunctionDef | ast.AsyncFunctionDef, counts: Counter[str]) -> bool:
    name = node.name
    return (is_private_name(name) and not name.startswith("__") and name.isascii()
            and counts[name] == 1 and _inert_definition(node))


@dataclass(frozen=True)
class _Group:
    path: str
    owner: str
    body: list[ast.stmt]

    def candidates(self) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
        functions = [node for node in self.body if isinstance(node, _FUNCTION)]
        counts = Counter(node.name for node in functions)
        return {node.name: node for node in functions if _eligible(node, counts)}

    def subject(self, name: str) -> str:
        return f"{self.path}:{self.owner}{name}"

    def reachable(
        self, candidates: dict[str, ast.FunctionDef | ast.AsyncFunctionDef], module_names: set[str],
    ) -> set[str]:
        if not self.owner:
            return module_names
        roots = _references(self.body, frozenset(candidates.values())).names
        dependencies = {name: _references(node.body).names for name, node in candidates.items()}
        return _reachable(dependencies, roots)


def _function_finding(group: _Group, node: ast.FunctionDef | ast.AsyncFunctionDef) -> Finding:
    location = Location(group.path, node.lineno, node.end_lineno or node.lineno)
    return Finding(
        group.subject(node.name), 1, str(location),
        dict(static_findings.FindingRule(rule="no-tracked-production-consumer")), (location,),
    )


def _groups(path: str, tree: ast.Module) -> Iterator[_Group]:
    yield _Group(path, "", tree.body)
    counts = Counter(node.name for node in tree.body if isinstance(node, _FUNCTION))
    for node in tree.body:
        if isinstance(node, _FUNCTION) and counts[node.name] == 1:
            yield _Group(path, f"{node.name}.", node.body)


def _scan_tree(root: Path, path: str) -> ast.Module:
    source_bytes = read_regular(root, path)
    if source_bytes is None:
        raise GateError(f"cannot scan {path}: expected a regular Python source file")
    return parse_tree(path, source_bytes)


@dataclass
class _Inventory:
    selected: set[str]
    native: dict[str, list[str]]
    gate_inputs: set[str]
    trees: dict[str, ast.Module] = field(default_factory=dict)
    existing: set[str] = field(default_factory=set)
    tracked: set[str] = field(default_factory=set)
    other: list[str] = field(default_factory=list)
    tests: int = 0
    outside: int = 0

    def read(self, root: Path, entries: list[GitFile], code_paths: frozenset[str]) -> None:
        for entry in entries:
            self.existing.add(entry.path)
            if entry.mode is None:
                continue
            self.tracked.add(entry.path)
            if is_test_path(entry.path):
                self.tests += 1
            else:
                self.read_consumer(root, entry, code_paths)

    def read_consumer(self, root: Path, entry: GitFile, code_paths: frozenset[str]) -> None:
        path = entry.path
        if entry.gitlink:
            self.outside += 1
        elif is_python_program(root, path):
            self.trees[path] = _scan_tree(root, path)
        elif path not in self.gate_inputs and (path in code_paths or Path(path).suffix in _MANIFEST_SUFFIXES):
            self.other.append(path)
        else:
            self.outside += 1


def _native_paths(paths: set[str], declarations: tuple[PublicationTree, ...]) -> dict[str, list[str]]:
    matches: dict[str, list[str]] = defaultdict(list)
    for path in paths:
        for declaration in declarations:
            if fnmatchcase(path, declaration.pattern):
                matches[path].append(declaration.reason)
    return dict(matches)


def _gate_inputs(context: AdapterContext) -> set[str]:
    config = context.config
    paths = [config.path, *(check.baseline for check in config.checks.values() if check.baseline is not None)]
    return {path.relative_to(root).as_posix() for root in {config.path.parent, context.root}
            for path in paths if path.is_relative_to(root)}


def _inventory(context: AdapterContext) -> _Inventory:
    selected, _classes = select_files(
        context.config, context.check, context.inventory_files, context.classes,
    )
    output = _Inventory(set(selected), {}, _gate_inputs(context))
    output.read(
        context.root, enumerate_entries(context.root),
        context.classes.code_paths if isinstance(context.classes, InventoryClasses) else frozenset(),
    )
    declarations = context.check.spec
    assert isinstance(declarations, tuple) and all(isinstance(item, PublicationTree) for item in declarations)
    output.native = _native_paths(output.selected & output.tracked, declarations)
    if not (output.selected & (output.trees.keys() | output.native.keys())):
        raise GateError("dead_code: expected at least one selected tracked production Python source file")
    return output


def _external_words(root: Path, paths: list[str]) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    opaque = []
    for path in paths:
        source_bytes = read_regular(root, path)
        if source_bytes is None or b"\x00" in source_bytes:
            opaque.append(path)
        else:
            names.update(_WORDS.findall(source_bytes.decode("utf-8", errors="replace")))
    return names, opaque


@dataclass
class _Analysis:
    findings: list[Finding] = field(default_factory=list)
    measured: set[str] = field(default_factory=set)
    present: set[str] = field(default_factory=set)
    ambiguous: dict[str, list[str]] = field(default_factory=dict)

    def measure_scope(self, group: _Group, module_names: set[str], uncertainty: set[str]) -> None:
        candidates = group.candidates()
        reachable = group.reachable(candidates, module_names)
        unresolved = sorted(candidates.keys() - reachable)
        if uncertainty:
            self.measured.update(map(group.subject, candidates.keys() & reachable))
            self.ambiguous.update(dict.fromkeys(map(group.subject, unresolved), sorted(uncertainty)))
        else:
            self.measured.update(map(group.subject, candidates))
            self.findings.extend(_function_finding(group, candidates[name]) for name in unresolved)

    def domain(self, inventory: _Inventory, entries: list[BaselineEntry]) -> Domain:
        resolved = set(self.measured)
        for entry in entries:
            path, _sep, _name = entry.subject.rpartition(":")
            if not path or path in inventory.existing - inventory.trees.keys():
                continue
            if entry.subject not in self.present and path not in inventory.native:
                resolved.add(entry.subject)
        return Domain.of_subjects(sorted(resolved), "proved private Python function subjects")


def _all_definitions(nodes: Iterable[ast.AST], prefix: str) -> Iterator[str]:
    for node in nodes:
        if isinstance(node, _FUNCTION):
            yield f"{prefix}{node.name}"
        owner = f"{prefix}{node.name}." if isinstance(node, (*_FUNCTION, ast.ClassDef)) else prefix
        yield from _all_definitions(ast.iter_child_nodes(node), owner)


def _reachable(dependencies: dict[str, set[str]], roots: set[str]) -> set[str]:
    pending = list(roots & dependencies.keys())
    reached = set(pending)
    while pending:
        name = pending.pop()
        new = (dependencies[name] & dependencies.keys()) - reached
        pending.extend(new)
        reached.update(new)
    return reached


def _module_reachable(
    inventory: _Inventory, candidates: dict[str, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]],
    external: set[str],
) -> set[str]:
    roots = set(external)
    dependencies: dict[str, set[str]] = defaultdict(set)
    for path, tree in inventory.trees.items():
        current = candidates.get(path, {})
        bodies = frozenset(node for item in current.values() for node in item.body)
        roots.update(_references(tree.body, bodies).names)
        for name, node in current.items():
            dependencies[name].update(_references(node.body).names)
    return _reachable(dependencies, roots)


def _binding_name(node: ast.AST) -> str | None:
    match node:
        case (
            ast.Name(id=name, ctx=ast.Store() | ast.Del()) | ast.arg(arg=name)
            | ast.MatchAs(name=name) | ast.MatchStar(name=name) | ast.MatchMapping(rest=name)
            | ast.ExceptHandler(name=name) | ast.TypeVar(name=name)
            | ast.TypeVarTuple(name=name) | ast.ParamSpec(name=name)
            | ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name)
        ):
            return name
        case ast.alias(name=name, asname=alias):
            return alias or name.partition(".")[0]
        case _:
            return None


def _direct_module_consumers(tree: ast.Module, group: _Group) -> set[str]:
    """Follow same-file loads when there is no competing statically visible binding."""
    candidates = group.candidates()
    definitions = frozenset(candidates.values())
    contested = {_binding_name(node) for node in ast.walk(tree) if node not in definitions}
    if "*" in contested:
        return set()
    roots = _references(group.body, definitions).direct_loads
    dependencies = {
        name: _references(candidates[name].body).direct_loads for name in candidates.keys() - contested
    }
    return _reachable(dependencies, roots)


def _local_hazards(facts: dict[str, _References], attribute: str) -> dict[str, list[str]]:
    return {path: sorted(names) for path, refs in facts.items() if (names := getattr(refs, attribute))}


def _source_groups(inventory: _Inventory) -> dict[str, list[_Group]]:
    selected = inventory.selected & inventory.trees.keys() - inventory.native.keys()
    return {path: list(_groups(path, inventory.trees[path])) for path in sorted(selected)}


class _ConsumerReport(TypedDict, total=False):
    namespace_access: dict[str, list[str]]
    frame_access: dict[str, list[str]]
    opaque_consumer_paths: list[str]
    python_consumer_files: int
    other_consumer_files: int
    test_files_excluded: int
    other_tracked_paths_outside_consumer_scope: int
    native_only_paths: dict[str, list[str]]
    measured_definitions: int
    ambiguous_definitions: dict[str, list[str]]
    outside_supported_definition_syntax: int


@dataclass(frozen=True)
class _ConsumerEvidence:
    local: dict[str, list[str]]
    frames: dict[str, list[str]]
    namespaces: dict[str, list[str]]
    external_names: set[str]
    opaque: list[str]

    @classmethod
    def read(cls, inventory: _Inventory, root: Path) -> _ConsumerEvidence:
        external, opaque = _external_words(root, inventory.other)
        module_names = {part for path in inventory.trees for part in Path(path).with_suffix("").parts}
        facts = {}
        for path, tree in inventory.trees.items():
            refs = _references(tree.body)
            escapes = _escaped_modules(tree, module_names)
            refs.namespace.update(f"module escaped as {name}" for name in escapes)
            facts[path] = refs
        return cls(
            _local_hazards(facts, "local"), _local_hazards(facts, "frame"),
            _local_hazards(facts, "namespace"), external, opaque,
        )

    def measurement(self, inventory: _Inventory) -> _ConsumerReport:
        return {
            "namespace_access": self.namespaces, "frame_access": self.frames,
            "opaque_consumer_paths": self.opaque,
            "python_consumer_files": len(inventory.trees), "other_consumer_files": len(inventory.other),
            "test_files_excluded": inventory.tests,
            "other_tracked_paths_outside_consumer_scope": inventory.outside,
            "native_only_paths": inventory.native,
        }


def _global_uncertainty(evidence: _ConsumerEvidence) -> tuple[set[str], set[str]]:
    """Apply global consumer uncertainty to the module and frame domains."""
    module = set()
    if evidence.namespaces or evidence.frames or evidence.opaque:
        module.add("possible indirect module namespace access")
    frame = {"possible indirect frame access"} if evidence.frames else set()
    return module, frame


def _measure_scopes(
    inventory: _Inventory, evidence: _ConsumerEvidence, scopes: dict[str, list[_Group]],
) -> _Analysis:
    module_candidates = {
        path: scopes[path][0].candidates() for path in scopes.keys() - evidence.local.keys()
    }
    known_names = _module_reachable(inventory, module_candidates, evidence.external_names)
    module_uncertainty, frame_uncertainty = _global_uncertainty(evidence)
    output = _Analysis()
    for path, (module, *nested) in scopes.items():
        local = set(evidence.local.get(path, ()))
        module_names = (_direct_module_consumers(inventory.trees[path], module) if local
                        else known_names & module_candidates[path].keys())
        output.measure_scope(module, module_names, local | module_uncertainty)
        for group in nested:
            output.measure_scope(group, known_names, local | frame_uncertainty)
    return output


def _analyze(inventory: _Inventory, root: Path) -> tuple[_Analysis, _ConsumerReport]:
    evidence = _ConsumerEvidence.read(inventory, root)
    scopes = _source_groups(inventory)
    output = _measure_scopes(inventory, evidence, scopes)
    definitions = {
        path: tuple(_all_definitions(tree.body, f"{path}:")) for path, tree in inventory.trees.items()
    }
    for subjects in definitions.values():
        output.present.update(subjects)
    total = sum(len(definitions[path]) for path in scopes)
    measurement = evidence.measurement(inventory)
    measurement["measured_definitions"] = len(output.measured)
    measurement["ambiguous_definitions"] = output.ambiguous
    measurement["outside_supported_definition_syntax"] = total - len(output.measured) - len(output.ambiguous)
    return output, measurement


def _run_dead_code(context: AdapterContext) -> CheckResult:
    """Report private functions without tracked production consumers in the measured domain."""
    start = time.monotonic()
    try:
        mark_step("dead-code inventory")
        inventory = _inventory(context)
        entries = load_check_baseline(context.check)
        mark_step("dead-code static consumers")
        analysis, measurement = _analyze(inventory, context.root)
    except (GateError, RecursionError) as error:
        return configuration_error(context.check, start, context.prefix, error)
    if not analysis.measured:
        reason = (
            "consumer evidence is unresolved for every supported private Python definition"
            if analysis.ambiguous else "no supported private Python definitions in scope after exclusions"
        )
        result = not_measured(context.check, start, context.prefix, reason)
        result.measurement = measurement_payload(measurement)
        result.unmeasured_baseline_entries = sorted(entry.subject for entry in entries)
        return result
    summary = f"{len(analysis.measured)} private Python definitions measured"
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        summary,
        record=RatchetRecord(
            findings=analysis.findings,
            entries=entries,
            domain=analysis.domain(inventory, entries),
            measurement=measurement_payload(measurement),
        ),
    )


ADAPTER = AdapterDescriptor(
    "dead_code",
    ("baseline", "native_only"),
    _parse_spec,
    _run_dead_code,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.ELIMINATION_LAYER,
)
