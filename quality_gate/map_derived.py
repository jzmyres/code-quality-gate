"""Derive check, worklist, node and relation evidence from a projected repository map."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from itertools import chain
from operator import itemgetter
from typing import Literal, NamedTuple, NotRequired, TypedDict

from .json_input import JsonObject, JsonValue, array, field, mapping
from .policy import direction_named


class LocationRange(TypedDict):
    """A path and inclusive source span, with null lines for file-wide evidence."""

    path: str
    start_line: int | None
    end_line: int | None


class MapFinding(TypedDict):
    """A finding with its kind and structured locations."""

    finding: JsonObject
    kind: str
    locations: list[LocationRange]
    location: NotRequired[LocationRange]


class _FindingOverlay(TypedDict):
    status: str
    items: list[MapFinding]


type _Record = dict[str, object]
type _Number = int | float
type _Combine = Callable[[list[_Number]], _Number]


class _Metric(TypedDict):
    status: str
    value: NotRequired[_Number]
    reason: NotRequired[str]


class MapNode(TypedDict):
    """Projected evidence common to files and functions."""

    crap: dict[str, _Record]
    findings: dict[str, _FindingOverlay]
    clone_groups: NotRequired[_Record]
    baseline_entries: NotRequired[_Record]
    churn: NotRequired[_Record]
    hotspot: NotRequired[_Record]
    metrics: NotRequired[dict[str, _Metric]]
    headroom: NotRequired[_Record]


class MapFunction(MapNode):
    """A function identified by subject and inclusive source span."""

    subject: str
    start_line: int
    end_line: int
    name: NotRequired[str]


_InventoryFields = TypedDict("_InventoryFields", {"class": str | None, "lines": int | None}, total=False)


class MapFile(MapNode, _InventoryFields):
    """A file with functions indexed by span until the file projection is complete."""

    path: str
    kind: NotRequired[str]
    functions: dict[tuple[int, int, str], MapFunction] | list[MapFunction]
    finding_counts: NotRequired[dict[str, int]]
    imports: NotRequired[_Record | _Unavailable]
    imported_by: NotRequired[_Record | _Unavailable]
    changes_with: NotRequired[_Record | _Unavailable]


class _FileChild(TypedDict):
    kind: Literal["file"]
    path: str
    name: str


class _FolderChild(TypedDict):
    kind: Literal["folder"]
    path: str
    name: str
    finding_counts: dict[str, int]
    headroom: _Record
    metrics: dict[str, _Metric]
    children: list[_FileChild | _FolderChild]


class MapModule(TypedDict):
    """A projected module and the files assigned to it."""

    name: str
    assigned: bool
    ownership: _Record
    size: _Record
    interface: _Record
    fan_in: _Record
    public_definitions: _Record
    finding_counts: dict[str, int]
    files: Sequence[MapFile]
    findings: NotRequired[dict[str, _FindingOverlay]]
    metrics: NotRequired[dict[str, _Metric]]
    headroom: NotRequired[_Record]
    tree: NotRequired[list[_FileChild | _FolderChild]]
    uses: NotRequired[_Record | _Unavailable]
    used_by: NotRequired[_Record | _Unavailable]


type ModuleGraphEdges = list[_Record] | _Record


class MapEdges(TypedDict):
    """Recorded graph and history edges in the repository map."""

    edges: list[_Record]
    module_graph_edges: ModuleGraphEdges


class MapRelationInput(NamedTuple):
    """Projected nodes and edge evidence with the history availability report."""

    modules: list[MapModule]
    edges: MapEdges
    history: JsonObject


class CheckOmission(TypedDict):
    """A check whose execution or measurement is absent, with the gate's reason."""

    check: str
    reason: str


class MapChecks(TypedDict):
    """Check reports, unsatisfied verdicts, omission ledgers and change bases."""

    not_run: list[CheckOmission]
    not_measured: list[CheckOmission]
    failed_checks: list[str]
    checks: list[JsonObject]
    judged_from: NotRequired[dict[str, str]]


type RankedMapRow = dict[str, JsonValue | list[MapFinding]]


class PlanReason(TypedDict):
    """A counted reason for including a check in the plan."""

    kind: str
    count: int
    reason: str


class PlanCheck(TypedDict):
    """A check's reasons and highest ranked rows."""

    check: str
    count: int
    reasons: list[PlanReason]
    top_items: list[RankedMapRow]


class PlanLayer(TypedDict):
    """A plan layer with its check explanations and optional ranked worklist."""

    name: str
    status: str
    checks: list[PlanCheck]
    worklist: NotRequired[list[RankedMapRow]]


class _CheckState(TypedDict):
    state: str
    reason: NotRequired[str]
    judged_from: NotRequired[str]


class _Unavailable(TypedDict):
    status: str
    reason: str


class _CheckGroup(TypedDict):
    layer: str | None
    checks: list[str]
    clean: bool | _Unavailable
    status: NotRequired[str]
    debt: NotRequired[int | _Unavailable]


class _DerivedMap(TypedDict):
    check_states: dict[str, _CheckState]
    check_groups: list[_CheckGroup]
    check_findings: dict[str, list[MapFinding]]
    module_rows: _Record | _Unavailable
    coupling: _Record | _Unavailable


def _report_state(report: JsonObject, passing_state: str) -> _CheckState:
    outcome = field(report["outcome"], str, "checks.outcome")
    state = _CheckState(state=passing_state if outcome == "pass" else outcome.replace("_", " "))
    if reason := report["reason"]:
        state["reason"] = field(reason, str, "checks.reason")
    return state


def _check_states(reports: MapChecks, members: dict[str, list[str]]) -> dict[str, _CheckState]:
    failures = dict.fromkeys(reports["failed_checks"], "fail")
    states = {
        (check := field(row["id"], str, "checks.id")): _report_state(row, failures.get(check, "pass"))
        for row in reports["checks"]
    }
    for rows, state in ((reports["not_run"], "not run"), (reports["not_measured"], "not measured")):
        states.update({row["check"]: _CheckState(state=state, reason=row["reason"]) for row in rows})
    for check, commit in reports.get("judged_from", {}).items():
        states[check]["judged_from"] = commit
    for check in chain.from_iterable(members.values()):
        states.setdefault(check, {"state": "not measured", "reason": "no check report in result"})
    return states


def _passes(checks: list[str], states: dict[str, _CheckState]) -> bool:
    return all(states[check]["state"] == "pass" for check in checks)


def _layer_group(
    layer: PlanLayer, ledger: JsonObject, checks: list[str], states: dict[str, _CheckState],
) -> _CheckGroup:
    debt = ledger.get("debt")
    if type(debt) is not int:
        unavailable: _Unavailable = {"status": "not measured", "reason": "no layer debt in result"}
        return _CheckGroup(layer=layer["name"], status=layer["status"], checks=checks,
                           debt=unavailable, clean=unavailable)
    return _CheckGroup(layer=layer["name"], status=layer["status"], checks=checks,
                       debt=debt, clean=debt == 0 and _passes(checks, states))


def _check_groups(
    plan: list[PlanLayer], ledger: dict[str, JsonObject], members: dict[str, list[str]],
    states: dict[str, _CheckState],
) -> list[_CheckGroup]:
    groups = [_layer_group(layer, ledger[layer["name"]], members[layer["name"]], states) for layer in plan]
    assigned = set(chain.from_iterable(members.values()))
    unlayered = [check for check in states if check not in assigned]
    if unlayered:
        groups.append({"layer": None, "checks": unlayered, "clean": _passes(unlayered, states)})
    return groups


def _matches(row: RankedMapRow, item: MapFinding) -> bool:
    finding = item["finding"]
    return (
        finding.get("subject") == row["subject"] and finding.get("value") == row["value"]
        and row["location"] in (finding.get("location"), *(span["path"] for span in item["locations"]))
    )


def _attach_ranked_findings(row: RankedMapRow, findings: list[MapFinding]) -> None:
    row["findings"] = [item for item in findings if _matches(row, item)]


def _match_worklists(
    plan: list[PlanLayer], findings: dict[str, list[MapFinding]],
) -> None:
    for layer in plan:
        for row in layer.get("worklist", []):
            check = field(row["check"], str, "plan.layers.worklist.check")
            _attach_ranked_findings(row, findings[check])
        for entry in layer["checks"]:
            for row in entry["top_items"]:
                _attach_ranked_findings(row, findings[entry["check"]])


def _located_findings(findings: dict[str, list[MapFinding]]) -> dict[str, list[MapFinding]]:
    return {check: [item for item in items if item["locations"]] for check, items in findings.items()}


def _layer_members(row: JsonObject) -> list[str]:
    return [field(check, str, "layers.checks") for check in array(row["checks"], "layers.checks")]


_PROBLEM_KINDS = ("blocking", "baselined")


def finding_counts(rows: Iterable[MapFinding]) -> dict[str, int]:
    """Count projected findings by kind, including kinds without any rows."""
    counts = dict.fromkeys((*_PROBLEM_KINDS, "measurement"), 0)
    for row in rows:
        counts[row["kind"]] += 1
    return counts


def _overlay_rows(overlays: Mapping[str, _FindingOverlay]) -> Iterator[MapFinding]:
    return (row for overlay in overlays.values() for row in overlay["items"])


def node_finding_counts(node: MapNode) -> dict[str, int]:
    """Count the findings attributed to a file or function."""
    return finding_counts(_overlay_rows(node["findings"]))


def locations_by[Key](
    row: MapFinding, key_for_path: Callable[[str], Key],
) -> dict[Key, list[LocationRange]]:
    """Group a finding's locations by a path-derived key in recorded order."""
    groups: dict[Key, list[LocationRange]] = defaultdict(list)
    for location in row["locations"]:
        groups[key_for_path(location["path"])].append(location)
    return groups


def located_row(row: MapFinding, locations: list[LocationRange]) -> MapFinding:
    """Project one finding with only the given locations in the node's scope."""
    return MapFinding(finding=row["finding"], kind=row["kind"], location=locations[0], locations=locations)


def _measured(value: _Number) -> _Metric:
    return {"status": "measured", "value": value}


def _missing(reason: str) -> _Metric:
    return {"status": "not measured", "reason": reason}


def _inapplicable(reason: str) -> _Metric:
    return {"status": "not applicable", "reason": reason}


def _number_metric[Value](value: Value, label: str) -> _Metric:
    if isinstance(value, (int, float)):
        return _measured(value)
    return _missing(f"no {label} in result")


def _overlay_metric(overlay: _Record, key: str, label: str) -> _Metric:
    status = overlay.get("status")
    reason = overlay.get("reason")
    if status == "measured":
        return _number_metric(overlay.get(key), label)
    if isinstance(reason, str):
        return _inapplicable(reason) if status == "not applicable" else _missing(reason)
    return _missing(f"no {label} in result")


def _crap_fallback(overlays: dict[str, _Record]) -> _Metric:
    rows = list(overlays.values())
    first = next((row for row in rows if row["status"] != "not applicable"), rows[0] if rows else {})
    return _overlay_metric(first, "value", "CRAP measurement for this node")


def _metric_total(values: list[_Number]) -> _Number:
    return sum(values)


class _CrapMetric(NamedTuple):
    name: str
    section: str | None
    field: str
    combine_functions: _Combine
    combine_files: _Combine


_CRAP_METRICS = (
    _CrapMetric("crap", None, "value", max, max),
    _CrapMetric("complexity", "measurement", "cc", max, _metric_total),
    _CrapMetric("coverage", "measurement", "coverage", min, min),
)
_CONTAINER_METRICS = (*((rule.name, rule.combine_files) for rule in _CRAP_METRICS),
                      ("hotspot", _metric_total))


def _combine_metrics(values: list[_Metric], combine: _Combine, fallback: _Metric) -> _Metric:
    measured = [row["value"] for row in values if "value" in row]
    return _measured(combine(measured)) if measured else fallback


def _problem_count(counts: dict[str, int]) -> _Metric:
    return _measured(sum(counts[kind] for kind in _PROBLEM_KINDS))


_NEAR_FRACTION = 0.8


def _finding_direction(finding: JsonObject) -> str:
    """Read a saved finding's direction; the writer records only min, so an absent key means max."""
    raw = finding.get("direction", "max")
    direction = direction_named(raw)
    if direction is None:
        raise ValueError(
            f"checks.findings.direction: finding {finding.get('subject')!r} "
            f"expected max or min, got {raw!r}"
        )
    return direction


def _headroom_band(finding: JsonObject) -> str | None:
    direction = _finding_direction(finding)
    value, threshold = finding.get("value"), finding.get("threshold")
    if not isinstance(value, (int, float)) or not isinstance(threshold, (int, float)):
        return None
    if value == threshold:
        return "at"
    if direction == "min":
        near = threshold < value <= threshold / _NEAR_FRACTION
    else:
        near = _NEAR_FRACTION * threshold <= value < threshold
    return "near" if near else None


def _headroom_counts(rows: Iterable[MapFinding]) -> dict[str, int]:
    bands = Counter(band for row in rows if (band := _headroom_band(row["finding"])) is not None)
    return {"at": bands["at"], "near": bands["near"]}


def _untested(functions: Sequence[MapFunction], label: str) -> int | _Metric:
    coverage = [metric for function in functions
                if (metric := function["metrics"]["coverage"])["status"] == "measured"]
    if not coverage:
        return _missing(f"no function with measured coverage in {label}")
    return sum(1 for metric in coverage if metric.get("value") == 0)


def _headroom(rows: Iterable[MapFinding], functions: Sequence[MapFunction], label: str) -> _Record:
    return {**_headroom_counts(rows), "untested": _untested(functions, label)}


def _node_overlays(node: MapNode) -> dict[str, _Metric]:
    return {
        "churn": _overlay_metric(node.get("churn", {}), "revisions", "churn revisions"),
        "hotspot": _overlay_metric(node.get("hotspot", {}), "score", "hotspot score"),
    }


def _function_metrics(function: MapFunction, path: str) -> dict[str, _Metric]:
    function["name"] = function["subject"].removeprefix(f"{path}:")
    overlays = function["crap"]
    fallback = _crap_fallback(overlays)
    scored = [row for row in overlays.values() if row["status"] == "measured"]
    metrics = {}
    for name, section, key, combine, _ in _CRAP_METRICS:
        values = [
            _number_metric((row if section is None else mapping(row[section], section)).get(key), key)
            for row in scored
        ]
        metrics[name] = _combine_metrics(values, combine, fallback)
    metrics.update(_node_overlays(function))
    metrics["findings"] = _problem_count(node_finding_counts(function))
    metrics["lines"] = _measured(function["end_line"] - function["start_line"] + 1)
    function["metrics"] = metrics
    function["headroom"] = _headroom(
        _overlay_rows(function["findings"]), [function], f"function {function['subject']}",
    )
    return metrics


def _listed_functions(file: MapFile) -> list[MapFunction]:
    functions = file["functions"]
    assert isinstance(functions, list)
    return functions


def _functions_of(files: Sequence[MapFile]) -> list[MapFunction]:
    return [function for file in files for function in _listed_functions(file)]


def _file_metrics(file: MapFile) -> None:
    functions = _listed_functions(file)
    scores = [_function_metrics(function, file["path"]) for function in functions]
    fallback = _crap_fallback(file["crap"])
    file["metrics"] = {
        **{name: _combine_metrics([score[name] for score in scores], combine, fallback)
           for name, _, _, _, combine in _CRAP_METRICS},
        **_node_overlays(file),
        "findings": _problem_count(file["finding_counts"]),
        "lines": _number_metric(file.get("lines"), "file line count"),
    }
    file["headroom"] = _headroom(_overlay_rows(file["findings"]), functions, f"file {file['path']}")


def _container_rollup(files: Sequence[MapFile], metric: str, combine: _Combine, label: str) -> _Metric:
    if not files:
        return _missing(f"no files in {label}")
    values = [
        value for file in files if (value := file["metrics"][metric])["status"] != "not applicable"
    ]
    if values:
        return _combine_metrics(values, combine, values[0])
    return _inapplicable(f"{metric} is not applicable to any file in {label}")


def _container_metrics(
    files: Sequence[MapFile], counts: dict[str, int], lines: _Metric, label: str,
) -> dict[str, _Metric]:
    return {
        **{name: _container_rollup(files, name, combine, label)
           for name, combine in _CONTAINER_METRICS},
        "churn": _inapplicable("churn is measured per file and function"),
        "findings": _problem_count(counts),
        "lines": lines,
    }


def _findings_by_module(
    modules: list[MapModule], findings: dict[str, list[MapFinding]],
) -> dict[int, dict[str, _FindingOverlay]]:
    owners = {file["path"]: index for index, module in enumerate(modules) for file in module["files"]}
    groups: dict[int, dict[str, _FindingOverlay]] = defaultdict(dict)
    for check, items in findings.items():
        for item in items:
            for index, locations in locations_by(item, owners.__getitem__).items():
                overlay = groups[index].setdefault(check, {"status": "measured", "items": []})
                overlay["items"].append(located_row(item, locations))
    return groups


def _findings_by_path(findings: dict[str, _FindingOverlay]) -> dict[str, list[MapFinding]]:
    index: dict[str, list[MapFinding]] = defaultdict(list)
    for overlay in findings.values():
        for item in overlay["items"]:
            for path in {span["path"] for span in item["locations"]}:
                index[path].append(item)
    return index


def _folder_groups(files: Sequence[MapFile], prefix: str) -> dict[str, list[MapFile]]:
    groups: dict[str, list[MapFile]] = defaultdict(list)
    for file in files:
        path = file["path"]
        slash = path.find("/", len(prefix))
        key = path if slash == -1 else path[:slash + 1]
        groups[key].append(file)
    return groups


def _folder_lines(files: Sequence[MapFile]) -> _Metric:
    if any(file.get("kind") in (None, "unmeasured") for file in files):
        return _missing("no file inventory line count in result for this folder")
    return _measured(sum(file["metrics"]["lines"]["value"] for file in files if file.get("kind") == "text"))


def _folder_child(
    path: str, prefix: str, files: Sequence[MapFile], by_path: dict[str, list[MapFinding]],
) -> _FolderChild:
    groups = _folder_groups(files, path)
    while len(groups) == 1 and (child := next(iter(groups))).endswith("/"):
        path = child
        groups = _folder_groups(files, path)
    distinct_findings = {id(item): item for file in files for item in by_path.get(file["path"], ())}
    counts = finding_counts(distinct_findings.values())
    return {
        "kind": "folder", "path": path, "name": path[len(prefix):], "finding_counts": counts,
        "metrics": _container_metrics(files, counts, _folder_lines(files), f"folder {path}"),
        "headroom": _headroom(distinct_findings.values(), _functions_of(files), f"folder {path}"),
        "children": _tree_children(groups, path, by_path),
    }


def _tree_children(
    groups: dict[str, list[MapFile]], prefix: str, by_path: dict[str, list[MapFinding]],
) -> list[_FileChild | _FolderChild]:
    children: list[_FileChild | _FolderChild] = []
    for path, files in sorted(groups.items()):
        if path.endswith("/"):
            children.append(_folder_child(path, prefix, files, by_path))
        else:
            children.append({"kind": "file", "path": path, "name": path[len(prefix):]})
    return children


def _derive_nodes(modules: list[MapModule], findings: dict[str, list[MapFinding]]) -> None:
    by_module = _findings_by_module(modules, findings)
    for index, module in enumerate(modules):
        files = module["files"]
        for file in files:
            _file_metrics(file)
        lines = _number_metric(module["size"].get("lines"), "module line count")
        module["metrics"] = _container_metrics(files, module["finding_counts"], lines,
                                               f"module {module['name']}")
        overlays = by_module.get(index, {})
        module["tree"] = _tree_children(_folder_groups(files, ""), "", _findings_by_path(overlays))
        module["findings"] = overlays
        module["headroom"] = _headroom(
            _overlay_rows(overlays), _functions_of(files), f"module {module['name']}",
        )


type _Counts = dict[str, Counter[str]]


class _Dependencies:
    def __init__(self) -> None:
        self.outgoing: _Counts = defaultdict(Counter)
        self.incoming: _Counts = defaultdict(Counter)

    def add(self, source: str, target: str, count: int) -> None:
        """Record the count in both directions."""
        self.outgoing[source][target] += count
        self.incoming[target][source] += count


def _count_dependencies(
    graph: list[_Record], owners: dict[str, str],
) -> tuple[_Dependencies, _Dependencies]:
    modules, files = _Dependencies(), _Dependencies()
    for edge in graph:
        source = field(edge["from"], str, "module graph source")
        target = field(edge["to"], str, "module graph target")
        if source not in owners or target not in owners:
            continue
        count = field(edge["count"], int, "module graph count")
        files.add(source, target, count)
        if owners[source] != owners[target]:
            modules.add(owners[source], owners[target], count)
    return modules, files


def _dependency_overlay(
    counts: Mapping[str, int], collection: str, key: str,
) -> _Record:
    return {
        "status": "measured",
        collection: [{key: name, "count": count}
                     for name, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))],
    }


def _finish_dependencies(module: str, outgoing: _Counts, seen: set[str]) -> Iterator[str]:
    seen.add(module)
    stack = [(module, iter(outgoing.get(module, {})))]
    while stack:
        current, neighbors = stack[-1]
        for target in neighbors:
            if target not in seen:
                seen.add(target)
                stack.append((target, iter(outgoing.get(target, {}))))
                break
        else:
            stack.pop()
            yield current


def _dependency_component(module: str, incoming: _Counts, seen: set[str]) -> list[str]:
    seen.add(module)
    members = [module]
    for member in members:
        for source in incoming.get(member, {}).keys() - seen:
            seen.add(source)
            members.append(source)
    return sorted(members)


def _dependency_components(dependencies: _Dependencies, incident: set[str]) -> list[list[str]]:
    """Find strongly connected components in dependency order, starting with users."""
    visited: set[str] = set()
    finished: list[str] = []
    for module in incident:
        if module not in visited:
            finished.extend(_finish_dependencies(module, dependencies.outgoing, visited))
    assigned: set[str] = set()
    return [
        _dependency_component(module, dependencies.incoming, assigned)
        for module in reversed(finished) if module not in assigned
    ]


def _component_providers(component: list[str], outgoing: _Counts, owners: dict[str, str]) -> set[str]:
    return {owners[target] for member in component for target in outgoing.get(member, {})} - {component[0]}


def _group_components(components: list[list[str]], outgoing: _Counts) -> dict[int, list[list[str]]]:
    owners = {member: component[0] for component in components for member in component}
    levels: dict[str, int] = {}
    rows: dict[int, list[list[str]]] = defaultdict(list)
    for component in reversed(components):
        providers = _component_providers(component, outgoing, owners)
        level = max((levels[provider] + 1 for provider in providers), default=0)
        levels[component[0]] = level
        rows[level].append(component)
    return rows


def _module_rows(modules: list[MapModule], dependencies: _Dependencies) -> _Record:
    incident = dependencies.outgoing.keys() | dependencies.incoming.keys()
    rows = _group_components(_dependency_components(dependencies, incident), dependencies.outgoing)
    return {
        "status": "measured",
        "rows": [{"row": row, "components": sorted(rows[row], key=itemgetter(0))}
                 for row in sorted(rows, reverse=True)],
        "isolated": sorted({module["name"] for module in modules} - incident),
    }


def _attach_graph_relations(
    modules: list[MapModule], graph: ModuleGraphEdges, owners: dict[str, str],
) -> _Dependencies | _Record:
    if isinstance(graph, dict):
        for module in modules:
            module["uses"] = module["used_by"] = graph
            for file in module["files"]:
                file["imports"] = file["imported_by"] = graph
        return graph

    module_counts, file_counts = _count_dependencies(graph, owners)
    for module in modules:
        name = module["name"]
        module["uses"] = _dependency_overlay(module_counts.outgoing.get(name, {}), "modules", "module")
        module["used_by"] = _dependency_overlay(module_counts.incoming.get(name, {}), "modules", "module")
        for file in module["files"]:
            path = file["path"]
            file["imports"] = _dependency_overlay(file_counts.outgoing.get(path, {}), "files", "path")
            file["imported_by"] = _dependency_overlay(file_counts.incoming.get(path, {}), "files", "path")
    return module_counts


def _coupling_order(pair: _Record) -> tuple[int, int]:
    return (-field(pair["degree"], int, "coupling degree"),
            -field(pair["shared_revisions"], int, "coupling shared revisions"))


def _ordered_coupling(edges: list[_Record]) -> list[_Record]:
    return sorted((row for row in edges if row["source"] == "history"), key=_coupling_order)


def _changes_by_file(pairs: list[_Record], owners: dict[str, str]) -> dict[str, list[_Record]]:
    changes: dict[str, list[_Record]] = defaultdict(list)
    for pair in pairs:
        left = field(pair["left"], str, "coupling left path")
        right = field(pair["right"], str, "coupling right path")
        if left in owners and right in owners:
            for path, other in ((left, right), (right, left)):
                changes[path].append({"path": other, "degree": pair["degree"],
                                      "shared_revisions": pair["shared_revisions"]})
    return changes


def _attach_coupling(
    evidence: MapRelationInput, owners: dict[str, str],
) -> _Record | _Unavailable:
    pairs = _ordered_coupling(evidence.edges["edges"])
    changes = _changes_by_file(pairs, owners)
    for module in evidence.modules:
        for file in module["files"]:
            churn = file["churn"]
            file["changes_with"] = (
                {"status": "measured", "files": changes.get(file["path"], [])}
                if churn["status"] == "measured" else churn
            )
    if evidence.history.get("status") == "measured":
        return {"status": "measured", "pairs": pairs}
    return {"status": "not measured", "reason": field(evidence.history["reason"], str, "history reason")}


def derive_map(
    reports: MapChecks, layers: list[JsonObject], plan: list[PlanLayer],
    findings: dict[str, list[MapFinding]], relations: MapRelationInput,
) -> _DerivedMap:
    """Attach node and ranked-row evidence and return the derived check and relation fields."""
    ledger = {field(row["name"], str, "layers.name"): row for row in layers}
    members = {name: _layer_members(row) for name, row in ledger.items()}
    states = _check_states(reports, members)
    located = _located_findings(findings)
    _match_worklists(plan, located)
    modules = relations.modules
    _derive_nodes(modules, located)
    owners = {file["path"]: module["name"] for module in modules for file in module["files"]}
    dependencies = _attach_graph_relations(modules, relations.edges["module_graph_edges"], owners)
    rows = _module_rows(modules, dependencies) if isinstance(dependencies, _Dependencies) else dependencies
    return {
        "check_states": states,
        "check_groups": _check_groups(plan, ledger, members, states),
        "check_findings": located,
        "module_rows": rows,
        "coupling": _attach_coupling(relations, owners),
    }
