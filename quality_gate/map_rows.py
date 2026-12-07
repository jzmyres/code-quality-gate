"""Build the display rows saved in a repository map."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Sequence
from fractions import Fraction
from itertools import chain
from typing import Literal, NamedTuple, TypedDict

from .json_input import JsonObject, JsonValue, array, field, mapping
from .map_derived import NEAR_FRACTION
from .policy import ARCHITECTURE_LAYER, DETAIL_LAYER, INTERFACE_LAYER, LAYER_ORDER, SHAPE_LAYER
from .runner import BLOCKED, EXECUTION_ERROR, REJECTED

_MISSING = "not measured"
_NO_CHECK = "no check"
_DASH = "–"
_RANKED_SPAN = re.compile(r"(.+?):([0-9]+)(?:-[0-9]+)?(?:; |\Z)", re.DOTALL)

_ACTIVE_LAYER = "active_layer"
_API = "api"
_AT = "at"
_BASE = "base"
_BASELINED = "baselined"
_BASELINE_ENTRIES = "baseline_entries"
_BASELINE_REASON = "baseline_reason"
_BLOCKING = "blocking"
_BOUND = "bound"
_CHECKS = "checks"
_CHECK_FINDINGS = "check_findings"
_CHECK_GROUPS = "check_groups"
_CHECK_STATES = "check_states"
_CHURN = "churn"
_CLASSES = "classes"
_CLONE_GROUPS = "clone_groups"
_COUPLING = "coupling"
_COVERED_BY_BASELINE = "covered_by_baseline"
_COVERAGE = "coverage"
_CRAP = "crap"
_DECISION = "decision"
_DIFF_BASE = "diff_base"
_DIRTY = "dirty"
_END_LINE = "end_line"
_FAIL = "fail"
_FAN_IN = "fan_in"
_FINDINGS = "findings"
_FINDING_TOTALS = "finding_totals"
_FUNCTIONS = "functions"
_GUIDANCE = "guidance"
_HOTSPOT = "hotspot"
_HOTSPOT_FORMULA = "hotspot_formula"
_INVENTORY = "inventory"
_LAYERS = "layers"
_LINES = "lines"
_LOCATION = "location"
_LOCATIONS = "locations"
_MEASUREMENT = "measurement"
_MODULES = "modules"
_MODULE_ROWS = "module_rows"
_NEAR = "near"
_OWNERSHIP = "ownership"
_PASS = "pass"
_PLAN = "plan"
_POLICY_DIFF_BASES = "policy_diff_bases"
_PUBLIC_DEFINITIONS = "public_definitions"
_REPOSITORY = "repository"
_RESOLVED_BASE = "resolved_base"
_RESULT_SCOPE = "result_scope"
_REVISION = "revision"
_SCOPE = "scope"
_SIZE = "size"
_START_LINE = "start_line"
_STATE = "state"
_SUBJECT = "subject"
_SURVEY = "survey"
_THRESHOLD = "threshold"
_UNLOCATED_FINDINGS = "unlocated_findings"
_UNREPORTED_FINDINGS = "unreported_findings"
_UNRESOLVED_EDGES = "unresolved_edges"
_UNTESTED = "untested"
_USED_BY = "used_by"
_USES = "uses"
_VALUE = "value"
_WIDENING_REASONS = "widening_reasons"

_BASELINE_ENTRIES_LABEL = "Baseline entries"
_UNLOCATED_FINDINGS_LABEL = "Unlocated findings"

_LAYER_ORDER_REASON = ", and fixing higher layers first often removes problems below."
_LAYER_CONCERNS = {
    LAYER_ORDER[0]: "duplicate or unnecessary code",
    ARCHITECTURE_LAYER: "tangled dependencies between parts of the project",
    INTERFACE_LAYER: "parts of the code that expose too much to callers",
    SHAPE_LAYER: "files or functions that have grown too large",
    DETAIL_LAYER: "hard-to-follow or poorly tested code",
}
_GLOSSARY = (
    *((None, name, f"These checks look for {_LAYER_CONCERNS[name]}{_LAYER_ORDER_REASON}")
      for name in LAYER_ORDER),
    (_LINES, "Lines", "Total lines in the module's text files."),
    (_API, "API", "Public definitions out of the module's recorded function rows."),
    (_USES, "Uses", "Number of other modules this module depends on."),
    (_USED_BY, "By", "Number of other modules that depend on this module."),
    *((name, name[0].upper(), f"Number of {name} problems in this module.") for name in LAYER_ORDER),
    (_AT, "At", "Number of measurements exactly at a check's limit."),
    (_NEAR, "Near",
     f"Number of measurements below a maximum by at most {round((1 - NEAR_FRACTION) * 100)}% "
     f"or above a minimum by at most {round((1 / NEAR_FRACTION - 1) * 100)}%."),
    (_UNTESTED, "Unt", "Number of functions with measured test coverage of zero."),
    (None, _DASH, "Not measured, or the layer has no checks."),
)
_BOARD_COLUMNS = tuple((key, label, meaning) for key, label, meaning in _GLOSSARY if key is not None)

_METRICS = (
    (_CRAP, "CRAP", None),
    ("complexity", "Complexity", None),
    (_COVERAGE, "Coverage", 2),
    (_CHURN, "Churn", None),
    (_HOTSPOT, "Hotspot", None),
    (_FINDINGS, "Find", None),
    (_LINES, "Lines", None),
)
_FINDING_COUNTS = (
    (_BLOCKING, _BLOCKING), (_BASELINED, _BASELINED), (_MEASUREMENT, "measurements"),
)
_FINDING_METADATA = (
    _SUBJECT, _VALUE, _BOUND, _THRESHOLD, _BASELINE_REASON, _COVERED_BY_BASELINE,
    _BLOCKING, _LOCATION, "expired", _LOCATIONS,
)
_NODE_EVIDENCE = (
    _OWNERSHIP, _SIZE, _PUBLIC_DEFINITIONS, _FAN_IN, _LINES, _CRAP,
    _CHURN, _HOTSPOT, _CLONE_GROUPS, _BASELINE_ENTRIES, _START_LINE, _END_LINE,
)
_RECORD_FIELDS = (
    ("Unresolved edges", _UNRESOLVED_EDGES), ("Inventory", _INVENTORY),
    (_BASELINE_ENTRIES_LABEL, _BASELINE_ENTRIES), (_UNLOCATED_FINDINGS_LABEL, _UNLOCATED_FINDINGS),
    ("Fix guidance", _GUIDANCE),
)
_RUN_FIELDS = (
    _RESULT_SCOPE, _BASE, _RESOLVED_BASE, _POLICY_DIFF_BASES, _WIDENING_REASONS,
    _ACTIVE_LAYER, _UNREPORTED_FINDINGS, _HOTSPOT_FORMULA,
)


class _Data:
    def __init__(self, value: JsonValue, label: str) -> None:
        self.value = value
        self.label = label

    def object(self) -> JsonObject:
        return {} if self.value is None else mapping(self.value, self.label)

    def get(self, key: str) -> _Data:
        return _Data(self.object().get(key), f"{self.label}.{key}")

    def entries(self) -> list[tuple[str, _Data]]:
        return [(key, _Data(value, f"{self.label}.{key}")) for key, value in self.object().items()]

    def items(self) -> list[_Data]:
        if self.value is None:
            return []
        return [_Data(value, f"{self.label}[{index}]") for index, value in
                enumerate(array(self.value, self.label))]

    def string(self) -> str | None:
        return None if self.value is None else field(self.value, str, self.label)

    def text(self) -> str:
        value = self.string()
        return _MISSING if value is None else value

    def flag(self) -> bool | None:
        return None if self.value is None else field(self.value, bool, self.label)

    def integer(self) -> int | None:
        if isinstance(self.value, bool):
            raise ValueError(f"{self.label}: expected an integer")
        return None if self.value is None else field(self.value, int, self.label)

    def number(self) -> int | float | None:
        if self.value is None:
            return None
        if isinstance(self.value, bool) or not isinstance(self.value, (int, float)):
            raise ValueError(f"{self.label}: expected a number")
        if abs(self.value) == float("inf"):
            raise ValueError(f"{self.label}: expected a finite number")
        return self.value

    def unavailable(self) -> str | None:
        if self.value is None:
            return _MISSING
        status = self.get("status").string()
        if status in (_MISSING, "not applicable"):
            return f"{status}: {self.get('reason').text()}"
        return None


def _tenths(decimal: str, scale: int) -> int:
    mantissa, _, exponent = decimal.partition("e")
    whole, _, fraction = mantissa.partition(".")
    shift = int(exponent or "0") + scale - len(fraction) + 1
    digits = int(whole + fraction)
    if shift >= 0:
        multiplier: int = 10**shift
        return digits * multiplier
    divisor: int = 10**-shift
    return (digits + divisor // 2) // divisor


def _number(value: int | float | None, scale: int | None = None) -> str:
    if value is None:
        return _MISSING
    if isinstance(value, int) and scale is None:
        return str(value)
    tenths = _tenths(str(abs(value)), scale or 0)
    sign = "-" if value < 0 else ""
    return f"{sign}{tenths // 10}.{tenths % 10}"


def _percent(value: int | float | None, scale: int) -> str:
    if value is None:
        return _MISSING
    return _number(value, scale) + "%"


def _scalar(value: JsonValue) -> str:
    if value is None:
        return _MISSING
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return _number(value)
    return str(value)


def _count(count: int | None, noun: str, plural: str | None = None) -> str:
    if count is None:
        return _MISSING
    return f"{count} {noun if count == 1 else plural or noun + 's'}"


def _plain(text: str) -> str:
    return "".join(
        char if not (ord(char) < 32 or 127 <= ord(char) <= 159 or 0xD800 <= ord(char) <= 0xDFFF)
        else " " for char in text
    )


_Role = Literal["status", "name", "count", "value", "detail"]
_Column = tuple[_Role, str | None]


class _LinkText:
    def __init__(self, *prefix: _Column) -> None:
        self.prefix = prefix
        self.offset = sum(len(value or "") + 2 for _, value in prefix)
        self.text = ""
        self.links: list[JsonValue] = []

    def add_link(self, target: str, name: str | None) -> None:
        start = self.offset + len(self.text)
        self.text += _MISSING if name is None else name
        if name:
            self.links.append({"start": start, "end": self.offset + len(self.text),
                               "node": {target: name}})


class _View:
    def __init__(self, rows: list[JsonValue], layouts: JsonObject) -> None:
        self.rows = rows
        self.layouts = layouts

    def _row_fields(self, columns: tuple[_Column, ...], *, opened: bool, kind: str) -> JsonObject:
        layout = "".join(role[0] for role, _ in columns)
        self.layouts.setdefault(layout, [role for role, _ in columns])
        return {"columns": [_plain(value or "") for _, value in columns], "layout": layout,
                "open": opened, "kind": kind}

    def line(self, *columns: _Column, kind: str = "detail", links: list[JsonValue] | None = None) -> None:
        row = self._row_fields(columns, opened=False, kind=kind)
        if links:
            row["links"] = links
        self.rows.append(row)

    def linked_line(self, text: _LinkText, role: _Role = "detail") -> None:
        self.line(*text.prefix, (role, text.text), links=text.links)

    def row(
        self, *columns: _Column, opened: bool = False, kind: str = "heading",
        **fields: JsonValue,
    ) -> _View:
        children: list[JsonValue] = []
        self.rows.append({
            **self._row_fields(columns, opened=opened, kind=kind),
            "children": children, **fields,
        })
        return _View(children, self.layouts)


def _prune_empty(rows: list[JsonValue]) -> None:
    for value in rows:
        row = mapping(value, "row")
        children = array(row.get("children", []), "children")
        if children:
            _prune_empty(children)
        else:
            row.pop("children", None)


def _status_kind(status: str | None, *, default: str = "detail") -> str:
    if status in (_PASS, _FAIL, _MISSING, "not applicable", "not run", EXECUTION_ERROR, "unsupported"):
        return status
    return default


def _evidence_collection(view: _View, label: str, members: list[tuple[str, _Data]]) -> None:
    if not members:
        view.line(("name", label), ("count", "0"))
        return
    body = view.row(("name", label), ("count", f"({len(members)})"))
    for key, member in members:
        _evidence(body, key, member)


def _evidence(view: _View, label: str, record: _Data) -> None:
    match record.value:
        case {"status": str() as status, "reason": _} if status in (_MISSING, "not applicable"):
            view.line(("name", label), ("detail", f"{status}: {record.get('reason').text()}"), kind=status)
        case dict():
            _evidence_collection(view, label, record.entries())
        case list():
            _evidence_collection(view, label, [
                (str(index), item) for index, item in enumerate(record.items(), 1)
            ])
        case None:
            view.line(("name", label), ("status", _MISSING), kind=_MISSING)
        case _:
            view.line(("name", label), ("value", _scalar(record.value)))


def _evidence_fields(view: _View, record: _Data, excluded: tuple[str, ...] = ()) -> None:
    for key, member in record.entries():
        if key not in excluded:
            _evidence(view, key, member)


def _index(record: _Data, key: str) -> dict[str, _Data]:
    return {item.get(key).text(): item for item in record.items()}


def _relation_count(record: _Data) -> str:
    return _number(record.get("count").integer())


def _shared(record: _Data) -> str:
    degree = _percent(record.get("degree").number(), 0)
    shared = _count(record.get("shared_revisions").integer(), "shared revision")
    return f"{degree}, {shared}"


def _relation_items(text: _LinkText, record: _Data, collection: str) -> list[_Data]:
    if (unavailable := record.unavailable()) is not None:
        text.text += unavailable
        return []
    rows = record.get(collection)
    items = rows.items()
    if not items:
        text.text += _MISSING if rows.value is None else "—"
    return items


def _relations(
    text: _LinkText, record: _Data, target: str, suffix: Callable[[_Data], str] = _relation_count,
) -> None:
    collection, name = (_MODULES, "module") if target == "module" else ("files", "path")
    for index, row in enumerate(_relation_items(text, record, collection)):
        if index:
            text.text += ", "
        text.add_link(target, row.get(name).string())
        text.text += f" {suffix(row)}"


def _metric(record: _Data, percent_scale: int | None) -> JsonObject:
    if (unavailable := record.unavailable()) is not None:
        status, separator, reason = _plain(unavailable).partition(": ")
        cell: JsonObject = {"text": status, "value": None}
        if separator:
            cell["reason"] = reason
        return cell
    value = record.get(_VALUE).number()
    text = _number(value) if percent_scale is None else _percent(value, percent_scale)
    return {"text": text, "value": value}


def _cells(node: _Data) -> JsonObject:
    metrics = node.get("metrics")
    return {key: _metric(metrics.get(key), scale) for key, _, scale in _METRICS}


def _metric_columns(cells: JsonObject) -> tuple[tuple[_Role, str], ...]:
    columns: list[tuple[_Role, str]] = []
    for key, label, _ in _METRICS:
        cell = mapping(cells[key], key)
        text = f"{label} {cell['text']}"
        if "reason" in cell:
            text += f": {cell['reason']}"
        columns.append(("value", text))
    return tuple(columns)


def _location(record: _Data, *, missing: str = "No source location") -> str:
    if record.value is None:
        return missing
    path = record.get("path").text()
    start, end = record.get(_START_LINE).integer(), record.get(_END_LINE).integer()
    if start is None:
        return path
    return f"{path}:{start}" if end in (None, start) else f"{path}:{start}–{end}"


class _LocationNodeField(TypedDict, total=False):
    node: JsonObject


def _location_node(location: _Data) -> _LocationNodeField:
    path = location.get("path").string()
    if not path:
        return {}
    line = location.get(_START_LINE).integer()
    return {"node": {"file": path} if line is None else {"file": path, "line": line}}


def _without_path(subject: str, location: _Data) -> str:
    path = location.get("path").string()
    if path is None or not subject.startswith(path):
        return subject
    suffix = subject[len(path):]
    if not suffix or suffix[0] in ": \t\n\r\v\f":
        return suffix.lstrip(": \t\n\r\v\f")
    return subject


def _measure_label(check: str, finding: _Data) -> str:
    limits = []
    for key in (_THRESHOLD, _BOUND):
        if (limit := finding.get(key).number()) is not None:
            limits.append(f"{key} {_number(limit)}")
    value = finding.get(_VALUE).number()
    measure = check if value is None else f"{check} {_number(value)}"
    return f"{measure} ({', '.join(limits)})" if limits else measure


def _finding_detail(finding: _Data, location: _Data) -> str | None:
    source = _location(location, missing="")
    subject = finding.get(_SUBJECT).string() or ""
    label = "" if subject == source else _without_path(subject, location)
    return "  ".join(filter(None, (source, label))) or None


def _finding_details(view: _View, finding: _Data) -> None:
    for key in _FINDING_METADATA:
        if key in finding.object():
            _evidence(view, key, finding.get(key))
    _finding_measurement(view, finding)


def _finding_measurement(view: _View, finding: _Data) -> None:
    measurement = dict(finding.get(_MEASUREMENT).entries())
    reserved = (*_FINDING_METADATA, "code", "message", _MEASUREMENT)
    measurement.update((key, value) for key, value in finding.entries() if key not in reserved)
    if measurement:
        detail = view.row(("name", "Measurement"), opened=True, inline=True)
        for key, value in measurement.items():
            _evidence(detail, key, value)


def _finding_message(view: _View, finding: _Data) -> None:
    for label in ("code", "message"):
        if message := finding.get(label).string():
            view.line(("name", label.capitalize()), ("detail", message))


def _first_location(location: _Data, locations: list[_Data]) -> _Data:
    return next(iter(locations), location) if location.value is None else location


def _finding(view: _View, check: str, item: _Data) -> None:
    finding = item.get("finding")
    kind = item.get("kind").text()
    locations = item.get(_LOCATIONS).items()
    location = _first_location(item.get(_LOCATION), locations)
    body = view.row(
        ("status", kind or None), ("name", _measure_label(check, finding) or None),
        ("detail", _finding_detail(finding, location)), kind="finding", **_location_node(location),
    )
    covered = finding.get(_COVERED_BY_BASELINE).flag()
    body.line(("name", "Check"), ("value", check))
    _finding_message(body, finding)
    body.line(("name", "Status"), ("status", kind))
    baseline = True if kind == _BASELINED else bool(covered)
    body.line(("name", "Baseline covers finding"), ("value", _scalar(baseline)))
    for span in locations or [location]:
        body.line(("name", "Source"), ("detail", _location(span)))
    _finding_details(body, finding)


def _partition(items: list[_Data]) -> tuple[list[_Data], list[_Data]]:
    problems: list[_Data] = []
    measurements: list[_Data] = []
    for item in items:
        group = problems if item.get("kind").text() in (_BLOCKING, _BASELINED) else measurements
        group.append(item)
    return problems, measurements


def _finding_rows(view: _View, check: str, problems: list[_Data], measurements: list[_Data]) -> None:
    for item in problems:
        _finding(view, check, item)
    if measurements:
        body = view.row(("count", _count(len(measurements), _MEASUREMENT)))
        for item in measurements:
            _finding(body, check, item)


def _node_finding_group(view: _View, check: str, overlay: _Data) -> bool:
    if (unavailable := overlay.unavailable()) is not None:
        view.line(
            ("name", check), ("detail", unavailable), kind=_status_kind(unavailable.partition(":")[0]),
        )
        return True
    entries = overlay.get("items")
    if entries.value is None:
        view.line(("name", check), ("status", _MISSING), kind=_MISSING)
        return True
    items = entries.items()
    if not items:
        return False
    problems, measurements = _partition(items)
    counts = f"{_count(len(problems), 'problem')} · {_count(len(measurements), _MEASUREMENT)}"
    _finding_rows(view.row(("name", check), ("count", counts), opened=True), check, problems, measurements)
    return True


def _node_findings(view: _View, record: _Data) -> None:
    if record.value is None:
        view.line(("name", "Findings"), ("status", _MISSING))
        return
    shown = [_node_finding_group(view, check, overlay) for check, overlay in record.entries()]
    if not any(shown):
        view.line(("name", "Findings"), ("count", "0"))


def _node_details(view: _View, record: _Data, excluded: tuple[str, ...]) -> None:
    details = [(key, item) for key, item in record.entries() if key not in excluded]
    if details:
        body = view.row(("name", "Details"))
        for key, value in details:
            _evidence(body, key, value)


def _node_evidence(view: _View, record: _Data, shown: tuple[str, ...] | None = None) -> None:
    body = view.row(("name", "Node evidence"))
    for key in _NODE_EVIDENCE:
        if key in record.object():
            _evidence(body, key, record.get(key))
    if shown is not None:
        _node_details(view, record, (*shown, *_NODE_EVIDENCE))


def _file_applicability(view: _View, overlays: _Data) -> None:
    inapplicable = [check for check, overlay in overlays.entries()
                    if overlay.get("status").string() == "not applicable"]
    if inapplicable:
        view.line(("detail", f"Not applicable: {', '.join(inapplicable)}"), kind="not applicable")


def _file_checks(view: _View, file: _Data, snapshot: _Data) -> None:
    classes = snapshot.get(_CLASSES)
    if (unavailable := classes.unavailable()) is not None:
        view.line(("name", "Checks"), ("detail", unavailable))
        return
    name = file.get("class").text()
    body = view.row(("name", "Checks"), ("value", name))
    class_checks = classes.get("items").get(name).get(_CHECKS)
    states = snapshot.get(_CHECK_STATES)
    if class_checks.value is None:
        body.line(("status", _MISSING))
    for check in class_checks.items():
        check_id = check.text()
        status = states.get(check_id).get(_STATE).text()
        body.line(("name", check_id), ("status", status), kind=_status_kind(status))
    _file_applicability(body, file.get(_CRAP))


def _file(view: _View, name: str, path: str, file: _Data, snapshot: _Data) -> None:
    cells = _cells(file)
    title = _plain(name)
    metrics = _metric_columns(cells)
    body = view.row(
        ("name", title), *metrics, label=title, node={"file": path}, cells=cells,
        addressed_text=_plain("  ".join((path, *(value for _, value in metrics)))),
    )
    for label, key in (("Imports", "imports"), ("Imported by", "imported_by")):
        text = _LinkText(("name", label))
        _relations(text, file.get(key), "file")
        body.linked_line(text)
    changes = _LinkText(("name", "Changes with"))
    _relations(changes, file.get("changes_with"), "file", _shared)
    body.linked_line(changes)
    functions = file.get("functions")
    if functions.value is None:
        body.line(("name", "Functions"), ("status", _MISSING))
    for function in functions.items():
        function_name = _plain(function.get("name").text())
        function_cells = _cells(function)
        function_node: JsonObject = {"function": function.get(_SUBJECT).text(), "file": path}
        function_view = body.row(
            ("name", function_name), *_metric_columns(function_cells),
            label=function_name, node=function_node, cells=function_cells,
        )
        _node_findings(function_view, function.get(_FINDINGS))
        _node_evidence(function_view, function)
    _file_checks(body, file, snapshot)
    _node_findings(body, file.get(_FINDINGS))
    _node_evidence(body, file, (
        "path", "functions", _FINDINGS, "finding_counts", "metrics", "imports",
        "imported_by", "changes_with",
    ))


def _tree(view: _View, children: _Data, snapshot: _Data, files: dict[str, _Data]) -> None:
    if children.value is None:
        view.line(("name", "Tree"), ("status", _MISSING))
    for child in children.items():
        name = child.get("name").text()
        if child.get("kind").string() == "folder":
            title = _plain(name)
            cells = _cells(child)
            body = view.row(("name", title), *_metric_columns(cells), label=title, cells=cells)
            _tree(body, child.get("children"), snapshot, files)
            body.line(("name", "Folder"), ("detail", "Derived from file paths"))
        else:
            path = child.get("path").text()
            _file(view, name, path, files.get(path, _Data(None, child.label)), snapshot)


def _module_size(module: _Data) -> tuple[int | None, int | None]:
    size = module.get(_SIZE)
    return size.get("files").integer(), size.get(_LINES).integer()


class _Board(NamedTuple):
    lines: int | None
    public: int | None
    functions: int
    uses: int | None
    used_by: int | None
    problems: tuple[int | None, ...]
    unchecked_layers: frozenset[str]
    at: int | None
    near: int | None
    untested: int | None
    unmeasured: dict[str, str]


def _integer_or_none(record: _Data) -> int | None:
    return None if isinstance(record.value, dict) else record.integer()


def _public_count(module: _Data) -> int | None:
    record = module.get(_PUBLIC_DEFINITIONS)
    return None if record.unavailable() is not None else record.get("count").integer()


def _related_count(record: _Data) -> int | None:
    return None if record.unavailable() is not None else len(record.get(_MODULES).items())


def _measured_count(count: int | None, omission: str | None) -> int | None:
    return count if omission is None else None


def _layer_problems(findings: _Data, checks: list[str] | None, reason: str | None) -> int | None:
    if reason is not None or not checks or findings.value is None:
        return None
    return sum(len(_partition(findings.get(check).get("items").items())[0]) for check in checks)


def _board(module: _Data, layers: dict[str, list[str]], unmeasured: dict[str, str]) -> _Board:
    headroom = module.get("headroom")
    functions = sum(len(file.get(_FUNCTIONS).items()) for file in module.get("files").items())
    return _Board(
        lines=_measured_count(_module_size(module)[1], unmeasured.get(_LINES)),
        public=_measured_count(_public_count(module), unmeasured.get(_API)),
        functions=functions,
        uses=_measured_count(_related_count(module.get(_USES)), unmeasured.get(_USES)),
        used_by=_measured_count(_related_count(module.get(_USED_BY)), unmeasured.get(_USED_BY)),
        problems=tuple(
            _layer_problems(module.get(_FINDINGS), layers.get(name), unmeasured.get(name))
            for name in LAYER_ORDER
        ),
        unchecked_layers=frozenset(name for name, checks in layers.items() if not checks),
        at=_integer_or_none(headroom.get(_AT)),
        near=_integer_or_none(headroom.get(_NEAR)),
        untested=_measured_count(_integer_or_none(headroom.get(_UNTESTED)), unmeasured.get(_UNTESTED)),
        unmeasured=unmeasured,
    )


def _rank_number(value: int | None) -> int:
    return 0 if value is None else value


def _rank_key(name: str, board: _Board) -> tuple[int | Fraction | str, ...]:
    share = Fraction(_rank_number(board.public), max(board.functions, 1))
    reach = _rank_number(board.uses) + _rank_number(board.used_by)
    at = _measured_count(board.at, board.unmeasured.get(_AT))
    near = _measured_count(board.near, board.unmeasured.get(_NEAR))
    return (
        *(-_rank_number(count) for count in board.problems), -share, -reach,
        -_rank_number(board.lines), -_rank_number(at), -_rank_number(board.untested),
        -_rank_number(near), name,
    )


def _layer_checks(snapshot: _Data) -> dict[str, list[str]]:
    ledger = _index(snapshot.get(_LAYERS), "name")
    return {
        name: [check.text() for check in checks.items()]
        for name in LAYER_ORDER
        if name in ledger and (checks := ledger[name].get(_CHECKS)).value is not None
    }


def _unmeasured_checks(states: _Data, checks: Iterable[str]) -> dict[str, str]:
    reasons = {}
    for check in checks:
        record = states.get(check)
        state = record.get(_STATE).string() or _MISSING
        if state not in (_PASS, _FAIL):
            reasons[check] = record.get("reason").string() or state
    return reasons


def _snapshot_checks(snapshot: _Data, layers: dict[str, list[str]]) -> list[str]:
    reported = _index(snapshot.get(_CHECKS), "id")
    states = snapshot.get(_CHECK_STATES).object()
    layered = (check for checks in layers.values() for check in checks)
    return list(dict.fromkeys([*reported, *states, *layered]))


def _first_omission(omissions: dict[str, str], checks: Iterable[str]) -> str | None:
    return next((f"{check}: {omissions[check]}" for check in checks if check in omissions), None)


def _board_checks(snapshot: _Data) -> dict[str, Iterable[str]]:
    reports = _index(snapshot.get(_CHECKS), "id")
    graph = [
        identifier for identifier, report in reports.items()
        if report.get("adapter").string() == "module_graph"
    ]
    function_checks = dict.fromkeys(chain.from_iterable(
        file.get(_CRAP).object()
        for module in snapshot.get(_MODULES).items() for file in module.get("files").items()
    ))
    return {
        _LINES: (_INVENTORY,), _USES: graph, _USED_BY: graph, _UNTESTED: function_checks,
        _API: () if snapshot.get(_SURVEY).flag() else function_checks,
    }


def _board_omissions(
    snapshot: _Data, layers: dict[str, list[str]], omissions: dict[str, str],
) -> dict[str, str]:
    inputs = {
        **layers, **_board_checks(snapshot), _AT: omissions, _NEAR: omissions,
    }
    return {
        key: reason for key, checks in inputs.items()
        if (reason := _first_omission(omissions, checks)) is not None
    }


def _module_boards(snapshot: _Data) -> list[tuple[_Data, _Board]]:
    layers = _layer_checks(snapshot)
    omissions = _unmeasured_checks(snapshot.get(_CHECK_STATES), _snapshot_checks(snapshot, layers))
    unmeasured = _board_omissions(snapshot, layers, omissions)
    return [(module, _board(module, layers, unmeasured)) for module in snapshot.get(_MODULES).items()]


def _ranked_modules(boards: list[tuple[_Data, _Board]]) -> list[tuple[_Data, _Board]]:
    assigned = (pair for pair in boards if pair[0].get("assigned").flag() is not False)
    return sorted(assigned, key=lambda pair: _rank_key(pair[0].get("name").text(), pair[1]))


def _board_cell(
    text: str, value: int | float | None, source: _Data, *, label: str = "", omission: str | None = None,
) -> JsonObject:
    if omission is not None:
        return {"text": label + _DASH, "value": None, "reason": _plain(omission)}
    cell: JsonObject = {"text": label + text, "value": value}
    if value is None:
        recorded = source.get("reason").string() if isinstance(source.value, dict) else None
        cell["reason"] = _plain(recorded or "no value recorded")
    return cell


def _api_cell(module: _Data, board: _Board) -> JsonObject:
    public, functions = board.public, board.functions
    text = _MISSING if public is None else f"{public}/{functions}"
    value = None if public is None else public / max(functions, 1)
    cell = _board_cell(text, value, module.get(_PUBLIC_DEFINITIONS), label="API ",
                       omission=board.unmeasured.get(_API))
    return {**cell, "public": public, _FUNCTIONS: functions}


def _layer_cell(name: str, count: int | None, board: _Board) -> JsonObject:
    if name in board.unchecked_layers:
        return {"text": f"{name} {_NO_CHECK}", "value": None, "reason": "layer has no checks"}
    if (reason := board.unmeasured.get(name)) is not None:
        return {"text": f"{name} {_DASH}", "value": None, "reason": _plain(reason)}
    cell: JsonObject = {"text": f"{name} {_count(count, 'problem')}", "value": count}
    if count is None:
        cell["reason"] = "no layer count recorded"
    return cell


def _board_cells(module: _Data, board: _Board) -> JsonObject:
    headroom = module.get("headroom")
    cells: JsonObject = {
        _LINES: _board_cell(_count(board.lines, "line"), board.lines, module.get(_SIZE),
                           omission=board.unmeasured.get(_LINES)),
        _API: _api_cell(module, board),
    }
    for key, label, value in ((_USES, "uses", board.uses), (_USED_BY, "used by", board.used_by)):
        cells[key] = _board_cell(_count(value, "module"), value, module.get(key), label=f"{label} ",
                                 omission=board.unmeasured.get(key))
    cells.update({
        name: _layer_cell(name, count, board)
        for name, count in zip(LAYER_ORDER, board.problems, strict=True)
    })
    for key, value in ((_AT, board.at), (_NEAR, board.near), (_UNTESTED, board.untested)):
        cells[key] = _board_cell(_number(value), value, headroom.get(key), label=f"{key} ",
                                 omission=board.unmeasured.get(key))
    return cells


def board_column_definitions() -> list[JsonValue]:
    """Describe the board's columns in display order for map consumers."""
    return [{"key": key, "label": label, "meaning": meaning} for key, label, meaning in _BOARD_COLUMNS]


def _board_columns(cells: JsonObject) -> tuple[_Column, ...]:
    return tuple(
        ("value", field(mapping(cells[key], key)["text"], str, key)) for key, _, _ in _BOARD_COLUMNS
    )


def _module(view: _View, module: _Data, board: _Board | None, snapshot: _Data) -> None:
    name = module.get("name").text()
    files, lines = _module_size(module)
    if board is None:
        title = f"Not in a module ({_count(files, 'file')}, {_count(lines, 'line')})"
        body = view.row(("name", title), label=title, node={"module": name})
    else:
        title = _plain(name)
        count = f"({_count(files, 'file')})"
        metrics = _cells(module)
        board_cells = _board_cells(module, board)
        body = view.row(
            ("name", title), ("count", count), *_board_columns(board_cells), *_metric_columns(metrics),
            label=f"{title}  {count}", node={"module": name}, cells={**metrics, **board_cells},
        )
    for label, key in (("Uses", _USES), ("Used by", _USED_BY)):
        text = _LinkText(("name", label))
        _relations(text, module.get(key), "module")
        body.linked_line(text)
    _tree(body, module.get("tree"), snapshot, _index(module.get("files"), "path"))
    _node_findings(body, module.get(_FINDINGS))
    _node_evidence(body, module, (
        "name", "assigned", "files", "tree", "finding_counts", _FINDINGS, "metrics", _USES, _USED_BY,
    ))


def _guidance(view: _View, record: _Data) -> None:
    if record.value is None:
        view.line(("detail", f"Why: {_MISSING}"))
        view.line(("detail", f"Fix: {_MISSING}"))
        view.line(("detail", f"Do not: {_MISSING}"))
        return
    view.line(("detail", f"Why: {record.get('principle').text()}"))
    fixes = record.get("fixes")
    fix = " · ".join(f"{number}. {item.text()}" for number, item in enumerate(fixes.items(), 1))
    view.line(("detail", f"Fix: {_MISSING if fixes.value is None else fix}"))
    refusals = record.get("refused")
    refused = " · ".join(item.text() for item in refusals.items())
    view.line(("detail", f"Do not: {_MISSING if refusals.value is None else refused}"))


def _approach(view: _View, snapshot: _Data) -> None:
    general = snapshot.get(_GUIDANCE).get("general")
    order = general.get("order")
    if order.value is None:
        view.line(("detail", f"Order: {_MISSING}"), kind=_MISSING)
    else:
        body = view.row(("name", "Order:"), opened=True, inline=True)
        for number, item in enumerate(order.items(), 1):
            body.line(("detail", f"{number}. {item.text()}"))
    for label, key in (("Principles", "principles"), ("Never", "refused")):
        entries = general.get(key)
        if entries.value is None:
            view.line(("name", label), ("status", _MISSING))
        else:
            items = entries.items()
            body = view.row(("name", label), ("count", str(len(items))))
            for item in items:
                body.line(("detail", item.text()))


def _check_counts(record: _Data) -> tuple[str, str]:
    if record.value is None:
        return f"counts {_MISSING}", _MISSING
    counts = [record.get(key).integer() for key, _ in _FINDING_COUNTS]
    heading = " · ".join(
        _count(count, noun, plural)
        for count, (noun, plural) in zip(counts, _FINDING_COUNTS, strict=True)
        if count != 0
    )
    return heading or "0 findings", _check_count_detail(*counts)


def _check_count_detail(blocking: int | None, baselined: int | None, measurements: int | None) -> str:
    problems = None if blocking is None or baselined is None else blocking + baselined
    return (f"{_count(problems, 'problem')} · {_number(blocking)} blocking · "
            f"{_number(baselined)} baselined · {_count(measurements, _MEASUREMENT)}")


def _for_check(record: _Data, check: str) -> list[_Data]:
    return [item for item in record.items() if item.get("check").string() == check]


def _check_findings(view: _View, snapshot: _Data, check: str) -> None:
    located = snapshot.get(_CHECK_FINDINGS).get(check)
    unlocated = snapshot.get(_UNLOCATED_FINDINGS)
    if located.value is None:
        view.line(("name", "Located findings"), ("status", _MISSING))
    if unlocated.value is None:
        view.line(("name", "Unlocated findings"), ("status", _MISSING))
    problems, measurements = _partition(located.items() + _for_check(unlocated, check))
    _finding_rows(view, check, problems, measurements)


def _check_report(view: _View, report: _Data, reason: str | None) -> None:
    for key in ("execution", "outcome"):
        report.get(key).string()
    report.get("satisfied").flag()
    report_reason = report.get("reason").string()
    shown = ("id", "reason") if reason and report_reason == reason else ("id",)
    _evidence_fields(view, report, shown)


def _check_baselines(view: _View, snapshot: _Data, check: str) -> None:
    baselines = snapshot.get(_BASELINE_ENTRIES)
    _evidence(view, _BASELINE_ENTRIES_LABEL, _Data(
        None if baselines.value is None else [item.value for item in _for_check(baselines, check)],
        baselines.label,
    ))


def _check(view: _View, snapshot: _Data, check: str, report: _Data) -> None:
    state = snapshot.get(_CHECK_STATES).get(check)
    status, reason = state.get(_STATE).text(), state.get("reason").string()
    commit = state.get("judged_from").string()
    detail = " · ".join(filter(None, (reason, f"judged from {commit}" if commit else None)))
    heading_counts, body_counts = _check_counts(snapshot.get(_FINDING_TOTALS).get(check))
    body = view.row(
        ("status", status), ("name", check), ("count", heading_counts), ("detail", detail),
        kind=_status_kind(status, default="heading"), preview=0 if status == "pass" else 3,
    )
    adapter = report.get("adapter").string() or ""
    guidance = snapshot.get(_GUIDANCE).get("adapters").get(adapter)
    _guidance(body, guidance)
    body.line(("name", "Findings"), ("count", body_counts))
    _check_report(body, report, reason)
    _check_baselines(body, snapshot, check)
    _check_findings(body, snapshot, check)


def _ranked_node(row: _Data, location: str | None) -> _LocationNodeField:
    if not location:
        return {}
    for item in row.get(_FINDINGS).items():
        first = _first_location(item.get(_LOCATION), item.get(_LOCATIONS).items())
        if target := _location_node(first):
            return target
    if span := _RANKED_SPAN.match(location):
        return {"node": {"file": span[1], "line": int(span[2])}}
    return {"node": {"file": location}}


def _ranked(view: _View, rows: list[_Data]) -> None:
    for rank, row in enumerate(rows, 1):
        check = row.get("check").text()
        score = _number(row.get("churn_x_value").number())
        location = row.get(_LOCATION).string()
        display = location or "No source location"
        body = view.row(
            ("count", f"{rank:2}"), ("name", f"{check:16} {score:>8}"), ("detail", display),
            **_ranked_node(row, location),
        )
        _evidence_fields(body, row, (_FINDINGS,))


def _fix_first(view: _View, layer: _Data) -> None:
    rows = list(_top_items(layer))
    if rows:
        _ranked(view.row(("name", "Fix first:"), opened=True, inline=True), rows)


def _top_items(layer: _Data) -> Iterable[_Data]:
    for check in layer.get(_CHECKS).items():
        yield from check.get("top_items").items()


def _debt(debt: _Data) -> str:
    if isinstance(debt.value, dict):
        return debt.unavailable() or _MISSING
    return _number(debt.integer())


def _group_open(group: _Data) -> bool:
    clean = group.get("clean")
    if isinstance(clean.value, dict):
        clean.unavailable()
        return False
    return clean.flag() is False


def _group_columns(group: _Data) -> tuple[_Column, ...]:
    name = group.get("layer").string()
    if name is None:
        return (("name", "Not layered"), ("status", None), ("count", None))
    return (
        ("name", name), ("status", group.get("status").text()), ("count", f"debt {_debt(group.get('debt'))}"),
    )


def _group_checks(view: _View, checks: _Data, snapshot: _Data, reports: dict[str, _Data]) -> None:
    if checks.value is None:
        view.line(("name", "Checks"), ("status", _MISSING))
    for entry in checks.items():
        check = entry.text()
        _check(view, snapshot, check, reports.get(check, _Data(None, _CHECKS)))


def _group(
    view: _View, group: _Data, snapshot: _Data, reports: dict[str, _Data], active: _Data,
) -> None:
    checks = group.get(_CHECKS)
    identifiers = [check.text() for check in checks.items()]
    opened = _group_open(group)
    folded = {"folded_suffix": _plain("  ·  " + ", ".join(identifiers))} if identifiers else {}
    body = view.row(*_group_columns(group), opened=opened, **folded)
    _group_checks(body, checks, snapshot, reports)
    if active.value is not None and group.get("layer").string() == active.get("name").string():
        _fix_first(body, active)


def _groups(view: _View, snapshot: _Data) -> None:
    groups = snapshot.get(_CHECK_GROUPS)
    if groups.value is None:
        view.line(("name", "Check groups"), ("status", _MISSING))
    reports = _index(snapshot.get(_CHECKS), "id")
    plan = snapshot.get(_PLAN)
    layers = _index(plan.get(_LAYERS), "name")
    active = layers.get(plan.get(_ACTIVE_LAYER).text(), _Data(None, "plan.active_layer"))
    for group in groups.items():
        _group(view, group, snapshot, reports, active)


def _status_line(view: _View, label: str, *groups: str) -> None:
    view.line(("name", label), *(("value", group) for group in groups))


def _status_repository(view: _View, snapshot: _Data) -> None:
    dirty = snapshot.get(_DIRTY).flag()
    cleanliness = _MISSING if dirty is None else ("uncommitted changes" if dirty else "clean")
    revision = snapshot.get(_REVISION).string()
    revision_text = _MISSING if revision is None else f"revision {revision[:12]}"
    extent = {"full": "whole repository", "targeted": "changed files only"}
    _status_line(view, "Repository", snapshot.get(_REPOSITORY).text(), revision_text, cleanliness,
                 extent.get(snapshot.get(_SCOPE).text(), _MISSING))


def _status_result(
    view: _View, snapshot: _Data, states: _Data, checks: list[str], omissions: dict[str, str],
) -> None:
    if snapshot.get(_SURVEY).flag():
        _status_line(view, "Result", "survey only (no project policy)")
        return
    counts = Counter(states.get(check).get(_STATE).string() for check in checks)
    decision = snapshot.get(_DECISION).string()
    decision_name = (decision or "").replace("_", " ")
    failure = ("failed", decision_name, f"{counts[_FAIL]} of {len(checks)} checks failed")
    groups_by_decision = {
        None: (_MISSING,),
        "accepted": ("passed", f"all {counts[_PASS]} checks passed"),
        BLOCKED: failure,
        EXECUTION_ERROR: failure,
        REJECTED: failure,
    }
    groups = list(groups_by_decision.get(decision, ("passed", decision_name)))
    if omissions:
        groups.append(f"{len(omissions)} not measured")
    _status_line(view, "Result", *groups)


def _next_rank(item: _Data) -> tuple[int | float, str, str]:
    return (-(item.get("churn_x_value").number() or 0), item.get("check").text(), item.get(_SUBJECT).text())


def _status_next(view: _View, plan: _Data) -> None:
    active = plan.get(_ACTIVE_LAYER).string()
    if active is None:
        _status_line(view, "Next", "nothing measured to fix")
        return
    layers = _index(plan.get(_LAYERS), "name")
    items = sorted(_top_items(layers.get(active, _Data(None, "plan.active_layer"))), key=_next_rank)[:3]
    _status_line(view, "Next", f"fix {active} first", *(
        f"{item.get('check').text()} at {item.get(_LOCATION).string() or item.get(_SUBJECT).text()}"
        for item in items
    ))


def _layer_check_texts(states: _Data, members: dict[str, list[str]]) -> list[str]:
    texts = []
    for name in LAYER_ORDER:
        checks = members.get(name)
        if not checks:
            summary = _MISSING if checks is None else "no checks"
            texts.append(f"{name} {summary}")
            continue
        passed = sum(states.get(check).get(_STATE).string() == _PASS for check in checks)
        unmeasured = len(_unmeasured_checks(states, checks))
        suffix = f", {unmeasured} not measured" if unmeasured else ""
        texts.append(f"{name} {passed} of {len(checks)} passed{suffix}")
    return texts


def _total(values: list[int | None]) -> int | None:
    known = [value for value in values if value is not None]
    return sum(known) if len(known) == len(values) else None


def _layer_debt(totals: _Data, checks: list[str], omissions: dict[str, str]) -> str:
    counts = [
        None if check in omissions else _total([totals.get(check).get(kind).integer()
                                                for kind in (_BLOCKING, _BASELINED)])
        for check in checks
    ]
    return _debt_count(_known_total(counts), counts.count(None))


def _known_total(values: Iterable[int | None]) -> int | None:
    known = [value for value in values if value is not None]
    return sum(known) if known else None


def _debt_count(value: int | None, unmeasured: int) -> str:
    if value is None:
        return _DASH
    if unmeasured:
        return f"at least {value} ({unmeasured} not measured)"
    return str(value)


def _headroom_texts(
    boards: list[_Board], omissions: Collection[str], *, has_measured_checks: bool = True,
    untested_files: Sequence[int | None] = (),
) -> list[str]:
    at = near = None
    if has_measured_checks:
        at = _total([board.at for board in boards])
        near = _total([board.near for board in boards])
    untested = _known_total(untested_files or [board.untested for board in boards])
    return [
        f"{_debt_count(at, len(omissions))} at a limit",
        f"{_debt_count(near, len(omissions))} near a limit",
        f"{_debt_count(untested, untested_files.count(None))} untested functions",
    ]


def _problem_texts(snapshot: _Data, members: dict[str, list[str]], omissions: dict[str, str]) -> list[str]:
    totals = snapshot.get(_FINDING_TOTALS)
    return [
        f"{name} {_layer_debt(totals, members.get(name, []), omissions)}"
        for name in LAYER_ORDER
    ]


def _status_limits(view: _View, snapshot: _Data, checks: list[str], omissions: dict[str, str]) -> None:
    boards = _module_boards(snapshot)
    files = chain.from_iterable(module.get("files").items() for module, _ in boards)
    untested = [_integer_or_none(file.get("headroom").get(_UNTESTED)) for file in files]
    _status_line(view, "Limits", *_headroom_texts(
        [board for _, board in boards], omissions,
        has_measured_checks=len(checks) > len(omissions), untested_files=untested,
    ))


def _status(view: _View, snapshot: _Data) -> None:
    _status_repository(view, snapshot)
    members = _layer_checks(snapshot)
    states = snapshot.get(_CHECK_STATES)
    checks = _snapshot_checks(snapshot, members)
    omissions = _unmeasured_checks(states, checks)
    _status_result(view, snapshot, states, checks, omissions)
    _status_next(view, snapshot.get(_PLAN))
    if omissions:
        reason, _ = Counter(omissions.values()).most_common(1)[0]
        summary = f"{len(omissions)} of {len(checks)} checks, most often: {reason.splitlines()[0]}"
        _status_line(view, "Not measured", summary)
    _status_line(view, "Checks by layer", *_layer_check_texts(states, members))
    _status_line(view, "Problems by layer", *_problem_texts(snapshot, members, omissions))
    _status_limits(view, snapshot, checks, omissions)
    _status_line(view, "Meaning", "a pass means no measured violation; it does not prove the design is good")
    glossary = view.row(("name", "How to read this map"))
    for _, label, meaning in _GLOSSARY:
        glossary.line(("detail", f"{label}: {meaning}"))


def _checks(view: _View, snapshot: _Data) -> None:
    _groups(view, snapshot)
    _approach(view, snapshot)


def _row_module(text: _LinkText, name: _Data, modules: dict[str, _Data]) -> None:
    module = modules.get(name.text(), _Data(None, _MODULES))
    files, lines = _module_size(module)
    text.add_link("module", name.string())
    text.text += f" ({_count(files, 'file')}, {_count(lines, 'line')})  uses: "
    _relations(text, module.get(_USES), "module")


def _component(text: _LinkText, record: _Data, modules: dict[str, _Data]) -> None:
    names = record.items()
    if len(names) > 1:
        text.text += "cycle  "
    for index, name in enumerate(names):
        if index:
            text.text += "  |  "
        _row_module(text, name, modules)


def _isolated(view: _View, record: _Data) -> None:
    isolated = record.get("isolated")
    names = isolated.items()
    if isolated.value is None:
        view.line(("detail", f"No recorded dependencies: {_MISSING}"))
    elif names:
        body = view.row(("name", "No recorded dependencies:"), opened=True, inline=True)
        for name in names:
            text = _LinkText()
            text.add_link("module", name.string())
            body.linked_line(text, "name")


def _dependency_row(record: _Data, modules: dict[str, _Data]) -> _LinkText:
    components = record.get("components")
    text = _LinkText(("count", _number(record.get("row").integer())))
    if components.value is None:
        text.text += _MISSING
    for index, component in enumerate(components.items()):
        if index:
            text.text += "  ·  "
        _component(text, component, modules)
    return text


def _rows(view: _View, record: _Data, modules: dict[str, _Data]) -> None:
    body = view.row(("name", "Rows"), opened=True)
    if (unavailable := record.unavailable()) is not None:
        status, _, reason = unavailable.partition(": ")
        body.line(("status", status.capitalize()), ("detail", reason or _MISSING), kind=_status_kind(status))
        return
    rows = record.get("rows")
    if rows.value is None:
        body.line(("status", _MISSING))
    for row in rows.items():
        body.linked_line(_dependency_row(row, modules))
    _isolated(body, record)


def _coupling(view: _View, record: _Data) -> None:
    if (unavailable := record.unavailable()) is not None:
        view.line(("name", "History coupling pairs"), ("detail", unavailable))
        return
    entries = record.get("pairs")
    if entries.value is None:
        view.line(("name", "History coupling pairs"), ("status", _MISSING))
        return
    pairs = entries.items()
    body = view.row(("count", _count(len(pairs), "history coupling pair")))
    for pair in pairs:
        degree = _percent(pair.get("degree").number(), 0)
        shared = _number(pair.get("shared_revisions").integer())
        text = _LinkText(("value", f"{degree:>6}"), ("count", f"{shared:>4} shared"))
        text.add_link("file", pair.get("left").string())
        text.text += " ↔ "
        text.add_link("file", pair.get("right").string())
        body.linked_line(text)


def _structure(view: _View, snapshot: _Data) -> None:
    view.rows.append({"kind": "graph", "open": True})
    _rows(view, snapshot.get(_MODULE_ROWS), _index(snapshot.get(_MODULES), "name"))
    _coupling(view, snapshot.get(_COUPLING))
    _evidence(view, "Clone groups", snapshot.get(_CLONE_GROUPS))


def _public_names(view: _View, module: _Data) -> None:
    title = _plain(module.get("name").text())
    record = module.get(_PUBLIC_DEFINITIONS)
    if (unavailable := record.unavailable()) is not None:
        view.line(("name", title), ("detail", unavailable), kind=_status_kind(unavailable.partition(":")[0]))
        return
    names = ", ".join(item.text() for item in record.get("names").items()) or "none"
    count = _count(record.get("count").integer(), "public name")
    view.line(("name", title), ("count", count), ("detail", names))


def _design(view: _View, snapshot: _Data) -> None:
    _structure(view, snapshot)
    for module, _ in _ranked_modules(_module_boards(snapshot)):
        _public_names(view, module)


def _plan_reason(reason: _Data) -> str:
    count = reason.get("count").integer()
    description = reason.get("reason").text()
    if count == 0:
        return f"{reason.get('kind').text()}  {description}"
    singular = {
        "baseline entries": "baseline entry", "blocking findings": "blocking finding",
        "advisory findings": "advisory finding",
    }.get(description, description)
    return _count(count, singular, description)


def _plan_checks(view: _View, entries: _Data) -> None:
    if entries.value is None:
        view.line(("name", "Checks"), ("status", _MISSING))
    for entry in entries.items():
        count = _number(entry.get("count").integer())
        body = view.row(("name", entry.get("check").text()), ("count", f"({count})"))
        for reason in entry.get("reasons").items():
            body.line(("detail", _plan_reason(reason)))
        rows = entry.get("top_items").items()
        if rows:
            _ranked(body.row(("count", _count(len(rows), "top item"))), rows)


def _plan_layer(view: _View, layer: _Data, groups: dict[str, _Data], active: str | None) -> None:
    name, status = layer.get("name").text(), layer.get("status").text()
    group = groups.get(name, _Data(None, _CHECK_GROUPS))
    debt = _debt(group.get("debt"))
    body = view.row(("name", f"{name:18} {status:8} debt {debt}"), opened=name == active)
    _plan_checks(body, layer.get(_CHECKS))
    worklist = layer.get("worklist").items()
    if worklist:
        count = _count(len(worklist), "item")
        _ranked(body.row(("name", "Ranked worklist"), ("count", f"({count})")), worklist)


def _plan(view: _View, snapshot: _Data) -> None:
    plan = snapshot.get(_PLAN)
    if plan.value is None:
        view.line(("name", "Clean-up plan"), ("status", _MISSING))
        return
    body = view.row(("name", "Clean-up plan"))
    groups = _index(snapshot.get(_CHECK_GROUPS), "layer")
    active = plan.get(_ACTIVE_LAYER).string()
    for layer in plan.get(_LAYERS).items():
        _plan_layer(body, layer, groups, active)
    unlayered = plan.get("unlayered_checks")
    if unlayered.items():
        _plan_checks(body.row(("name", "Unlayered checks")), unlayered)
    _evidence(body, "Ranking churn", plan.get(_CHURN))


def _records(view: _View, snapshot: _Data) -> None:
    graph = snapshot.get("module_graph_edges")
    if isinstance(graph.value, dict):
        graph.unavailable()
    else:
        graph.items()
    _evidence(view, "Module graph edges", graph)
    for label, key in _RECORD_FIELDS:
        _evidence(view, label, snapshot.get(key))
    _evidence(view, "Classes", snapshot.get(_CLASSES))
    body = view.row(("name", "Run details"))
    body.line(("name", "Revision"), ("value", snapshot.get(_REVISION).text()))
    body.line(("name", "Diff base"), ("value", snapshot.get(_DIFF_BASE).get("commit").text()))
    _evidence(body, "Findings", snapshot.get(_FINDING_TOTALS))
    for key in _RUN_FIELDS:
        _evidence(body, key, snapshot.get(key))
    _evidence(view, "Layer ledger", snapshot.get(_LAYERS))
    _plan(view, snapshot)


def _modules(view: _View, snapshot: _Data) -> None:
    if snapshot.get(_MODULES).value is None:
        view.line(("status", _MISSING))
    boards = _module_boards(snapshot)
    for module, board in _ranked_modules(boards):
        _module(view, module, board, snapshot)
    for module, _ in boards:
        if module.get("assigned").flag() is False:
            _module(view, module, None, snapshot)


_SECTIONS = (
    ("1 Status", True, _status),
    ("2 Modules", True, _modules),
    ("3 Design", True, _design),
    ("4 Checks", False, _checks),
    ("5 Records", False, _records),
)


def build_map_rows(snapshot: JsonObject) -> list[JsonValue]:
    """Build the five row trees and add their shared layout table to the snapshot."""
    rows: list[JsonValue] = []
    layouts: JsonObject = {}
    view = _View(rows, layouts)
    record = _Data(snapshot, "snapshot")
    for number, (title, opened, render) in enumerate(_SECTIONS, 1):
        render(view.row(("name", title), opened=opened, node={"section": number}), record)
    _prune_empty(rows)
    snapshot["row_layouts"] = layouts
    return rows
