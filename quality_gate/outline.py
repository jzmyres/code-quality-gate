"""Render the rows of a saved repository map."""
from __future__ import annotations

from .json_input import JsonObject, JsonValue, array, field, load_json, mapping
from .policy import UsageError

_MISSING = "not measured"

_ACTIVE_LAYER = "active_layer"
_BASE = "base"
_BASELINED = "baselined"
_BASELINE_ENTRIES = "baseline_entries"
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
_CRAP = "crap"
_DECISION = "decision"
_DIFF_BASE = "diff_base"
_DIRTY = "dirty"
_END_LINE = "end_line"
_FINDINGS = "findings"
_FINDING_TOTALS = "finding_totals"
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
_PLAN = "plan"
_POLICY_DIFF_BASES = "policy_diff_bases"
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
_VALUE = "value"
_WIDENING_REASONS = "widening_reasons"

_BASELINE_ENTRIES_LABEL = "Baseline entries"
_UNLOCATED_FINDINGS_LABEL = "Unlocated findings"

_METRICS = (
    (_CRAP, "CRAP", None),
    ("complexity", "Complexity", None),
    ("coverage", "Coverage", 2),
    (_CHURN, "Churn", None),
    (_HOTSPOT, "Hotspot", None),
    (_FINDINGS, "Find", None),
    (_LINES, "Lines", None),
)
_FINDING_COUNTS = (
    (_BLOCKING, _BLOCKING), (_BASELINED, _BASELINED), (_MEASUREMENT, "measurements"),
)
_FINDING_METADATA = (
    _SUBJECT, _VALUE, _BOUND, _THRESHOLD, "baseline_reason", _COVERED_BY_BASELINE,
    _BLOCKING, _LOCATION, "expired", _LOCATIONS,
)
_NODE_EVIDENCE = (
    "ownership", "layer_debt", _SIZE, "public_definitions", "fan_in", _LINES, _CRAP,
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
_SNAPSHOT_TYPES = (
    (bool, (_SURVEY, _DIRTY)),
    (str, (_DECISION, _STATE, _SCOPE, _RESULT_SCOPE, _REVISION, "policy_sha256",
           _BASE, _RESOLVED_BASE, _DIFF_BASE, _ACTIVE_LAYER)),
    (dict, (_POLICY_DIFF_BASES, _GUIDANCE, _CLASSES, _FINDING_TOTALS, _PLAN,
            _UNREPORTED_FINDINGS, _HOTSPOT_FORMULA, _CHECK_STATES, _CHECK_FINDINGS,
            _MODULE_ROWS, _COUPLING)),
    (list, (_WIDENING_REASONS, "not_run", "not_measured", "failed_checks", _CHECKS,
            _UNLOCATED_FINDINGS, _UNRESOLVED_EDGES, _LAYERS, _CLONE_GROUPS, _BASELINE_ENTRIES,
            _INVENTORY, "edges", _MODULES, _CHECK_GROUPS)),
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


class _View:
    def __init__(self, lines: list[str] | None, depth: int | None, level: int, indent: int = 0) -> None:
        self.lines = lines
        self.depth = depth
        self.level = level
        self.indent = indent

    def line(self, text: str) -> None:
        if self.lines is not None:
            self.lines.append("  " * self.indent + _plain(text))

    def opens(self, *, default: bool) -> bool:
        return default if self.depth is None else self.level < self.depth

    def indented(self) -> _View:
        return _View(self.lines, self.depth, self.level, self.indent + 1)

    def row(self, title: str, *, opened: bool = False) -> _View:
        self.line(title)
        lines = self.lines if self.opens(default=opened) else None
        return _View(lines, self.depth, self.level + 1, self.indent + 1)


def _evidence_collection(view: _View, label: str, members: list[tuple[str, _Data]]) -> None:
    if not members:
        view.line(f"{label}  0")
        return
    body = view.row(f"{label}  ({len(members)})")
    if body.lines is not None:
        for key, member in members:
            _evidence(body, key, member)


def _evidence(view: _View, label: str, record: _Data) -> None:
    if isinstance(record.value, dict):
        status = record.value.get("status")
        if status in (_MISSING, "not applicable") and "reason" in record.value:
            view.line(f"{label}  {status}: {record.get('reason').text()}")
        else:
            _evidence_collection(view, label, record.entries())
    elif isinstance(record.value, list):
        _evidence_collection(view, label, [
            (str(index), item) for index, item in enumerate(record.items(), 1)
        ])
    else:
        view.line(f"{label}  {_scalar(record.value)}")


def _evidence_fields(view: _View, record: _Data, excluded: tuple[str, ...] = ()) -> None:
    for key, member in record.entries():
        if key not in excluded:
            _evidence(view, key, member)


def _index(record: _Data, key: str) -> dict[str, _Data]:
    return {item.get(key).text(): item for item in record.items()}


def _relations(record: _Data, collection: str, name: str) -> str:
    if (unavailable := record.unavailable()) is not None:
        return unavailable
    rows = record.get(collection)
    if rows.value is None:
        return _MISSING
    return ", ".join(
        f"{row.get(name).text()} {_number(row.get('count').integer())}" for row in rows.items()
    ) or "—"


def _shared(record: _Data) -> str:
    degree = _percent(record.get("degree").number(), 0)
    shared = _count(record.get("shared_revisions").integer(), "shared revision")
    return f"{record.get('path').text()} {degree}, {shared}"


def _changes(record: _Data) -> str:
    if (unavailable := record.unavailable()) is not None:
        return unavailable
    files = record.get("files")
    if files.value is None:
        return _MISSING
    return ", ".join(_shared(item) for item in files.items()) or "—"


def _metric(record: _Data, percent_scale: int | None) -> str:
    if (unavailable := record.unavailable()) is not None:
        return unavailable
    value = record.get(_VALUE).number()
    return _number(value) if percent_scale is None else _percent(value, percent_scale)


def _heading(name: str, node: _Data) -> str:
    metrics = node.get("metrics")
    values = (f"{label} {_metric(metrics.get(key), scale)}" for key, label, scale in _METRICS)
    return "  ".join((name, *values))


def _location(record: _Data) -> str:
    if record.value is None:
        return "No source location"
    path = record.get("path").text()
    start, end = record.get(_START_LINE).integer(), record.get(_END_LINE).integer()
    if start is None:
        return path
    return f"{path}:{start}" if end in (None, start) else f"{path}:{start}–{end}"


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


def _finding_heading(check: str, kind: str, finding: _Data, location: _Data) -> str:
    source = _location(location) if location.value is not None else ""
    subject = finding.get(_SUBJECT).string() or ""
    label = "" if subject == source else _without_path(subject, location)
    return "  ".join(filter(None, (kind, _measure_label(check, finding), source, label)))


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
        view.line("Measurement")
        detail = view.indented()
        for key, value in measurement.items():
            _evidence(detail, key, value)


def _finding_message(view: _View, finding: _Data) -> None:
    for label in ("code", "message"):
        if message := finding.get(label).string():
            view.line(f"{label.capitalize()}  {message}")


def _finding(view: _View, check: str, item: _Data) -> None:
    finding = item.get("finding")
    kind = item.get("kind").text()
    locations = item.get(_LOCATIONS).items()
    location = item.get(_LOCATION)
    if location.value is None:
        location = next(iter(locations), location)
    body = view.row(_finding_heading(check, kind, finding, location))
    covered = finding.get(_COVERED_BY_BASELINE).flag()
    body.line(f"Check  {check}")
    _finding_message(body, finding)
    body.line(f"Status  {kind}")
    baseline = True if kind == _BASELINED else bool(covered)
    body.line(f"Baseline covers finding  {_scalar(baseline)}")
    for span in locations or [location]:
        body.line(f"Source  {_location(span)}")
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
        body = view.row(_count(len(measurements), _MEASUREMENT))
        for item in measurements:
            _finding(body, check, item)


def _node_finding_group(view: _View, check: str, overlay: _Data) -> bool:
    if (unavailable := overlay.unavailable()) is not None:
        view.line(f"{check}  {unavailable}")
        return True
    entries = overlay.get("items")
    if entries.value is None:
        view.line(f"{check}  {_MISSING}")
        return True
    items = entries.items()
    if not items:
        return False
    problems, measurements = _partition(items)
    title = (f"{check}  {_count(len(problems), 'problem')}"
             f" · {_count(len(measurements), _MEASUREMENT)}")
    _finding_rows(view.row(title, opened=True), check, problems, measurements)
    return True


def _node_findings(view: _View, record: _Data) -> None:
    if record.value is None:
        view.line(f"Findings  {_MISSING}")
        return
    shown = [_node_finding_group(view, check, overlay) for check, overlay in record.entries()]
    if not any(shown):
        view.line("Findings  0")


def _node_details(view: _View, record: _Data, excluded: tuple[str, ...]) -> None:
    details = [(key, item) for key, item in record.entries() if key not in excluded]
    if details:
        body = view.row("Details")
        for key, value in details:
            _evidence(body, key, value)


def _node_evidence(view: _View, record: _Data, shown: tuple[str, ...] | None = None) -> None:
    body = view.row("Node evidence")
    for key in _NODE_EVIDENCE:
        if key in record.object():
            _evidence(body, key, record.get(key))
    if shown is not None:
        _node_details(view, record, (*shown, *_NODE_EVIDENCE))


def _file_applicability(view: _View, overlays: _Data) -> None:
    inapplicable = [check for check, overlay in overlays.entries()
                    if overlay.get("status").string() == "not applicable"]
    if inapplicable:
        view.line(f"Not applicable: {', '.join(inapplicable)}")


def _file_checks(view: _View, file: _Data, snapshot: _Data) -> None:
    classes = snapshot.get(_CLASSES)
    if (unavailable := classes.unavailable()) is not None:
        view.line(f"Checks  {unavailable}")
        return
    name = file.get("class").text()
    body = view.row(f"Checks  {name}")
    class_checks = classes.get("items").get(name).get(_CHECKS)
    states = snapshot.get(_CHECK_STATES)
    if class_checks.value is None:
        body.line(_MISSING)
    for check in class_checks.items():
        check_id = check.text()
        body.line(f"{check_id}  {states.get(check_id).get(_STATE).text()}")
    _file_applicability(body, file.get(_CRAP))


def _file(view: _View, name: str, file: _Data, snapshot: _Data, *, addressed: bool = False) -> None:
    body = view.row(_heading(name, file), opened=addressed)
    for label, key in (("Imports", "imports"), ("Imported by", "imported_by")):
        body.line(f"{label}  {_relations(file.get(key), 'files', 'path')}")
    body.line(f"Changes with  {_changes(file.get('changes_with'))}")
    functions = file.get("functions")
    if functions.value is None:
        body.line(f"Functions  {_MISSING}")
    for function in functions.items():
        function_view = body.row(_heading(function.get("name").text(), function))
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
        view.line(f"Tree  {_MISSING}")
    for child in children.items():
        name = child.get("name").text()
        if child.get("kind").string() == "folder":
            body = view.row(_heading(name, child))
            _tree(body, child.get("children"), snapshot, files)
            body.line("Folder  Derived from file paths")
        else:
            path = child.get("path").text()
            _file(view, name, files.get(path, _Data(None, child.label)), snapshot)


def _module_size(module: _Data) -> tuple[int | None, int | None]:
    size = module.get(_SIZE)
    return size.get("files").integer(), size.get(_LINES).integer()


def _module(view: _View, module: _Data, snapshot: _Data, *, addressed: bool = False) -> None:
    name = module.get("name").text()
    files, _ = _module_size(module)
    title = f"{name}  ({_number(files)} files)"
    body = view.row(_heading(title, module), opened=addressed)
    body.line(f"Uses  {_relations(module.get('uses'), _MODULES, 'module')}")
    body.line(f"Used by  {_relations(module.get('used_by'), _MODULES, 'module')}")
    _tree(body, module.get("tree"), snapshot, _index(module.get("files"), "path"))
    _node_findings(body, module.get(_FINDINGS))
    _node_evidence(body, module, (
        "name", "files", "tree", "finding_counts", _FINDINGS, "metrics", "uses", "used_by",
    ))


def _guidance(view: _View, record: _Data) -> None:
    if record.value is None:
        view.line(f"Why: {_MISSING}")
        view.line(f"Fix: {_MISSING}")
        view.line(f"Do not: {_MISSING}")
        return
    view.line(f"Why: {record.get('principle').text()}")
    fixes = record.get("fixes")
    fix = " · ".join(f"{number}. {item.text()}" for number, item in enumerate(fixes.items(), 1))
    view.line(f"Fix: {_MISSING if fixes.value is None else fix}")
    refusals = record.get("refused")
    refused = " · ".join(item.text() for item in refusals.items())
    view.line(f"Do not: {_MISSING if refusals.value is None else refused}")


def _approach(view: _View, snapshot: _Data) -> None:
    general = snapshot.get(_GUIDANCE).get("general")
    order = general.get("order")
    view.line(f"Order: {_MISSING}" if order.value is None else "Order:")
    for number, item in enumerate(order.items(), 1):
        view.indented().line(f"{number}. {item.text()}")
    for label, key in (("Principles", "principles"), ("Never", "refused")):
        entries = general.get(key)
        if entries.value is None:
            view.line(f"{label}  {_MISSING}")
        else:
            items = entries.items()
            body = view.row(f"{label}  {len(items)}")
            for item in items:
                body.line(item.text())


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
        view.line(f"Located findings  {_MISSING}")
    if unlocated.value is None:
        view.line(f"Unlocated findings  {_MISSING}")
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
    heading_counts, body_counts = _check_counts(snapshot.get(_FINDING_TOTALS).get(check))
    suffix = f" — {reason}" if reason else ""
    body = view.row(f"{status}  {check}  {heading_counts}{suffix}")
    adapter = report.get("adapter").string() or ""
    guidance = snapshot.get(_GUIDANCE).get("adapters").get(adapter)
    if status == "pass":
        _guidance(body, guidance)
    elif view.opens(default=True):
        _guidance(view.indented(), guidance)
    body.line(f"Findings  {body_counts}")
    _check_report(body, report, reason)
    _check_baselines(body, snapshot, check)
    _check_findings(body, snapshot, check)


def _ranked(view: _View, rows: list[_Data]) -> None:
    for rank, row in enumerate(rows, 1):
        check = row.get("check").text()
        score = _number(row.get("churn_x_value").number())
        location = row.get(_LOCATION).string() or "No source location"
        body = view.row(f"{rank:2}  {check:16} {score:>8}  {location}")
        _evidence_fields(body, row, (_FINDINGS,))


def _fix_first(view: _View, layer: _Data) -> None:
    rows = [item for check in layer.get(_CHECKS).items() for item in check.get("top_items").items()]
    if rows:
        view.line("Fix first:")
        _ranked(view.indented(), rows)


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


def _group_heading(view: _View, group: _Data, checks: list[str], *, opened: bool) -> str:
    name = group.get("layer").string()
    title = "Not layered"
    if name is not None:
        title = f"{name}  {group.get('status').text()}  debt {_debt(group.get('debt'))}"
    if checks and not view.opens(default=opened):
        title += "  ·  " + ", ".join(checks)
    return title


def _group_checks(view: _View, checks: _Data, snapshot: _Data, reports: dict[str, _Data]) -> None:
    if checks.value is None:
        view.line(f"Checks  {_MISSING}")
    for entry in checks.items():
        check = entry.text()
        _check(view, snapshot, check, reports.get(check, _Data(None, _CHECKS)))


def _group(
    view: _View, group: _Data, snapshot: _Data, reports: dict[str, _Data], active: _Data,
) -> None:
    checks = group.get(_CHECKS)
    identifiers = [check.text() for check in checks.items()]
    opened = _group_open(group)
    body = view.row(_group_heading(view, group, identifiers, opened=opened), opened=opened)
    _group_checks(body, checks, snapshot, reports)
    if active.value is not None and group.get("layer").string() == active.get("name").string():
        _fix_first(body, active)


def _groups(view: _View, snapshot: _Data) -> None:
    groups = snapshot.get(_CHECK_GROUPS)
    if groups.value is None:
        view.line(f"Check groups  {_MISSING}")
    reports = _index(snapshot.get(_CHECKS), "id")
    plan = snapshot.get(_PLAN)
    layers = _index(plan.get(_LAYERS), "name")
    active = layers.get(plan.get(_ACTIVE_LAYER).text(), _Data(None, "plan.active_layer"))
    for group in groups.items():
        _group(view, group, snapshot, reports, active)


def _verdict(view: _View, snapshot: _Data) -> None:
    survey = snapshot.get(_SURVEY).flag()
    view.line("Survey (no project policy)" if survey else "Quality gate run")
    decision = "survey"
    if not survey:
        decision = f"{snapshot.get(_DECISION).text()}  ·  tree {snapshot.get(_STATE).text()}"
    dirty = snapshot.get(_DIRTY).flag()
    cleanliness = _MISSING if dirty is None else ("dirty" if dirty else "clean")
    revision = snapshot.get(_REVISION).string()
    revision_text = _MISSING if revision is None else revision[:12]
    view.line(f"{decision}  ·  {snapshot.get(_SCOPE).text()} scope  ·  {cleanliness}  ·  {revision_text}")
    _groups(view, snapshot)
    _approach(view, snapshot)


def _row_module(name: str, modules: dict[str, _Data]) -> str:
    module = modules.get(name, _Data(None, _MODULES))
    files, lines = _module_size(module)
    uses = _relations(module.get("uses"), _MODULES, "module")
    return f"{name} ({_count(files, 'file')}, {_count(lines, 'line')})  uses: {uses}"


def _component(record: _Data, modules: dict[str, _Data]) -> str:
    names = record.items()
    return ("cycle  " if len(names) > 1 else "") + "  |  ".join(
        _row_module(name.text(), modules) for name in names
    )


def _isolated(view: _View, record: _Data) -> None:
    isolated = record.get("isolated")
    names = isolated.items()
    if isolated.value is None:
        view.line(f"No recorded dependencies: {_MISSING}")
    elif names:
        view.line("No recorded dependencies:")
        for name in names:
            view.indented().line(name.text())


def _dependency_row(record: _Data, modules: dict[str, _Data]) -> str:
    components = record.get("components")
    members = "  ·  ".join(_component(component, modules) for component in components.items())
    return f"{_number(record.get('row').integer())}  {members if components.value is not None else _MISSING}"


def _rows(view: _View, record: _Data, modules: dict[str, _Data]) -> None:
    body = view.row("Rows", opened=True)
    if (unavailable := record.unavailable()) is not None:
        status, _, reason = unavailable.partition(": ")
        body.line(f"{status.capitalize()}  {reason or _MISSING}")
        return
    rows = record.get("rows")
    if rows.value is None:
        body.line(_MISSING)
    for row in rows.items():
        body.line(_dependency_row(row, modules))
    _isolated(body, record)


def _coupling(view: _View, record: _Data) -> None:
    if (unavailable := record.unavailable()) is not None:
        view.line(f"History coupling pairs  {unavailable}")
        return
    entries = record.get("pairs")
    if entries.value is None:
        view.line(f"History coupling pairs  {_MISSING}")
        return
    pairs = entries.items()
    body = view.row(_count(len(pairs), "history coupling pair"))
    for pair in pairs:
        degree = _percent(pair.get("degree").number(), 0)
        shared = _number(pair.get("shared_revisions").integer())
        left, right = pair.get("left").text(), pair.get("right").text()
        body.line(f"{degree:>6}  {shared:>4} shared  {left} ↔ {right}")


def _structure(view: _View, snapshot: _Data) -> None:
    view.line("Graph needs a graphical frame")
    _rows(view, snapshot.get(_MODULE_ROWS), _index(snapshot.get(_MODULES), "name"))
    _coupling(view, snapshot.get(_COUPLING))
    _evidence(view, "Clone groups", snapshot.get(_CLONE_GROUPS))
    view.line("History  not measured: kept by the editor")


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
        view.line(f"Checks  {_MISSING}")
    for entry in entries.items():
        body = view.row(f"{entry.get('check').text()}  ({_number(entry.get('count').integer())})")
        for reason in entry.get("reasons").items():
            body.line(_plan_reason(reason))
        rows = entry.get("top_items").items()
        if rows:
            _ranked(body.row(_count(len(rows), "top item")), rows)


def _plan_layer(view: _View, layer: _Data, groups: dict[str, _Data], active: str | None) -> None:
    name, status = layer.get("name").text(), layer.get("status").text()
    group = groups.get(name, _Data(None, _CHECK_GROUPS))
    debt = _debt(group.get("debt"))
    body = view.row(f"{name:18} {status:8} debt {debt}", opened=name == active)
    _plan_checks(body, layer.get(_CHECKS))
    worklist = layer.get("worklist").items()
    if worklist:
        _ranked(body.row(f"Ranked worklist  ({_count(len(worklist), 'item')})"), worklist)


def _plan(view: _View, snapshot: _Data) -> None:
    plan = snapshot.get(_PLAN)
    if plan.value is None:
        view.line(f"Clean-up plan  {_MISSING}")
        return
    body = view.row("Clean-up plan")
    groups = _index(snapshot.get(_CHECK_GROUPS), "layer")
    active = plan.get(_ACTIVE_LAYER).string()
    for layer in plan.get(_LAYERS).items():
        _plan_layer(body, layer, groups, active)
    unlayered = plan.get("unlayered_checks")
    if unlayered.items():
        _plan_checks(body.row("Unlayered checks"), unlayered)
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
    body = view.row("Run details")
    body.line(f"Revision  {snapshot.get(_REVISION).text()}")
    body.line(f"Diff base  {snapshot.get(_DIFF_BASE).text()}")
    _evidence(body, "Findings", snapshot.get(_FINDING_TOTALS))
    for key in _RUN_FIELDS:
        _evidence(body, key, snapshot.get(key))
    _evidence(view, "Layer ledger", snapshot.get(_LAYERS))
    _plan(view, snapshot)


def _modules(view: _View, snapshot: _Data) -> None:
    modules = snapshot.get(_MODULES)
    if modules.value is None:
        view.line(_MISSING)
    for module in modules.items():
        _module(view, module, snapshot)


_SECTIONS = (
    ("1 Verdict and next steps", True, _verdict),
    ("2 Structure", True, _structure),
    ("3 Modules", True, _modules),
    ("4 Records", False, _records),
)


def _sections(lines: list[str], snapshot: _Data, section: int | None, depth: int | None) -> None:
    for number, (title, opened, render) in enumerate(_SECTIONS, 1):
        addressed = number == section
        visible = section is None or addressed
        view = _View(lines if visible else None, depth, 0 if addressed else 1)
        render(view.row(title, opened=addressed or opened), snapshot)


def _addressed_file(
    view: _View, snapshot: _Data, modules: dict[str, _Data], path: str,
) -> None:
    for module in modules.values():
        for file in module.get("files").items():
            if file.get("path").string() == path:
                _file(view, path, file, snapshot, addressed=True)
                return
    raise UsageError(f"outline: unknown file {path!r}; expected a path listed under 3 Modules")


def _render(
    snapshot: _Data, section: int | None, module: str | None, file: str | None, depth: int | None,
) -> list[str]:
    lines: list[str] = []
    view = _View(lines, depth, 0)
    if module is not None:
        modules = _index(snapshot.get(_MODULES), "name")
        if module not in modules:
            raise UsageError(f"outline: unknown module {module!r}; expected one of: {', '.join(modules)}")
        _module(view, modules[module], snapshot, addressed=True)
    elif file is not None:
        _addressed_file(view, snapshot, _index(snapshot.get(_MODULES), "name"), file)
    else:
        _sections(lines, snapshot, section, depth)
    return lines


def _snapshot(source: str) -> _Data:
    snapshot = mapping(load_json(source), "snapshot")
    schema = snapshot.get("schema")
    if schema != "repo-map/1":
        raise ValueError(f"schema: expected repo-map/1, got {schema!r}")
    for expected, keys in _SNAPSHOT_TYPES:
        for key in keys:
            if (value := snapshot.get(key)) is not None:
                field(value, expected, key)
    return _Data(snapshot, "snapshot")


def command_outline(
    path: str, section: int | None, module: str | None, file: str | None, depth: int | None,
) -> int:
    """Print a saved map from the root or from the selected section, module or file."""
    if depth is not None and depth < 1:
        raise UsageError(f"outline: --depth must be at least 1, got {depth}")
    try:
        with open(path, encoding="utf-8") as source:
            snapshot = _snapshot(source.read())
        lines = _render(snapshot, section, module, file, depth)
    except (OSError, ValueError, RecursionError) as error:
        raise UsageError(f"outline: {path}: {error}") from error
    print("\n".join(lines))
    return 0
