"""Print the saved rows of a repository map."""
from __future__ import annotations

from collections.abc import Iterator

from .json_input import JsonObject, array, field, load_json, mapping
from .policy import UsageError

_SNAPSHOT_TYPES = (
    (bool, ("survey", "dirty")),
    (str, ("decision", "state", "scope", "result_scope", "revision", "policy_sha256",
           "base", "resolved_base", "active_layer")),
    (dict, ("diff_base", "policy_diff_bases", "guidance", "classes", "finding_totals", "plan",
            "unreported_findings", "hotspot_formula", "check_states", "check_findings",
            "module_rows", "coupling")),
    (list, ("widening_reasons", "not_run", "not_measured", "failed_checks", "checks",
            "unlocated_findings", "unresolved_edges", "layers", "clone_groups", "baseline_entries",
            "inventory", "edges", "modules", "check_groups")),
)


def _children(row: JsonObject) -> list[JsonObject]:
    return [mapping(child, "row") for child in array(row.get("children", []), "children")]


def _snapshot_rows(source: str) -> list[JsonObject]:
    snapshot = mapping(load_json(source), "snapshot")
    schema = snapshot.get("schema")
    if schema != "repo-map/1":
        raise ValueError(f"schema: expected repo-map/1, got {schema!r}")
    for expected, keys in _SNAPSHOT_TYPES:
        for key in keys:
            if (value := snapshot.get(key)) is not None:
                field(value, expected, key)
    return [mapping(row, "row") for row in array(snapshot.get("rows"), "rows")]


def _node_row(rows: list[JsonObject], node: JsonObject) -> JsonObject | None:
    return next((row for row in rows if row.get("node") == node), None)


def _descendants(row: JsonObject) -> Iterator[JsonObject]:
    for child in _children(row):
        yield child
        yield from _descendants(child)


def _section(rows: list[JsonObject], section: int) -> JsonObject:
    row = _node_row(rows, {"section": section})
    if row is None:
        raise ValueError(f"rows: missing section {section}")
    return row


def _module_name(row: JsonObject) -> str:
    return field(mapping(row.get("node"), "node").get("module"), str, "node.module")


def _module_row(section: JsonObject, name: str) -> JsonObject:
    children = _children(section)
    row = _node_row(children, {"module": name})
    if row is None:
        names = ", ".join(_module_name(child) for child in children if "node" in child)
        raise UsageError(f"outline: unknown module {name!r}; expected one of: {names}")
    return row


def _addressed_row(
    rows: list[JsonObject], section: int | None, module: str | None, file: str | None,
) -> JsonObject:
    if section is not None:
        return _section(rows, section)
    modules = _section(rows, 3)
    if module is not None:
        return _module_row(modules, module)
    path = _node_row(list(_descendants(modules)), {"file": file})
    if path is None:
        raise UsageError(f"outline: unknown file {file!r}; expected a path listed under 3 Modules")
    return path


def _opened(row: JsonObject, level: int, depth: int | None) -> bool:
    if level == 0 or row.get("inline") is True:
        return True
    return field(row.get("open"), bool, "row.open") if depth is None else level < depth


def _text(row: JsonObject, *, addressed: bool, opened: bool) -> str:
    if addressed and "addressed_text" in row:
        return field(row["addressed_text"], str, "row.addressed_text")
    text = field(row.get("text"), str, "row.text")
    if not opened:
        text += field(row.get("folded_suffix", ""), str, "row.folded_suffix")
    return text


def _visible_children(row: JsonObject, depth: int | None, *, opened: bool) -> list[JsonObject]:
    if opened:
        return _children(row)
    preview = field(row.get("preview", 0), int, "row.preview") if depth is None else 0
    return _children(row)[:preview]


def _lines(
    row: JsonObject, indent: int, level: int, depth: int | None,
) -> Iterator[str]:
    if row.get("kind") == "graph":
        return
    opened = _opened(row, level, depth)
    yield "  " * indent + _text(row, addressed=level == 0, opened=opened)
    child_level = level if row.get("inline") is True else level + 1
    for child in _visible_children(row, depth, opened=opened):
        yield from _lines(child, indent + 1, child_level, depth)


def _render(
    rows: list[JsonObject], section: int | None, module: str | None, file: str | None, depth: int | None,
) -> list[str]:
    if section is not None or module is not None or file is not None:
        return list(_lines(_addressed_row(rows, section, module, file), 0, 0, depth))
    return [line for row in rows for line in _lines(row, 0, 1, depth)]


def command_outline(
    path: str, section: int | None, module: str | None, file: str | None, depth: int | None,
) -> int:
    """Print a saved map from the root or from the selected section, module or file."""
    if depth is not None and depth < 1:
        raise UsageError(f"outline: --depth must be at least 1, got {depth}")
    try:
        with open(path, encoding="utf-8") as source:
            rows = _snapshot_rows(source.read())
        lines = _render(rows, section, module, file, depth)
    except (OSError, ValueError, RecursionError) as error:
        raise UsageError(f"outline: {path}: {error}") from error
    print("\n".join(lines))
    return 0
