"""Print the saved rows of a repository map."""
from __future__ import annotations

from collections.abc import Iterator

from .json_input import JsonObject, JsonValue, array, field, load_json, mapping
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
            "inventory", "edges", "modules", "check_groups", "board_columns")),
)


def _children(row: JsonObject) -> list[JsonObject]:
    return [mapping(child, "row") for child in array(row.get("children", []), "children")]


def _snapshot_rows(source: str) -> tuple[list[JsonObject], JsonObject]:
    snapshot = mapping(load_json(source), "snapshot")
    schema = snapshot.get("schema")
    if schema != "repo-map/3":
        raise ValueError(f"schema: expected repo-map/3, got {schema!r}")
    for expected, keys in _SNAPSHOT_TYPES:
        for key in keys:
            if (value := snapshot.get(key)) is not None:
                field(value, expected, key)
    rows = [mapping(row, "row") for row in array(snapshot.get("rows"), "rows")]
    return rows, mapping(snapshot.get("row_layouts", {}), "row_layouts")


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
    modules = _section(rows, 2)
    if module is not None:
        return _module_row(modules, module)
    path = _node_row(list(_descendants(modules)), {"file": file})
    if path is None:
        raise UsageError(f"outline: unknown file {file!r}; expected a path listed under 2 Modules")
    return path


def _opened(row: JsonObject, level: int, depth: int | None) -> bool:
    if level == 0 or row.get("inline") is True:
        return True
    return field(row.get("open"), bool, "row.open") if depth is None else level < depth


def _plain_column_text(kind: JsonValue, roles: list[JsonValue], parts: list[str]) -> str:
    if kind == "finding":
        return "  ".join(filter(None, parts))
    if roles == ["name", "status", "count"] and parts[1:] == ["", ""]:
        return parts[0]
    return "  ".join(parts)


def _column_text(row: JsonObject, layouts: JsonObject) -> str:
    parts = [field(column, str, "row.columns[]") for column in array(row["columns"], "row.columns")]
    layout = field(row.get("layout"), str, "row.layout")
    roles = array(layouts.get(layout), f"row_layouts.{layout}")
    if "preview" in row and roles[-1:] == ["detail"] and parts:
        *heading, reason = parts
        return "  ".join(heading) + (f" — {reason}" if reason else "")
    return _plain_column_text(row.get("kind"), roles, parts)


def _text(row: JsonObject, layouts: JsonObject, *, addressed: bool, opened: bool) -> str:
    if addressed and "addressed_text" in row:
        return field(row["addressed_text"], str, "row.addressed_text")
    text = _column_text(row, layouts) if "columns" in row else field(row.get("text"), str, "row.text")
    if not opened:
        text += field(row.get("folded_suffix", ""), str, "row.folded_suffix")
    return text


def _visible_children(row: JsonObject, depth: int | None, *, opened: bool) -> list[JsonObject]:
    if opened:
        return _children(row)
    preview = field(row.get("preview", 0), int, "row.preview") if depth is None else 0
    return _children(row)[:preview]


def _lines(
    row: JsonObject, layouts: JsonObject, indent: int, level: int, depth: int | None,
) -> Iterator[str]:
    if row.get("kind") == "graph":
        return
    opened = _opened(row, level, depth)
    yield "  " * indent + _text(row, layouts, addressed=level == 0, opened=opened)
    child_level = level if row.get("inline") is True else level + 1
    for child in _visible_children(row, depth, opened=opened):
        yield from _lines(child, layouts, indent + 1, child_level, depth)


def _render(
    rows: list[JsonObject], layouts: JsonObject,
    address: tuple[int | None, str | None, str | None], depth: int | None,
) -> list[str]:
    if address != (None, None, None):
        return list(_lines(_addressed_row(rows, *address), layouts, 0, 0, depth))
    return [line for row in rows for line in _lines(row, layouts, 0, 1, depth)]


def command_outline(
    path: str, section: int | None, module: str | None, file: str | None, depth: int | None,
) -> int:
    """Print a saved map from the root or from the selected section, module or file."""
    if depth is not None and depth < 1:
        raise UsageError(f"outline: --depth must be at least 1, got {depth}")
    try:
        with open(path, encoding="utf-8") as source:
            rows, layouts = _snapshot_rows(source.read())
        lines = _render(rows, layouts, (section, module, file), depth)
    except (OSError, ValueError, RecursionError) as error:
        raise UsageError(f"outline: {path}: {error}") from error
    print("\n".join(lines))
    return 0
