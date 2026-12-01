"""Project repository map evidence into CodeCharta's cc.json 2.1 format."""
from __future__ import annotations

import hashlib
import json
import sys
import unicodedata
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from typing import NotRequired, TypedDict

from .gate_result import CHURN_FIELDS
from .json_input import array, field, mapping


def _node_id(kind: str, canonical_path: str) -> str:
    key = unicodedata.normalize("NFC", kind + canonical_path).encode("utf-8")
    return hashlib.sha256(key).hexdigest()[:16]


def _checksum(files: Sequence[Mapping[str, object]], lenses: Mapping[str, object]) -> str:
    body = json.dumps({"files": files, "lenses": lenses}, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)
    return hashlib.md5(body.encode("utf-8"), usedforsecurity=False).hexdigest()


def _path_segments(path: str) -> list[str]:
    try:
        path.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"path {path!r} is not valid UTF-8") from error
    segments = path.split("/")
    if "" in segments:
        raise ValueError(f"path {path!r} has an empty segment")
    return segments


class _TreeNode(TypedDict):
    id: str
    name: str
    type: str
    children: NotRequired[list[_TreeNode]]


class _FileTree:
    def __init__(self) -> None:
        self.root: _TreeNode = {
            "id": _node_id("Folder", "/"),
            "name": "root",
            "type": "Folder",
            "children": [],
        }
        self.files: dict[str, str] = {}
        self._folders = {"": self.root}
        self._paths = {self.root["id"]: "/"}

    def _node(self, parent: _TreeNode, kind: str, path: str, name: str) -> _TreeNode:
        identifier = _node_id(kind, "/" + path)
        if identifier in self._paths:
            original = self._paths[identifier]
            raise ValueError(f"path {path!r} shares a CodeCharta node ID with {original!r}")
        self._paths[identifier] = path
        node: _TreeNode = {"id": identifier, "name": name, "type": kind}
        parent["children"].append(node)
        return node

    def add(self, path: str) -> str:
        *directories, name = _path_segments(path)
        parent = self.root
        prefix = []
        for directory in directories:
            prefix.append(directory)
            key = "/".join(prefix)
            if key not in self._folders:
                folder = self._node(parent, "Folder", key, directory)
                folder["children"] = []
                self._folders[key] = folder
            parent = self._folders[key]
        identifier = self._node(parent, "File", path, name)["id"]
        self.files[path] = identifier
        return identifier


type _Record = dict[str, object]
type _Metrics = dict[str, int | float]


def _objects(value: object, label: str) -> list[_Record]:
    return [mapping(row, label) for row in array(value, label)]


def _object(record: Mapping[str, object], name: str) -> _Record:
    return mapping(record[name], name)


def _text(record: Mapping[str, object], name: str) -> str:
    return field(record[name], str, name)


def _number(record: Mapping[str, object], name: str) -> int | float:
    value = record[name]
    if not isinstance(value, (int, float)):
        raise ValueError(f"{name}: expected a number")
    return value


def _measured_functions(functions: list[_Record]) -> Iterator[list[_Record]]:
    for function in functions:
        rows = []
        for value in _object(function, "crap").values():
            row = mapping(value, "CRAP overlay")
            if row["status"] == "measured":
                rows.append(row)
        if rows:
            yield rows


def _function_metrics(functions: list[_Record]) -> _Metrics:
    metrics: _Metrics = {"function_count": len(functions)} if functions else {}
    scores, coverages = [], []
    complexity = 0
    for rows in _measured_functions(functions):
        complexity += field(_object(rows[0], "measurement")["cc"], int, "complexity")
        for row in rows:
            scores.append(_number(row, "value"))
            coverages.append(_number(_object(row, "measurement"), "coverage"))
    if scores:
        metrics.update(crap=max(scores), complexity=complexity, coverage=min(coverages))
    return metrics


def _finding_count(items: list[_Record]) -> int:
    """Count a finding once even when it has several locations in this file."""
    return len({json.dumps(row["finding"], sort_keys=True) for row in items})


def _file_metrics(file: _Record) -> _Metrics:
    metrics = _function_metrics(_objects(file["functions"], "functions"))
    for check, value in _object(file, "findings").items():
        row = mapping(value, "finding overlay")
        if row["status"] == "measured":
            metrics[f"findings.{check}"] = _finding_count(_objects(row["items"], "items"))
    churn, hotspot = _object(file, "churn"), _object(file, "hotspot")
    if churn["status"] == "measured":
        metrics.update({f"churn.{key}": _number(churn, key) for key in CHURN_FIELDS})
    if hotspot["status"] == "measured":
        metrics["hotspot"] = _number(hotspot, "score")
    return metrics


def _dependency_edge(edge: _Record) -> tuple[str, str, int]:
    if edge["source"] == "history":
        return (
            _text(edge, "left"),
            _text(edge, "right"),
            field(edge["shared_revisions"], int, "shared revisions"),
        )
    return _text(edge, "from"), _text(edge, "to"), field(edge["count"], int, "count")


def _omission_reason(source: str, missing: set[str], modules: set[str]) -> str:
    if source == "history":
        return "absent files"
    return "module endpoints" if missing & modules else "unresolved targets"


def _dependencies(snapshot: Mapping[str, object], files: dict[str, str]) -> tuple[_Record, dict[str, int]]:
    modules = {_text(module, "name") for module in _objects(snapshot["modules"], "modules")}
    omitted = {
        "module endpoints": 0,
        "unresolved targets": len(array(snapshot["unresolved_edges"], "unresolved edges")),
        "absent files": 0,
    }
    pairs: dict[tuple[str, str], Counter[str]] = {}
    types = {}
    for edge in _objects(snapshot["edges"], "edges"):
        left, right, count = _dependency_edge(edge)
        source = _text(edge, "source")
        missing = {left, right} - files.keys()
        if missing:
            for path in sorted(missing - modules):
                _path_segments(path)
            omitted[_omission_reason(source, missing, modules)] += 1
            continue
        pairs.setdefault((files[left], files[right]), Counter())[source] += count
        types[source] = "absolute"
    edges = [{"fromId": left, "toId": right, "attributes": dict(attributes)}
             for (left, right), attributes in pairs.items()]
    return {"edges": edges, "attributeTypes": types}, omitted


def _dependency_lens(snapshot: Mapping[str, object], dependency: _Record) -> dict[str, _Record]:
    graph_edges = snapshot.get("module_graph_edges")
    if not isinstance(graph_edges, dict):
        return {"dependency": dependency}
    print(f"map: CodeCharta module graph edges not measured ({graph_edges['reason']})", file=sys.stderr)
    return {"dependency": dependency} if snapshot["edges"] else {}


def export(snapshot: Mapping[str, object], project_name: str) -> tuple[_Record, dict[str, int]]:
    """Return the CodeCharta document and counts of omitted snapshot edge rows."""
    tree = _FileTree()
    files = [file for module in _objects(snapshot["modules"], "modules")
             for file in _objects(module["files"], "files")]
    attributes, types = {}, {}
    for file in sorted(files, key=lambda row: _text(row, "path")):
        identifier = tree.add(_text(file, "path"))
        metrics = _file_metrics(file)
        if metrics:
            attributes[identifier] = metrics
            types.update(dict.fromkeys(metrics, "absolute"))
    if "coverage" in types:
        types["coverage"] = "relative"
    dependency, omitted = _dependencies(snapshot, tree.files)
    lenses = {
        "metrics": {"attributes": attributes, "attributeTypes": types},
        **_dependency_lens(snapshot, dependency),
    }
    roots = [tree.root]
    meta = {"projectName": project_name, "apiVersion": "2.1", "checksum": _checksum(roots, lenses)}
    return {"meta": meta, "files": roots, "lenses": lenses}, omitted
