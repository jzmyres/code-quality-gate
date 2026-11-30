"""Project repository map evidence into CodeCharta's cc.json 2.1 format."""
from __future__ import annotations

import hashlib
import json
import sys
import unicodedata
from collections import Counter
from collections.abc import Iterator
from operator import itemgetter

from .gate_result import CHURN_FIELDS


def node_id(kind: str, canonical_path: str) -> str:
    key = unicodedata.normalize("NFC", kind + canonical_path).encode("utf-8")
    return hashlib.sha256(key).hexdigest()[:16]


def checksum(files: list[dict], lenses: dict) -> str:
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


class FileTree:
    def __init__(self) -> None:
        self.root = {"id": node_id("Folder", "/"), "name": "root", "type": "Folder", "children": []}
        self.files: dict[str, str] = {}
        self._folders = {"": self.root}
        self._paths = {self.root["id"]: "/"}

    def _node(self, parent: dict, kind: str, path: str, name: str) -> dict:
        identifier = node_id(kind, "/" + path)
        if identifier in self._paths:
            original = self._paths[identifier]
            raise ValueError(f"path {path!r} shares a CodeCharta node ID with {original!r}")
        self._paths[identifier] = path
        node = {"id": identifier, "name": name, "type": kind}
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


def _measured_functions(functions: list[dict]) -> Iterator[list[dict]]:
    for function in functions:
        rows = []
        for row in function["crap"].values():
            if row["status"] == "measured":
                rows.append(row)
        if rows:
            yield rows


def _function_metrics(functions: list[dict]) -> dict:
    metrics = {"function_count": len(functions)} if functions else {}
    scores, coverages = [], []
    complexity = 0
    for rows in _measured_functions(functions):
        complexity += rows[0]["measurement"]["cc"]
        for row in rows:
            scores.append(row["value"])
            coverages.append(row["measurement"]["coverage"])
    if scores:
        metrics.update(crap=max(scores), complexity=complexity, coverage=min(coverages))
    return metrics


def _finding_count(items: list[dict]) -> int:
    """Count a finding once even when it has several locations in this file."""
    return len({json.dumps(row["finding"], sort_keys=True) for row in items})


def _file_metrics(file: dict) -> dict:
    metrics = _function_metrics(file["functions"])
    metrics.update({
        f"findings.{check}": _finding_count(row["items"])
        for check, row in file["findings"].items() if row["status"] == "measured"
    })
    churn, hotspot = file["churn"], file["hotspot"]
    if churn["status"] == "measured":
        metrics.update({f"churn.{key}": churn[key] for key in CHURN_FIELDS})
    if hotspot["status"] == "measured":
        metrics["hotspot"] = hotspot["score"]
    return metrics


def _dependency_edge(edge: dict) -> tuple[str, str, int]:
    if edge["source"] == "history":
        return edge["left"], edge["right"], edge["shared_revisions"]
    return edge["from"], edge["to"], edge["count"]


def _omission_reason(source: str, missing: set[str], modules: set[str]) -> str:
    if source == "history":
        return "absent files"
    return "module endpoints" if missing & modules else "unresolved targets"


def _dependencies(snapshot: dict, files: dict[str, str]) -> tuple[dict, dict[str, int]]:
    modules = set(map(itemgetter("name"), snapshot["modules"]))
    omitted = {
        "module endpoints": 0,
        "unresolved targets": len(snapshot["unresolved_edges"]),
        "absent files": 0,
    }
    pairs: dict[tuple[str, str], Counter[str]] = {}
    types = {}
    for edge in snapshot["edges"]:
        left, right, count = _dependency_edge(edge)
        source = edge["source"]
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


def _dependency_lens(snapshot: dict, dependency: dict) -> dict:
    graph_edges = snapshot.get("module_graph_edges")
    if not isinstance(graph_edges, dict):
        return {"dependency": dependency}
    print(f"map: CodeCharta module graph edges not measured ({graph_edges['reason']})", file=sys.stderr)
    return {"dependency": dependency} if snapshot["edges"] else {}


def export(snapshot: dict, project_name: str) -> tuple[dict, dict[str, int]]:
    """Return the CodeCharta document and counts of omitted snapshot edge rows."""
    tree = FileTree()
    files = [file for module in snapshot["modules"] for file in module["files"]]
    attributes, types = {}, {}
    for file in sorted(files, key=itemgetter("path")):
        identifier = tree.add(file["path"])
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
    meta = {"projectName": project_name, "apiVersion": "2.1", "checksum": checksum(roots, lenses)}
    return {"meta": meta, "files": roots, "lenses": lenses}, omitted
