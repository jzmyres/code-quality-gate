"""Repository snapshot projection and the fixture at https://codecharta.com/examples/minimal.cc.json."""
from __future__ import annotations

import json
import unittest

from quality_gate import codecharta, gate_result
from support import FixtureCase, output, report_object, report_rows, report_text, report_value

__all__ = ()

MINIMAL: dict[str, object] = {
    "meta": {"projectName": "Hello", "apiVersion": "2.1", "checksum": "a27742273fea0f455807fa68b3462052"},
    "files": [{
        "id": "164ddff4bb1345e1", "name": "root", "type": "Folder", "children": [
            {"id": "225cc9d293c8fed0", "name": "hello.ts", "type": "File"},
            {"id": "a4a37106220d6798", "name": "helper.ts", "type": "File"},
        ],
    }],
    "lenses": {
        "metrics": {
            "attributes": {"225cc9d293c8fed0": {"rloc": 10}, "a4a37106220d6798": {"rloc": 5}},
            "attributeTypes": {"rloc": "absolute"},
        },
        "dependency": {
            "edges": [{
                "fromId": "225cc9d293c8fed0", "toId": "a4a37106220d6798",
                "attributes": {"dependencies": 1},
            }],
            "nodes": {
                "164ddff4bb1345e1": {"level": 0},
                "225cc9d293c8fed0": {"level": 1},
                "a4a37106220d6798": {"level": 0},
            },
            "attributeTypes": {"dependencies": "absolute"},
        },
    },
}

MISSING = {"status": "not measured", "reason": "fixture has no measurement"}


def measured(**fields: object) -> dict[str, object]:
    return {"status": "measured", **fields}


class CodeChartaExportTests(FixtureCase):
    def test_export_reports_unmeasured_graph_edges(self) -> None:
        document = {**gate_result.error_document(None, "fixture"), "scope": "full", "checks": [{
            "id": "graph", "adapter": "module_graph", "execution": "not_run", "outcome": "unsupported",
            "satisfied": False, "reason": "driver unavailable", "findings": [],
        }]}
        self.add_file("result.json", json.dumps(document))
        result = self.run_qg("map", "result.json", "--codecharta", "--output", "result.cc.json",
                             include_repo=False)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("module graph edges not measured", result.stderr)
        self.assertIn("graph: no edges measurement (execution not_run, outcome unsupported). "
                      "driver unavailable", result.stderr)
        exported = json.loads(self.read_file("result.cc.json"))
        self.assertNotIn("dependency", exported["lenses"])


class CodeChartaTests(unittest.TestCase):
    def test_documented_ids_and_checksum(self) -> None:
        root, = report_rows(MINIMAL, "files")
        self.assertEqual(codecharta._node_id("Folder", "/"), root["id"])
        for file in report_rows(root, "children"):
            self.assertEqual(codecharta._node_id("File", "/" + report_text(file, "name")), file["id"])
        self.assertEqual(
            codecharta._checksum(report_rows(MINIMAL, "files"), report_object(MINIMAL, "lenses")),
            report_value(MINIMAL, "meta", "checksum"),
        )
        self.assertEqual(
            codecharta._node_id("File", "/cafe\u0301.py"), codecharta._node_id("File", "/café.py")
        )
        self.assertEqual(codecharta._checksum([{"name": "é"}], {}), "68e45a9efa4293d7dff7df96abac2a76")

    def test_file_tree_and_metrics_follow_snapshot_evidence(self) -> None:
        first = measured(value=7, measurement={"cc": 3, "coverage": 0.75})
        second = measured(value=11, measurement={"cc": 5, "coverage": 0.5})
        repeated = measured(value=9, measurement={"cc": 3, "coverage": 0.4})
        lint = [{"finding": {"subject": "a warning"}, "location": {"start_line": line}}
                for line in (1, 2)]
        lint.append({"finding": {"subject": "another warning"}, "location": {"start_line": 3}})
        snapshot = {
            "modules": [
                {"name": "code", "files": [{
                    "path": "src/hello.ts",
                    "functions": [{"crap": {"crap": first, "repeat": repeated}},
                                  {"crap": {"crap": second, "repeat": MISSING}}],
                    "findings": {"lint": measured(items=lint), "other": MISSING},
                    "churn": measured(revisions=2, added=10, deleted=0), "hotspot": measured(score=16),
                }]},
                {"name": "helpers", "files": [{
                    "path": "src/helper.ts", "functions": [], "findings": {"lint": measured(items=[])},
                    "churn": MISSING, "hotspot": MISSING,
                }]},
            ],
            "edges": [
                {"source": "module_graph", "from": "src/hello.ts", "to": "src/helper.ts", "count": 2},
                {"source": "module_graph", "from": "code", "to": "helpers", "count": 1},
                {"source": "module_graph", "from": "src/hello.ts", "to": "unknown", "count": 1},
                {"source": "history", "left": "src/hello.ts", "right": "src/helper.ts",
                 "shared_revisions": 5, "degree": 100},
                {"source": "history", "left": "src/helper.ts", "right": "old.ts",
                 "shared_revisions": 7, "degree": 75},
            ],
            "unresolved_edges": [{"check": "module-graph", "edge": {"file": "src/hello.ts"}}],
        }

        document, omitted = codecharta.export(snapshot, "fixture")
        self.assertEqual(
            document["meta"],
            {
                "projectName": "fixture",
                "apiVersion": "2.1",
                "checksum": codecharta._checksum(
                    report_rows(document, "files"), report_object(document, "lenses")
                ),
            },
        )
        root, = report_rows(document, "files")
        folder, = report_rows(root, "children")
        hello, helper = report_rows(folder, "children")
        self.assertEqual(root, {"id": "164ddff4bb1345e1", "name": "root", "type": "Folder", "children": [
            {"id": codecharta._node_id("Folder", "/src"), "name": "src", "type": "Folder", "children": [
                {"id": codecharta._node_id("File", "/src/hello.ts"), "name": "hello.ts", "type": "File"},
                {"id": codecharta._node_id("File", "/src/helper.ts"), "name": "helper.ts", "type": "File"},
            ]},
        ]})
        metrics = report_object(document, "lenses", "metrics")
        self.assertEqual(metrics["attributes"], {
            hello["id"]: {"crap": 11, "complexity": 8, "coverage": 0.4, "function_count": 2,
                          "findings.lint": 2, "churn.revisions": 2, "churn.added": 10,
                          "churn.deleted": 0, "hotspot": 16},
            helper["id"]: {"findings.lint": 0},
        })
        names = report_object(metrics, "attributes", report_text(hello, "id"))
        self.assertEqual(metrics["attributeTypes"], {name: "relative" if name == "coverage" else "absolute"
                                                     for name in names})
        self.assertEqual(report_value(document, "lenses", "dependency"), {
            "edges": [{"fromId": hello["id"], "toId": helper["id"], "attributes": {
                "module_graph": 2, "history": 5,
            }}],
            "attributeTypes": {"module_graph": "absolute", "history": "absolute"},
        })
        self.assertEqual(omitted, {"module endpoints": 1, "unresolved targets": 2, "absent files": 1})

    def test_invalid_paths_are_refused_with_their_display_spelling(self) -> None:
        for path in ("a/invalid\udcff.py", "a//b.py", "/a.py", "a.py/", ""):
            with self.subTest(path=path):
                file: dict[str, object] = {
                    "path": path,
                    "functions": [],
                    "findings": {},
                    "churn": MISSING,
                    "hotspot": MISSING,
                }
                snapshot = {
                    "modules": [{"name": "code", "files": [file]}], "edges": [], "unresolved_edges": [],
                }
                with self.assertRaises(ValueError) as caught:
                    codecharta.export(snapshot, "fixture")
                self.assertIn(repr(path), str(caught.exception))

    def test_unicode_names_are_displayed_and_canonical_collisions_are_refused(self) -> None:
        path = "cafe\u0301/niño.py"
        file: dict[str, object] = {
            "path": path,
            "functions": [],
            "findings": {},
            "churn": MISSING,
            "hotspot": MISSING,
        }
        files = [file]
        snapshot = {"modules": [{"name": "code", "files": files}], "edges": [], "unresolved_edges": []}

        document, _ = codecharta.export(snapshot, "fixture")

        folder, = report_rows(report_rows(document, "files")[0], "children")
        child, = report_rows(folder, "children")
        self.assertEqual((folder["name"], child["name"]), tuple(path.split("/")))
        self.assertEqual(child["id"], codecharta._node_id("File", "/café/niño.py"))
        self.assertEqual(
            report_value(document, "lenses", "metrics"), {"attributes": {}, "attributeTypes": {}}
        )
        files.append({**file, "path": "café/new.py"})
        with self.assertRaisesRegex(ValueError, "shares a CodeCharta node ID"):
            codecharta.export(snapshot, "fixture")

    def test_snapshot_counts_distinct_module_graph_occurrences(self) -> None:
        document = {**gate_result.error_document(None, "fixture"), "scope": "full"}
        edge = {"source": "src.py", "target": "helper.py", "line": 1, "kind": "import"}
        check = {
            "execution": "completed", "outcome": "pass", "satisfied": True, "reason": None, "findings": [],
        }
        document["checks"] = [
            {**check, "id": "module-contracts", "adapter": "module-contracts",
             "measurement": {"edges": [edge, edge], "modules": ["src.py", "helper.py"]}},
            {**check, "id": "module-graph", "adapter": "module_graph",
             "measurement": {"edges": [edge, {**edge, "line": 3}]}},
        ]
        snapshot = gate_result._repository_map(document)
        self.assertEqual(snapshot["edges"], [
            {"source": "module_graph", "from": "src.py", "to": "helper.py", "count": 3},
        ])
