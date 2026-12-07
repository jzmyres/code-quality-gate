"""Exercise the untyped interior check through repository policy and gate results."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, baseline_text, output, report_array, report_rows, report_text

__all__ = ()


_CHECK = """
[checks.untyped-interior]
adapter = "untyped_interior"
tier = 1
enforcement = "enforced"
"""
_BOUNDARY = 'boundary = ["boundary.py"]\n'
_SOURCES = 'sources = ["json.loads", "argparse.ArgumentParser.parse_args"]\n'
_INPUT = (
    "from collections.abc import Mapping\n"
    "from json import loads as decode\n\n"
    "def read(value: Mapping[str, object]) -> 'list[object]':\n"
    "    result: object = decode(value['payload'])\n"
    "    return [result]\n"
)


class UntypedInteriorTests(FixtureCase):
    def configure(self, fields: str = _BOUNDARY + _SOURCES) -> None:
        self.write_config(BASE_CONFIG.replace('["smoke"]', '["smoke", "untyped-interior"]')
                          + _CHECK + fields)

    def measured(self, expected_exit: int) -> dict[str, object]:
        result, document = self.run_json("--only", "untyped-interior")
        self.assertEqual(result.returncode, expected_exit, output(result))
        return self.check_by_id(document, "untyped-interior")

    def test_object_annotations_include_parameters_returns_and_variables(self) -> None:
        self.configure()
        self.add_file("a.py", _INPUT)
        rows = report_rows(self.measured(1), "measurement", "findings")
        actual = {(row["line"], row["expression"]) for row in rows if row["code"] == "object-annotation"}
        self.assertEqual(actual, {(4, "Mapping[str, object]"), (4, "list[object]"), (5, "object")})
        for row in rows:
            if row["code"] == "object-annotation":
                self.assertIn(f"a.py:{row['line']}", report_text(row, "message"))
                self.assertIn("boundary", report_text(row, "message"))

    def test_configured_sources_include_import_aliases_and_parser_methods(self) -> None:
        self.configure()
        self.add_file("a.py", "from json import loads as decode\n"
                      "import argparse as arguments\n"
                      "import tomllib\n"
                      "decode('{}')\n"
                      "arguments.ArgumentParser().parse_args([])\n"
                      "tomllib.loads('')\n")
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual({(row["code"], row["line"], row["expression"]) for row in rows}, {
            ("untyped-source", 4, "decode('{}')"),
            ("untyped-source", 5, "arguments.ArgumentParser().parse_args([])"),
        })
        for row in rows:
            message = report_text(row, "message")
            for text in (f"a.py:{row['line']}", str(row["expression"]), "boundary", "sources"):
                self.assertIn(text, message)

    def test_python_reader_measures_bare_object_names_in_encoded_source(self) -> None:
        self.configure()
        self.add_file(
            "encoded.py",
            b"# coding: latin-1\n\ncaption = 'caf\xe9'\n"
            b"value: 'dict[str, object]' = {}\nother: domain.object\n"
        )
        finding, = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual((finding["path"], finding["line"], finding["code"], finding["expression"]),
                         ("encoded.py", 4, "object-annotation", "dict[str, object]"))

    def test_sources_resolve_constructors_and_annotated_receivers(self) -> None:
        self.configure()
        self.add_file("a.py", """\
import argparse
import json

def make_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser()

class Command:
    async def run(self, parser: 'argparse.ArgumentParser'):
        parser.parse_args([])
        local = argparse.ArgumentParser()
        local.parse_args([])
        annotated: argparse.ArgumentParser = make_parser()
        annotated.parse_args([])
        make_parser().parse_args([])
        parsed = json.loads('null')
        parsed()
""")
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual([row["line"] for row in rows], [9, 11, 13, 14, 15])

    def test_declared_boundary_allows_both_findings(self) -> None:
        self.configure()
        self.add_file("boundary.py", _INPUT)
        self.assertEqual(report_rows(self.measured(0), "measurement", "findings"), [])

    def test_baseline_covers_existing_occurrence_and_blocks_a_new_one(self) -> None:
        self.configure()
        self.add_file("a.py", "value: object = None\n")
        finding, = report_rows(self.measured(1), "findings")
        self.add_file("interior.toml", baseline_text(
            [{"subject": finding["subject"], "reason": "Existing boundary debt"}],
            check="untyped-interior", metric_version="untyped-interior/1",
        ))
        self.configure(_BOUNDARY + _SOURCES + 'baseline = "interior.toml"\n')
        covered, = report_rows(self.measured(0), "findings")
        self.assertTrue(covered["covered_by_baseline"])
        self.add_file("a.py", "\nvalue: object = None\nother: object = None\n")
        blocked = report_rows(self.measured(1), "findings")
        self.assertEqual(sum(row["blocking"] is True for row in blocked), 1)
        self.assertEqual(sum(row["covered_by_baseline"] is True for row in blocked), 1)

    def test_boundary_key_is_required(self) -> None:
        self.assert_missing_key("boundary", _SOURCES)

    def test_sources_key_is_required(self) -> None:
        self.assert_missing_key("sources", _BOUNDARY)

    def test_policy_rejects_patterns_and_bare_source_names(self) -> None:
        for key, fields in (
            ("boundary", 'boundary = ["*.py"]\n' + _SOURCES),
            ("sources", _BOUNDARY + 'sources = ["loads"]\n'),
        ):
            with self.subTest(key=key):
                self.assert_missing_key(f"{key}[0]", fields)

    def test_emacs_lisp_and_shell_report_not_measured(self) -> None:
        self.configure()
        config = self.read_file("quality-gate.toml")
        self.write_config(config + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Exercise the unsupported reader"
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Exercise the unsupported reader"
""")
        self.add_file("demo.el", "(message \"hi\")\n")
        self.add_file("demo.sh", "#!/bin/sh\nexit 0\n")
        check = self.measured(0)
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertEqual(report_array(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "untyped_interior", "paths": ["demo.sh"]},
            {"language": "lisp", "driver": "untyped_interior", "paths": ["demo.el"]},
        ])

    def test_invalid_python_reports_the_file(self) -> None:
        self.configure()
        self.add_file("a.py", "def incomplete(\n")
        check = self.measured(1)
        self.assertEqual(check["execution"], "error")
        self.assertIn("cannot read a.py", report_text(check, "reason"))

    def assert_missing_key(self, key: str, fields: str) -> None:
        self.configure(fields)
        result = self.run_qg("check", "--only", "untyped-interior")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(f"checks.untyped-interior.{key}", result.stderr)
