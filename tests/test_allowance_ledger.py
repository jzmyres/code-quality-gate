"""Dynamic evaluation and allowance-free ledger rows."""
from __future__ import annotations

from unittest import mock

from support import (
    BASE_CONFIG,
    FixtureCase,
    _FixtureSources,
    fixture_context,
    output,
    report_array,
    report_rows,
    report_text,
)

from quality_gate import checks, gate_result, ledger, policy
from quality_gate.adapter_core import CatalogRule
from quality_gate.adapters import ADAPTERS, load_config

__all__ = ()

PROVENANCE = BASE_CONFIG + """
[checks.secrets]
adapter = "secrets"

[[checks.secrets.sha256_provenance]]
record = "evidence/report.json"
pointer = "/packs/0/tokens_sha256"
payload = "evidence/pack.raw"
payload_sha256 = "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
"""


class AllowanceLedgerTests(FixtureCase):
    def dynamic_rows(self, document: dict[str, object]) -> list[dict[str, object]]:
        return [
            row for row in report_rows(document, "ledger")
            if row.get("kind") == "dynamic-evaluation"
        ]

    def test_dynamic_evaluation_fails_and_names_the_file_and_line(self) -> None:
        self.add_file("a.py", 'expression = "1 + 1"\neval(expression)\n')
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "smoke")
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        self.assertIn("a.py:2", report_text(check, "reason"))
        entry = next(iter(self.dynamic_rows(document)))
        self.assertEqual(report_text(entry, "status"), "not measured")
        self.assertEqual(report_array(entry, "paths"), ["a.py"])
        self.assertIn("a.py:2", report_text(entry, "reason"))
        self.assertIn("a.py:2", result.stderr)

    def test_python_exec_forms_are_not_measured(self) -> None:
        self.add_file(
            "a.py",
            'text = "eval(ignored)"\n'
            "# eval(ignored)\n"
            "import builtins\n"
            'print("x")\n'
            'builtins.exec("code")\n'
            "other.exec(code)\n"
            "exec(code)\n"
            "import builtins as base\n"
            "base.eval(code)\n"
            "from builtins import exec as run\n"
            "rows = list(map(eval, sources))\n"
            "builtins.print(code)\n",
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            sorted(
                (report_text(row, "language"), report_text(row, "subject"))
                for row in self.dynamic_rows(document)
            ),
            [("python", f"a.py:{line}") for line in (10, 11, 5, 7, 9)],
        )
        self.add_file(
            "a.py", "def run(model, eval=False, exec=None):\n    return model.eval() if eval else exec\n",
        )
        result, document = self.run_json()
        self.assertEqual((result.returncode, self.dynamic_rows(document)), (0, []), output(result))
        self.add_file("a.py", "def run(eval, code):\n    return eval(code)\n")
        result, document = self.run_json()
        self.assertEqual([row["subject"] for row in self.dynamic_rows(document)], ["a.py:2"])

    def test_shell_dynamic_evaluation_is_not_measured(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'classes = ["python"]', 'classes = ["python", "bash"]',
        ))
        self.add_file(
            "script.sh",
            "#!/bin/bash\n"
            'bash -c "$code"\n'
            "bash -c 'echo literal'\n"
            'eval "$code"\n'
            'bash --noprofile -c "$code"\n'
            'bash -o pipefail -c "$code"\n'
            "bash -c\n"
            'echo "eval $code"\n'
            'bash -- -c "$code"\n'
            "VAR=1\n"
            '"$cmd" arg\n'
            'bash "$opt" -c "$code"\n'
            "bash -o pipefail script.sh\n"
            "eval\n"
            "bash\n"
            'bash -ce "$code"\n'
            'bash -c -e -- "$code"\n'
            'bash -co pipefail "$code"\n'
            'exec env LANG=C /bin/sh -c "$code"\n'
            'command eval "$code"\n'
            'echo bash -c "$code"\n'
            'bash "$script" "$@"\n'
            'bash -- "$script" -c "$code"\n'
            'bash -s -- "$code"\n'
            'grep eval "$file"\n'
            "bash -c 'echo \"$1\"' name \"$code\"\n",
        )
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        entries = sorted(
            (report_text(row, "subject"), report_text(row, "language"))
            for row in self.dynamic_rows(document)
        )
        self.assertEqual(
            entries,
            [(f"script.sh:{line}", "bash") for line in (12, 16, 17, 18, 19, 2, 20, 4, 5, 6)],
        )
        self.assertIn("script.sh:2", result.stderr)

    def test_elisp_dynamic_evaluation_is_not_measured(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'classes = ["python"]', 'classes = ["python", "lisp"]',
        ))
        self.add_file(
            "script.el",
            '; (eval comment)\n'
            '(defvar text "(eval string)")\n'
            "(defvar character ?\\( )\n"
            "(defvar letter ?a)\n"
            '(defvar multi "line one\n'
            '(eval quoted) line two")\n'
            "(eval form)\n"
            "'(eval quoted)\n"
            "'((eval . quoted) (rows (eval quoted)))\n"
            "(mapc #'eval forms)\n"
            "(funcall 'eval form)\n"
            "(lambda (eval) (with-eval-after-load 'other (list eval)))\n",
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            [
                (report_text(row, "subject"), report_text(row, "language"))
                for row in self.dynamic_rows(document)
            ],
            [("script.el:7", "lisp"), ("script.el:10", "lisp"), ("script.el:11", "lisp")],
        )
        self.assertIn("script.el:7", result.stderr)

    def assert_unread(self, document: dict[str, object], check_id: str, reason: str) -> None:
        self.assertNotEqual(self.check_by_id(document, check_id)["outcome"], "pass")
        rows = [
            row for row in report_rows(document, "ledger")
            if row["check"] == check_id and reason in report_text(row, "reason")
        ]
        self.assertEqual([row["status"] for row in rows], ["not measured"])

    def test_source_the_dynamic_reader_cannot_read_does_not_pass(self) -> None:
        self.add_file("a.py", "eval(\n")
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_unread(document, "smoke", "dynamic evaluation not read (a.py: ")

    def test_the_gate_defines_no_allowance_type_or_catalog_kind(self) -> None:
        self.assertNotIn("Allowance", vars(policy))
        self.assertNotIn("ALLOWANCE", vars(CatalogRule))
        self.assertNotIn("inventory/unknown-check", checks._catalog_entries())

    def test_no_check_records_an_allowance_row(self) -> None:
        self.write_config(PROVENANCE)
        self.add_file("a.py", "VALUE = 1\n")
        config = load_config(self.repo)
        check = config.checks["secrets"]
        context = fixture_context(
            root=self.repo, config=config, check=check,
            sources=_FixtureSources(files=["a.py"], classes={"a.py": "python"}),
        )
        result = gate_result.CheckRun(check, "check: secrets").result("pass")
        with mock.patch.object(ledger, "declared_reader", return_value=lambda _root, _paths: []):
            ledger.record(context, ADAPTERS[check.adapter], result, {})
        self.assertEqual(
            [row for row in result.ledger if "id" in row or "key" in row], [],
            result.ledger,
        )

    def test_inventory_prints_no_allowance_lines(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
""")
        self.add_file("ruff.toml", '[lint]\nper-file-ignores = { "a.py" = ["F821"] }\n')
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(
            [line for line in result.stdout.splitlines() if line.startswith("allowance ")],
            result.stdout,
        )
