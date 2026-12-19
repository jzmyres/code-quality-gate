"""Every policy allowance enters the ledger and inventory with a stable id."""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

from quality_gate import gate_result, ledger
from quality_gate.adapters import ADAPTERS, load_config
from quality_gate.files import Inventory
from quality_gate.policy import GateError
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

__all__ = ()

EVERY_ADAPTER_ALLOWANCE = BASE_CONFIG + """
[checks.env_surface]
adapter = "env_surface"
allow = [{name = "HOME", owner = "POSIX"}]
allow_computed_python = true

[checks.fails_first]
adapter = "fails_first"
preserving_subjects = ["refactor ("]

[checks.lint]
adapter = "lint"
ruff_config = "ruff.toml"

[checks.secrets]
adapter = "secrets"

[[checks.secrets.sha256_provenance]]
record = "evidence/report.json"
pointer = "/packs/0/tokens_sha256"
payload = "evidence/pack.raw"
payload_sha256 = "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"

[checks.speculative_generality]
adapter = "speculative_generality"
public_entry_points = ["a.py:main"]

[checks.untyped_interior]
adapter = "untyped_interior"
boundary = ["a.py"]
sources = []
"""
"""One entry under each adapter key that exempts code from its check."""

EXEMPTS_NOTHING = {
    f"{adapter}.{key}" for adapter, keys in {
        "clones": "min_tokens",
        "command": "run budget_seconds must_match tests_pattern skipped_pattern layer",
        "crap": "requires threshold lisp bash python",
        "lint": "load_path budget_seconds",
        "module_depth": "threshold measuring_stage",
        "module_graph": "programs",
        "mutation": "scope base mutant_seconds function_mutants run_seconds test_runner requires",
        "secrets": "public_vocabulary public_hardware_model_v1 public_git_revision_v1",
        "shape": "scope base max_chain clone_min_tokens clone_similarity crap_check",
        "source_chars": "scope base include_untracked allow deny",
        "speculative_generality": "settings_files",
        "test_cost": "max_test_cost_medians max_changed_test_cost_medians requires",
        "tests": "lisp python",
        "types": "budget_seconds",
        "untyped_interior": "sources",
        "variant_dispatch": "scope base",
        "verification": "requires",
    }.items() for key in keys.split()
}
"""Adapter keys that set a tool, a bound, an input or a fixed or refused value."""


class AllowanceLedgerTests(FixtureCase):
    def ledger_rows(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> list[dict[str, object]]:
        self.assertEqual(result.returncode, 0, output(result))
        return report_rows(document, "ledger")

    def assert_excluded_rows(self, entries: list[dict[str, object]]) -> None:
        for entry in entries:
            self.assertEqual(report_text(entry, "status"), "excluded")
            reason = report_text(entry, "reason")
            self.assertIn(report_text(entry, "key"), reason)
            self.assertIn(report_text(entry, "subject"), reason)
            self.assertRegex(report_text(entry, "id"), r"^[0-9a-f]{64}$")

    def dynamic_rows(self, document: dict[str, object]) -> list[dict[str, object]]:
        return [
            row for row in report_rows(document, "ledger")
            if row.get("kind") == "dynamic-evaluation"
        ]


    def test_untyped_boundary_is_an_excluded_ledger_row(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.untyped]
adapter = "untyped_interior"
boundary = ["a.py"]
sources = []
""")
        result, document = self.run_json("--only", "untyped")
        rows = self.ledger_rows(result, document)
        entries = [row for row in rows if row.get("kind") == "untyped-boundary"]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(report_text(entry, "status"), "excluded")
        self.assertEqual(report_text(entry, "check"), "untyped")
        self.assertEqual(report_text(entry, "rule"), "untyped_interior")
        self.assertEqual(report_text(entry, "key"), "checks.untyped.boundary")
        self.assertEqual(report_text(entry, "subject"), "a.py")
        self.assertEqual(report_array(entry, "paths"), ["a.py"])
        self.assertEqual(
            report_text(entry, "reason"),
            "policy allowance checks.untyped.boundary: a.py",
        )
        self.assertRegex(report_text(entry, "id"), r"^[0-9a-f]{64}$")
        self.assertIn(
            "check: untyped: ledger untyped_interior/a.py: excluded "
            "(policy allowance checks.untyped.boundary: a.py)",
            result.stderr.splitlines(),
        )

    def test_env_allow_and_computed_entries_are_excluded_ledger_rows(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.environment]
adapter = "env_surface"
allow = [
    {name = "HOME", owner = "POSIX"},
    {prefix = "XDG_", owner = "XDG Base Directory"},
]
allow_computed_python = true
""")
        result, document = self.run_json("--only", "environment")
        rows = self.ledger_rows(result, document)
        entries = {
            (row["kind"], row["subject"]): row for row in rows
            if row.get("check") == "environment" and "kind" in row
        }
        self.assertEqual(
            set(entries),
            {
                ("env-allow", "name=HOME"),
                ("env-allow", "prefix=XDG_"),
                ("env-computed", "allow_computed_python=true"),
            },
        )
        home = entries["env-allow", "name=HOME"]
        self.assertEqual(report_text(home, "key"), "checks.environment.allow")
        self.assertEqual(report_array(home, "paths"), [])
        computed = entries["env-computed", "allow_computed_python=true"]
        self.assertEqual(
            report_text(computed, "key"), "checks.environment.allow_computed_python",
        )
        self.assert_excluded_rows(list(entries.values()))
        self.assertIn(
            "check: environment: ledger env_surface/name=HOME: excluded "
            "(policy allowance checks.environment.allow: name=HOME)",
            result.stderr.splitlines(),
        )

    def test_public_entry_point_is_an_excluded_ledger_row(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.generality]
adapter = "speculative_generality"
public_entry_points = ["a.py:main"]
""")
        self.add_file("a.py", "def main():\n    return 1\n")
        result, document = self.run_json("--only", "generality")
        rows = self.ledger_rows(result, document)
        entries = [row for row in rows if row.get("kind") == "public-entry-point"]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(report_text(entry, "status"), "excluded")
        self.assertEqual(report_text(entry, "key"), "checks.generality.public_entry_points")
        self.assertEqual(report_text(entry, "subject"), "a.py:main")
        self.assertEqual(report_array(entry, "paths"), ["a.py"])
        reason = report_text(entry, "reason")
        self.assertIn("checks.generality.public_entry_points", reason)
        self.assertIn("a.py:main", reason)

    def test_module_and_capability_allowances_are_excluded_ledger_rows(self) -> None:
        self.add_file("b.py", "print('b')\n")
        self.write_config(BASE_CONFIG + """
[modules.alpha]
files = ["a.py"]
entry_points = ["a.py"]
allowed_dependencies = ["beta"]

[modules.beta]
files = ["b.py"]
entry_points = []
allowed_dependencies = []

[capabilities.run]
owner = "alpha"
entry_points = ["a.py"]

[checks.module-graph]
adapter = "module_graph"
classes = ["python"]
""")
        result, document = self.run_json("--only", "module-graph")
        rows = self.ledger_rows(result, document)
        entries = {
            (row["kind"], row["key"], row["subject"]): row for row in rows
            if row.get("rule") == "module_graph" and "kind" in row
        }
        expected = {
            ("public-entry-point", "modules.alpha.entry_points", "a.py"),
            ("dependency-allowance", "modules.alpha.allowed_dependencies", "beta"),
            ("public-entry-point", "capabilities.run.entry_points", "a.py"),
        }
        self.assertEqual(set(entries), expected)
        self.assert_excluded_rows(list(entries.values()))
        alpha = entries["public-entry-point", "modules.alpha.entry_points", "a.py"]
        self.assertEqual(report_array(alpha, "paths"), ["a.py"])
        beta = entries["dependency-allowance", "modules.alpha.allowed_dependencies", "beta"]
        self.assertEqual(report_array(beta, "paths"), [])

    def test_hygiene_publication_allowance_is_an_excluded_ledger_row(self) -> None:
        self.write_config(BASE_CONFIG + """
[[hygiene.publication_trees]]
pattern = "reports/*"
reason = "Reviewed reports are published explicitly"
""")
        result, document = self.run_json("--only", "smoke")
        rows = self.ledger_rows(result, document)
        entries = [row for row in rows if row.get("kind") == "publication-path"]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(
            (
                report_text(entry, "check"), report_text(entry, "rule"),
                report_text(entry, "status"),
            ),
            ("hygiene", "hygiene", "excluded"),
        )
        self.assertEqual(report_text(entry, "key"), "hygiene.publication_trees")
        self.assertEqual(report_text(entry, "subject"), "reports/*")
        self.assertEqual(report_array(entry, "paths"), [])
        self.assertIn(
            "check: hygiene: ledger hygiene/reports/*: excluded "
            "(policy allowance hygiene.publication_trees: reports/*)",
            result.stderr.splitlines(),
        )

    def test_ruff_ignores_are_excluded_ledger_rows(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
ruff_config = "ruff.toml"
""")
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.add_file(
            "ruff.toml",
            '[lint]\nignore = ["F401"]\nper-file-ignores = { "a.py" = ["F821"] }\n',
        )
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        rows = self.ledger_rows(result, document)
        entries = {
            (row["kind"], row["subject"]): row for row in rows
            if row.get("rule") == "lint"
            and row.get("kind") == "ruff-exemption"
        }
        self.assertEqual(
            set(entries),
            {
                ("ruff-exemption", "ruff.toml:lint.ignore:F401"),
                ("ruff-exemption", "ruff.toml:lint.per-file-ignores:a.py:F821"),
            },
        )
        for entry in entries.values():
            self.assertEqual(report_text(entry, "status"), "excluded")
            self.assertEqual(report_text(entry, "key"), "checks.lint.ruff_config")
            self.assertEqual(report_array(entry, "paths"), ["ruff.toml"])
            reason = report_text(entry, "reason")
            self.assertIn("checks.lint.ruff_config", reason)
            self.assertIn(report_text(entry, "subject"), reason)

    def test_ruff_allowances_cover_every_config_key_and_table(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
""")
        self.add_file(
            "ruff.toml",
            'ignore = ["E501", 1]\n'
            'extend-ignore = ["F401"]\n'
            'per-file-ignores = { "a.py" = ["F821", 2], "b.py" = "W291" }\n'
            'extend-per-file-ignores = { "c.py" = ["D103"] }\n'
            "[lint]\n"
            'ignore = "E999"\n'
            'extend-ignore = ["F601"]\n'
            'per-file-ignores = { "*" = ["ALL"] }\n'
            'extend-per-file-ignores = { "d.py" = ["D100"] }\n'
            "[lint.pep8-naming]\n"
            'extend-ignore-names = ["visit_Name"]\n'
            "[lint.flake8-annotations]\n"
            "allow-star-arg-any = true\n"
            "ignore-fully-untyped = false\n"
            "[lint.pylint]\n"
            "max-args = 5\n",
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        lines = [line for line in result.stdout.splitlines() if line.startswith("allowance ")]
        subjects = {line.split()[4] for line in lines}
        self.assertEqual(
            subjects,
            {
                "ruff.toml:ignore:E501",
                "ruff.toml:extend-ignore:F401",
                "ruff.toml:per-file-ignores:a.py:F821",
                "ruff.toml:extend-per-file-ignores:c.py:D103",
                "ruff.toml:lint.extend-ignore:F601",
                "ruff.toml:lint.per-file-ignores:*:ALL",
                "ruff.toml:lint.extend-per-file-ignores:d.py:D100",
                "ruff.toml:lint.pep8-naming.extend-ignore-names:visit_Name",
                "ruff.toml:lint.flake8-annotations.allow-star-arg-any:true",
                "*.md:doc",
                "*.toml:config",
                ".gitignore:config",
            },
        )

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
        self.write_config(BASE_CONFIG + """
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Shell source"
""")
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
        self.write_config(BASE_CONFIG + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Lisp source"
""")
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

    def test_an_unreadable_ruff_config_hides_no_allowance(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
ruff_config = "pyproject.toml"
""")
        self.add_file("pyproject.toml", "[project]\n")
        result, document = self.run_json("--only", "lint")
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_unread(document, "lint", "allowances not read (pyproject.toml: expected a [tool.ruff]")
        listed = self.run_qg("inventory")
        self.assertNotEqual(listed.returncode, 0, output(listed))
        self.assertIn("pyproject.toml: expected a [tool.ruff] table", output(listed))

    def test_allowances_are_read_after_the_sources_and_listed_last(self) -> None:
        self.add_file("a.py", "VALUE = 1\n")
        config = load_config(self.repo)
        check = config.checks["smoke"]
        context = fixture_context(
            root=self.repo, config=config, check=check,
            sources=_FixtureSources(files=["a.py"], classes={"a.py": "python"}),
        )
        result = gate_result.CheckRun(check, "check: smoke").result("pass")
        reads: list[str] = []

        def read_sources(_root: Path, paths: list[str]) -> list[object]:
            reads.extend(paths)
            return []

        def refuse_allowances(*_arguments: object) -> None:
            reads.append("allowances")
            raise GateError("unreadable")

        with (
            mock.patch.object(ledger, "declared_reader", return_value=read_sources),
            mock.patch.object(Inventory, "check_allowances", side_effect=refuse_allowances),
        ):
            ledger.record(context, ADAPTERS[check.adapter], result, {})
        self.assertEqual(reads, ["a.py", "allowances"])
        self.assertEqual(result.ledger[-1]["reason"], "allowances not read (unreadable)")

    def test_every_adapter_key_is_listed_or_known_to_exempt_nothing(self) -> None:
        self.write_config(EVERY_ADAPTER_ALLOWANCE)
        self.add_file("ruff.toml", '[lint]\nignore = ["E501"]\n')
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        listed = {
            line.split()[3].removeprefix("checks.") for line in result.stdout.splitlines()
            if line.startswith("allowance ")
        }
        declared = {f"{name}.{key}" for name, adapter in ADAPTERS.items() for key in adapter.keys}
        self.assertEqual(declared - EXEMPTS_NOTHING, listed - {"rule"})
        self.assertIn("rule", listed)

    def test_inventory_lists_stable_allowance_ids(self) -> None:
        policy_text = BASE_CONFIG + """
[checks.environment]
adapter = "env_surface"
allow = [{name = "HOME", owner = "POSIX"}]
"""
        self.write_config(policy_text)
        first = self.run_qg("inventory")
        second = self.run_qg("inventory", cwd=self.base)
        self.assertEqual(first.returncode, 0, output(first))
        self.assertEqual(second.returncode, 0, output(second))
        self.assertEqual(first.stdout, second.stdout)
        lines = [line for line in first.stdout.splitlines() if line.startswith("allowance ")]
        self.assertEqual(
            {line.split()[2] for line in lines},
            {"env-allow", "classification"},
        )
        env_lines = [line for line in lines if line.split()[2] == "env-allow"]
        self.assertEqual(len(env_lines), 1)
        fields = env_lines[0].split()
        self.assertRegex(fields[1], r"^[0-9a-f]{64}$")
        self.assertEqual(
            fields[2:], ["env-allow", "checks.environment.allow", "name=HOME"],
        )
        self.write_config(policy_text.replace(
            'allow = [{name = "HOME", owner = "POSIX"}]',
            'allow = [{prefix = "XDG_", owner = "XDG Base Directory"}, '
            '{name = "HOME", owner = "POSIX"}]',
        ))
        expanded = self.run_qg("inventory")
        self.assertEqual(expanded.returncode, 0, output(expanded))
        expanded_lines = [
            line for line in expanded.stdout.splitlines() if line.startswith("allowance ")
        ]
        self.assertEqual(len(expanded_lines), 5)
        previous_ids = {line.split()[1] for line in lines}
        current_ids = {line.split()[1] for line in expanded_lines}
        self.assertEqual(len(current_ids - previous_ids), 1)
        previous = next(iter(previous_ids))
        self.assertIn(previous, current_ids)
        reversed_policy = policy_text.replace(
            'allow = [{name = "HOME", owner = "POSIX"}]',
            'allow = [{name = "HOME", owner = "POSIX"}, '
            '{prefix = "XDG_", owner = "XDG Base Directory"}]',
        )
        self.write_config(reversed_policy)
        reordered = self.run_qg("inventory")
        self.assertEqual(reordered.returncode, 0, output(reordered))
        self.assertEqual(
            [
                line.split()[1] for line in reordered.stdout.splitlines()
                if line.startswith("allowance ")
            ],
            [line.split()[1] for line in expanded_lines],
        )

    def test_inventory_lists_ruff_per_file_allowances(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
""")
        self.add_file("ruff.toml", '[lint]\nper-file-ignores = { "a.py" = ["F821"] }\n')
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        lines = [line for line in result.stdout.splitlines() if line.startswith("allowance ")]
        ruff_lines = [line for line in lines if line.split()[2] == "ruff-exemption"]
        self.assertEqual(len(ruff_lines), 1)
        self.assertIn("checks.lint.ruff_config", ruff_lines[0])
        self.assertIn("ruff.toml:lint.per-file-ignores:a.py:F821", ruff_lines[0])
        self.assertEqual(
            {line.split()[4] for line in lines if line.split()[2] == "classification"},
            {"*.md:doc", "*.toml:config", ".gitignore:config"},
        )
