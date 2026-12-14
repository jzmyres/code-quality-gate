"""Exercise compatibility-shim findings through the gate command."""

import ast
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, FixtureCase, baseline_text, output, report_rows, report_text, report_value

from quality_gate import adapters, compat_shims, elisp_lang, python_lang, shell_lang, shell_syntax

__all__ = ()

CHECK = "compat_shims"
CONFIG = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["{CHECK}"]').replace(
    'pattern = "*.py"', 'pattern = "[as]*"',
) + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
enforcement = "enforced"
"""


class CompatShimsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)
        self.external = self.base / "external"
        self.external.mkdir()

    def check_shims(self, code: int) -> dict[str, object]:
        self.git("add", "-A")
        with mock.patch.object(sys, "path", [str(self.external), *sys.path]):
            result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, code, output(result))
        return self.check_by_id(report, CHECK)

    def test_violation_without_a_baseline_is_a_finding(self) -> None:
        self.add_file("sample.py", "def old(): pass\nnew = old\n")
        findings = report_rows(self.check_shims(1), "findings")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["locations"], [{"path": "sample.py", "start_line": 2, "end_line": 2}])

    def assert_shim(self, path: str, line: int, alias: str, target: str) -> None:
        check = self.check_shims(1)
        self.assertEqual(check["outcome"], "fail")
        measurement = {"path": path, "line": line, "alias": alias, "target": target}
        self.assertEqual(report_value(check, "measurement", "findings"), [measurement])
        findings = report_rows(check, "findings")
        self.assertEqual([(row["location"], row["measurement"]) for row in findings], [
            (f"{path}:{line}", measurement),
        ])

    def test_python_function_assignment(self) -> None:
        self.add_file("sample.py", "def old(): pass\nnew = old\n")
        self.assert_shim("sample.py", 2, "new", "old")

    def test_python_class_assignment(self) -> None:
        self.add_file("sample.py", "class Old: pass\nNew: type = Old\n")
        self.assert_shim("sample.py", 2, "New", "Old")

    def test_python_type_statement_alias(self) -> None:
        self.add_file("sample.py", "class New: pass\n"
                      "type Old = New\n"
                      "type Union = New | None\n"
                      "type Generic = list[New]\n"
                      "type Constant = None\n"
                      "def local():\n    type Local = New\n")
        self.assert_shim("sample.py", 2, "Old", "New")

    def test_python_dotted_type_statement_alias(self) -> None:
        self.add_file("sample_target.py", "class Namespace:\n    class New: pass\n")
        self.add_file("sample.py", "import sample_target\ntype Old = sample_target.Namespace.New\n")
        self.assert_shim("sample.py", 2, "Old", "sample_target.Namespace.New")

    def test_python_import_reexport(self) -> None:
        self.add_file("sample_target.py", "class Old: pass\n")
        self.add_file("sample.py", 'from sample_target import Old as New\n__all__ = ["New"]\n')
        self.assert_shim("sample.py", 1, "New", "Old")

    def test_python_imported_assignment(self) -> None:
        self.add_file("sample_target.py", "def old(): pass\n")
        self.add_file("sample.py", "from sample_target import old\nnew = old\n")
        self.assert_shim("sample.py", 2, "new", "old")

    def test_elisp_aliases(self) -> None:
        constructs = {
            "defalias": "defun", "defvaralias": "defvar",
            "define-obsolete-function-alias": "defun", "define-obsolete-variable-alias": "defvar",
            "make-obsolete": "defun", "make-obsolete-variable": "defvar",
        }
        self.add_file("sample-target.el", "(defun qg-fn () nil)\n(defvar qg-var nil)\n")
        for construct, definition in constructs.items():
            target = "qg-fn" if definition == "defun" else "qg-var"
            suffix = "" if construct in {"defalias", "defvaralias"} else ' "1.0"'
            with self.subTest(construct=construct):
                self.add_file("sample.el", f"\n({construct} 'qg-new '{target}{suffix})\n")
                self.assert_shim("sample.el", 2, "qg-new", target)

    def test_shell_forwarding_function(self) -> None:
        self.add_file("sample-target.sh", "old() { :; }\n")
        self.add_file("sample.sh", 'new() { old "$@"; }\n')
        self.assert_shim("sample.sh", 1, "new", "old")

    def test_external_symbols_pass(self) -> None:
        (self.external / "qg_external_shim.py").write_text("class Target: pass\n", encoding="utf-8")
        self.add_file("sample.py", 'from pathlib import Path as New\n'
                      'from qg_external_shim import Target as Other\n'
                      '__all__ = ["New", "Other"]\nother = len\n')
        self.add_file("sample.el", "(defalias 'qg-new #'message)\n(defvaralias 'qg-dir 'default-directory)")
        self.add_file("sample.sh", 'new() { printf "$@"; }\n')
        self.assertEqual(report_value(self.check_shims(0), "measurement", "findings"), [])

    def test_unresolvable_targets_fail(self) -> None:
        fixtures = {
            "sample.py": "new = qg_missing\n",
            "sample.el": "(defalias 'qg-new 'qg-missing)\n",
            "sample.sh": 'new() { qg_missing "$@"; }\n',
        }
        for path, source in fixtures.items():
            self.add_file(path, source)
        check = self.check_shims(1)
        self.assertEqual(check["outcome"], "error")
        reason = report_text(check, "reason")
        for path in fixtures:
            self.assertRegex(reason, rf"{path}:1: .*not measured")

    def test_missing_external_symbol_and_computed_targets_fail(self) -> None:
        (self.external / "qg_external_shim.py").write_text("class Target: pass\n", encoding="utf-8")
        (self.external / "qg_external_namespace").mkdir()
        (self.external / "qg_invalid_external_shim.py").write_text("def incomplete(\n", encoding="utf-8")
        self.add_file("sample.py", 'from qg_external_shim import qg_missing as new\n__all__ = ["new"]\n'
                      'dynamic = generated()\nother = dynamic\n'
                      'from qg_external_namespace import qg_missing as new_namespace\n'
                      '__all__.append("new_namespace")\n'
                      'from qg_invalid_external_shim import target as alias\n__all__.append("alias")\n')
        self.add_file("sample.el", "(defalias 'qg-new (choose-target))\n")
        self.add_file("sample.sh", 'new() { "$target" "$@"; }\n')
        check = self.check_shims(1)
        self.assertFalse(check["satisfied"])
        self.assertEqual(check["outcome"], "error")
        for path in ("sample.py", "sample.el", "sample.sh"):
            self.assertRegex(report_text(check, "reason"), rf"{path}:1: .*not measured")
        self.assertIn("sample.py:4: other aliases dynamic: target not measured", report_text(check, "reason"))
        reason = report_text(check, "reason")
        self.assertIn("sample.py:5: new_namespace aliases qg_missing: target not measured", reason)
        self.assertIn("sample.py:7: alias aliases target: target not measured", reason)

    def test_relative_import_uses_configured_import_root(self) -> None:
        config = CONFIG.replace("schema = 2", 'schema = 2\npython_import_roots = ["sample_src"]')
        self.write_config(config)
        self.add_file("sample_src/pkg/__init__.py", "from .definition import Old as New\n"
                      '__all__ = ["New"]\n')
        self.add_file("sample_src/pkg/definition.py", "class Old: pass\n")
        self.assert_shim("sample_src/pkg/__init__.py", 1, "New", "Old")

    def test_read_errors_and_missing_drivers_fail(self) -> None:
        for path, source in (("sample.py", "def incomplete("), ("sample.el", "(incomplete"),
                             ("sample.sh", "incomplete() {"), ("sample.js", "let a = 1;")):
            self.add_file(path, source)
        check = self.check_shims(1)
        self.assertEqual(check["outcome"], "error")
        reason = report_text(check, "reason")
        for path in ("sample.py", "sample.el", "sample.sh"):
            self.assertIn(f"cannot read {path}", reason)
        self.assertIn("sample.js: javascript: compat shims not measured", reason)

    def test_near_misses_pass(self) -> None:
        self.add_file("sample_target.py", "def old(): pass\n")
        self.add_file("sample.py", "from sample_target import old as helper\nnumber = 1\ncopy = number\n"
                      "def local():\n    new = helper\n    return new\n")
        self.add_file("sample.el", "'(defalias 'qg-new 'qg-missing)\n"
                      "(defalias 'qg-new (lambda () nil))\n"
                      '(make-obsolete \'qg-old "Use something else" "1.0")\n')
        self.add_file("sample.sh", 'new() { old "$@" >out; }\nsecond() { old "$@" extra; }\n'
                      'third() { old "$@"; :; }\nfourth() { old $@; }\n'
                      'fifth() { VALUE=1 old "$@"; }\nsixth() { ! old "$@"; }\n'
                      'seventh() { old "$@" & }\n')
        self.assertEqual(report_value(self.check_shims(0), "measurement", "findings"), [])

    def test_adapter_runner_measures_selected_files(self) -> None:
        path = "sample.py"
        self.add_file(path, "def old(): pass\nnew = old\n")
        config = adapters.load_config(self.repo)
        context = adapters.AdapterContext(
            self.repo, config, config.checks[CHECK], [path], {path: "python"}, CHECK,
            {}, self.repo, language_drivers=adapters.language_drivers(),
            inventory_files=[path],
        )
        result = compat_shims._run_compat_shims(context)
        self.assertEqual(result.outcome, "fail")
        findings = report_rows(result.to_json(), "findings")
        self.assertEqual([row["location"] for row in findings], ["sample.py:2"])

    def test_policy_exception_covers_only_the_selected_public_file(self) -> None:
        self.write_config(CONFIG + """
[classes.public]
code = true
description = "Public entry point"
checks = ["smoke"]

[[rule]]
pattern = "public.py"
class = "public"
reason = "A supported public name"
""")
        alias = "def old(): pass\nnew = old\n"
        for path in ("public.py", "sample.py"):
            self.add_file(path, alias)
        rejected = self.check_shims(1)
        finding, = report_rows(rejected, "findings")
        self.assertIn("sample.py", report_text(finding, "subject"))
        self.assertFalse(rejected["satisfied"])
        self.add_file("sample.py", alias + "unknown = missing\n")
        unreadable = self.check_shims(1)
        self.assertFalse(unreadable["satisfied"])
        self.assertEqual(unreadable["outcome"], "error")
        self.assertIn("sample.py:3: unknown aliases missing: target not measured",
                      report_text(unreadable, "reason"))

    def test_policy_exception_and_baseline(self) -> None:
        self.write_config(CONFIG + '''baseline = "gate-baseline.toml"

[classes.public]
code = true
description = "Public entry point"
checks = ["smoke"]

[[rule]]
pattern = "public.py"
class = "public"
reason = "A supported public name"
''')
        source = "def old(): pass\nnew = old  # compat_shims: ignore\n"
        self.add_file("public.py", source)
        self.add_file("sample.py", source)
        options = {"check": CHECK, "metric_version": "compat-shims/1"}
        self.add_file("gate-baseline.toml", baseline_text([], **options))
        finding, = report_rows(self.check_shims(1), "findings")
        self.assertIn("sample.py", report_text(finding, "subject"))
        self.add_file("gate-baseline.toml", baseline_text([
            {"subject": finding["subject"], "bound": 1, "reason": "Existing public alias"},
        ], **options))
        self.add_file("sample.py", "\n" + source)
        self.assertTrue(self.check_shims(0)["satisfied"])
        self.add_file("sample.py", source + "new = old\n")
        self.assertFalse(self.check_shims(1)["satisfied"])
        path = "sample.py"
        self.add_file(path, source + "unknown = missing\n")
        check = self.check_shims(1)
        self.assertFalse(check["satisfied"])
        self.assertEqual(check["outcome"], "error")
        self.assertIn(f"{path}:3: unknown aliases missing: target not measured", report_text(check, "reason"))



class CompatShimReadersTests(unittest.TestCase):
    def test_python_bindings_respect_reassignment_and_exports(self) -> None:
        tree = ast.parse(
            'from internal import target as renamed\n'
            '__all__: list[str] = []\n'
            '__all__ += ["unused"]\n'
            '__all__.append("renamed")\n'
            '__all__.extend(["also_unused"])\n'
            'async def old(): pass\n'
            'one = two = old\n'
            'a, *b = (1, 2)\n'
            'import pathlib as path\n'
            'one += 1\n'
            'del two\n'
            'unavailable = two\n'
        )
        bindings, rows = python_lang._shim_python_bindings("sample.py", tree)
        self.assertEqual(python_lang._exported_shim_names(tree), {"unused", "renamed", "also_unused"})
        self.assertEqual([row.alias for row, _ in rows], ["renamed", "one", "two", "unavailable"])
        self.assertEqual([binding for _, binding in rows[1:]], [True, True, None])
        self.assertNotIn("two", bindings)
        self.assertEqual([bindings[name] for name in ("a", "b", "one", "path")], [False, False, None, False])

    def test_python_static_exports_in_concatenated_sequences(self) -> None:
        tree = ast.parse(
            '__all__ = ("first",) + (computed_name, "second")\n'
            '__all__ += plugin_exports()\n'
        )
        self.assertEqual(python_lang._exported_shim_names(tree), {"first", "second"})

    def test_shell_reader_preserves_the_deadline(self) -> None:
        from quality_gate import compat_shims

        context = compat_shims.Source(Path("."), lambda _: 0, 30, (".",))
        source = mock.Mock()
        with (
            mock.patch.object(shell_syntax, "parse_shell", return_value={}),
            mock.patch.object(shell_lang, "_shell_nodes", return_value=()),
        ):
            with self.assertRaisesRegex(ValueError, "shfmt deadline exceeded"):
                shell_lang._shell_shim_rows(context, source, "sample.sh")

    def test_elisp_reader_preserves_manifest_errors(self) -> None:
        from quality_gate import compat_shims

        context = compat_shims.Source(Path("."), lambda budget: budget, 30, (".",))
        with mock.patch.object(elisp_lang, "_form_batch", return_value=b"[]"):
            rows, errors = elisp_lang.measure_compat_shims(context, ["sample.el"])
        self.assertEqual(rows, [])
        self.assertIn("report for each selected file", errors[0].text)
        with mock.patch.object(
            elisp_lang, "_form_reports", return_value={"sample.el": (None, "invalid reader form")},
        ), mock.patch.object(elisp_lang, "_form_batch", return_value=b"[]"):
            rows, errors = elisp_lang.measure_compat_shims(context, ["sample.el"])
        self.assertEqual(rows, [])
        self.assertEqual(errors[0].text, "cannot read sample.el: invalid reader form")
