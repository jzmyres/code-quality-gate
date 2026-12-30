"""Exercise compatibility-shim findings through the gate command."""

import ast
import sys
import unittest
from pathlib import Path
from unittest import mock
from typing import override

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, FixtureCase, output, report_rows, report_strings, report_text, report_value,
    search_path,
)

from quality_gate import (
    adapters, compat_shims, elisp_lang, python_lang, python_syntax, shell_lang, shell_syntax,
)

__all__ = ()

CHECK = "compat_shims"
CONFIG = BASE_CONFIG + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
"""


class CompatShimsTests(FixtureCase):
    @override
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

    def assert_finding_pairs(
        self, check: dict[str, object], expected: set[tuple[str, int, str, str]],
    ) -> None:
        self.assertEqual(check["outcome"], "fail")
        findings = report_rows(report_value(check, "measurement"), "findings")
        self.assertEqual(
            {(row["path"], row["line"], row["alias"], row["target"]) for row in findings},
            expected,
        )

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

    def test_elisp_alias_to_a_variable_only_declared_here_is_not_a_shim(self) -> None:
        self.add_file("sample.el", "(defvar fill-column)\n(defvaralias 'qg-new 'fill-column)\n")
        self.assertEqual(report_value(self.check_shims(PARTIAL_EXIT), "measurement", "findings"), [])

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
        self.assertEqual(report_value(self.check_shims(PARTIAL_EXIT), "measurement", "findings"), [])

    def run_ignored_check(
        self, *, extra_paths: tuple[Path, ...] = (), environment: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self.git("add", "-A")
        with mock.patch.object(
            sys, "path", [*map(str, extra_paths), str(self.external), *sys.path],
        ):
            result, report = self.run_json(
                "--only", CHECK, env=environment or self.default_tool_env(),
            )
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        return self.check_by_id(report, CHECK)

    def test_library_inside_an_ignored_folder_is_external(self) -> None:
        """Import a symbol from a library below the root that the inventory excludes."""
        self.add_file(".gitignore", ".venv/\n__pycache__/\nquality_gate/test_shards.py\n")
        site = self.repo / ".venv/lib/python3/site-packages"
        self.add_file(".venv/lib/python3/site-packages/qg_ext.py", "class Target:\n    pass\n")
        self.add_file("sample.py", 'from qg_ext import Target as Other\n__all__ = ["Other"]\n')
        check = self.run_ignored_check(extra_paths=(site,))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "findings"), [])

    def test_external_command_inside_an_ignored_folder_passes(self) -> None:
        """Recognize an executable below the root that the inventory excludes as external."""
        self.add_file(".gitignore", ".venv/\n__pycache__/\nquality_gate/test_shards.py\n")
        binary = self.add_file(".venv/bin/qg-tool", "#!/bin/sh\nexit 0\n")
        binary.chmod(0o755)
        self.add_file("sample.sh", 'new() { qg-tool "$@"; }\n')
        environment = self.default_tool_env()
        environment["PATH"] = search_path(binary.parent)
        check = self.run_ignored_check(environment=environment)
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "findings"), [])

    def test_unresolvable_targets_fail(self) -> None:
        fixtures = {
            "sample.py": "new = qg_missing\n",
            "sample.el": "(defalias 'qg-new 'qg-missing)\n",
            "sample.sh": 'new() { qg_missing "$@"; }\n',
        }
        for path, source in fixtures.items():
            self.add_file(path, source)
        check = self.check_shims(1)
        self.assertEqual(check["outcome"], "unsupported")
        reason = report_text(check, "reason")
        for path in fixtures:
            self.assertRegex(reason, rf"{path}:1: .*not measured")

    def test_missing_external_symbols_fail_and_computed_values_pass(self) -> None:
        (self.external / "qg_external_shim.py").write_text("class Target: pass\n", encoding="utf-8")
        (self.external / "qg_external_namespace").mkdir()
        (self.external / "qg_invalid_external_shim.py").write_text("def incomplete(\n", encoding="utf-8")
        self.add_file("sample.py", 'from qg_external_shim import qg_missing as new\n__all__ = ["new"]\n'
                      'dynamic = generated()\nother = dynamic\n'
                      'from qg_external_namespace import qg_missing as new_namespace\n'
                      '__all__.append("new_namespace")\n'
                      'from qg_invalid_external_shim import target as alias\n__all__.append("alias")\n')
        self.add_file("choices.py", "maybe = qg_missing if flag else 1\n")
        self.add_file("cycle_a.py", 'from cycle_b import peer as ax\n__all__ = ["ax"]\ny = ax\n')
        self.add_file("cycle_b.py", 'from cycle_a import y as peer\n__all__ = ["peer"]\n')
        self.add_file("missing_import.py", "from qg_no_such_module import old as alias\n"
                      '__all__ = ["alias"]\n')
        check = self.check_shims(1)
        self.assertFalse(check["satisfied"])
        self.assertEqual(check["outcome"], "unsupported")
        reason = report_text(check, "reason")
        self.assertRegex(reason, r"sample\.py:1: .*not measured")
        self.assertRegex(reason, r"choices\.py:1: maybe aliases qg_missing: target not measured")
        self.assertIn("sample.py:5: new_namespace aliases qg_missing: target not measured", reason)
        self.assertIn("sample.py:7: alias aliases target: target not measured", reason)
        self.assertRegex(reason, r"cycle_a\.py:1: .*not measured")
        self.assertIn("missing_import.py:1: alias aliases old: target not measured", reason)
        self.assertNotIn("sample.py:4:", reason)

    def test_relative_import_uses_configured_import_root(self) -> None:
        config = CONFIG.replace("schema = 2", 'schema = 2\npython_import_roots = ["sample_src"]')
        self.write_config(config)
        self.add_file("sample_src/pkg/__init__.py", "from .definition import Old as New\n"
                      '__all__ = ["New"]\n')
        self.add_file("sample_src/pkg/definition.py", "class Old: pass\n")
        self.assert_shim("sample_src/pkg/__init__.py", 1, "New", "Old")

    def test_read_errors_fail_and_unread_programming_file_fails_inventory(self) -> None:
        for path, source in (("sample.py", "def incomplete("), ("sample.el", "(incomplete"),
                             ("sample.sh", "incomplete() {"), ("sample.js", "let a = 1;")):
            self.add_file(path, source)
        self.git("add", "-A")
        with mock.patch.object(sys, "path", [str(self.external), *sys.path]):
            result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["outcome"], "error")
        reason = report_text(check, "reason")
        for path in ("sample.py", "sample.el", "sample.sh"):
            self.assertIn(f"cannot read {path}", reason)
        inventory = self.check_by_id(report, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn(
            "inventory/unclassified-file: sample.js: unclassified "
            "(programming language suffix .js has no reader; move or rename it)",
            result.stderr,
        )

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
        self.assertEqual(report_value(self.check_shims(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_computed_values_pass_in_each_language(self) -> None:
        self.add_file("sample.py",
            "import os\n"
            "MAX = 16 * 1024\n"
            "ALIAS = MAX\n"
            "NEGATIVE = -MAX\n"
            "NEGATIVE_ALIAS = NEGATIVE\n"
            'TEXT = f"{MAX}"\n'
            "TEXT_ALIAS = TEXT\n"
            "COMPARISON = MAX > 0\n"
            "COMPARISON_ALIAS = COMPARISON\n"
            "INVERTED = not MAX\n"
            "INVERTED_ALIAS = INVERTED\n"
            "ITEMS = [item for item in range(3)]\n"
            "ITEMS_ALIAS = ITEMS\n"
            "SUBSCRIPT = (1, 2)[0]\n"
            "SUBSCRIPT_ALIAS = SUBSCRIPT\n"
            'CALLED = len("value")\n'
            "CALLED_ALIAS = CALLED\n"
            "CONDITIONAL = MAX if MAX else 0\n"
            "CONDITIONAL_ALIAS = CONDITIONAL\n"
            "SEPARATOR = os.sep\n"
            "SEPARATOR_ALIAS = SEPARATOR\n"
            "type ValueAlias = MAX\n"
            "type LiteralAlias = 16 * 1024\n"
            'type StrangeAlias = "text".upper\n')
        self.add_file("sample.el",
            "(defalias 'qg-new (choose-target))\n"
            "(defalias (choose-alias) 'message)\n"
            "(defalias 'qg-other (+ 1 2))\n"
            "(defalias 'qg-computed (if flag 1 2))\n")
        self.add_file("sample.sh", 'new() { "$target" "$@"; }\n')
        check = self.check_shims(PARTIAL_EXIT)
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "findings"), [])
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])

    def test_dotted_type_targets_follow_their_bindings(self) -> None:
        self.add_file("source.py", "class Container:\n    size = 2 * 3\n    class Item: pass\n")
        self.add_file("sample.py",
            "import os\n"
            "from pathlib import Path\n"
            "import source as local\n"
            "type Separator = os.sep\n"
            "type Factory = Path.cwd\n"
            "type Size = local.Container.size\n"
            "type Missing = local.unknown\n"
            "type Choice = local.Container.Item or os.sep\n"
            "next_choice = Choice\n"
            "namespace = local if flag else os\n"
            "type Nested = namespace.Container.Item\n"
            "type Unknown = absent.Item\n"
            "type Real = local.Container.size.real\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {
            ("sample.py", 8, "Choice", "local.Container.Item"),
            ("sample.py", 9, "next_choice", "Choice"),
            ("sample.py", 11, "Nested", "namespace.Container.Item"),
        })
        self.assertEqual(report_strings(check, "measurement", "not_measured"), [
            "sample.py:7: Missing aliases local.unknown: target not measured (unresolved)",
            "sample.py:12: Unknown aliases absent.Item: target not measured (unresolved)",
        ])

    def test_type_choices_resolve_later_bindings(self) -> None:
        self.add_file("sample.py",
            "type Choice = Item if flag else value\n"
            "type Direct = Item\n"
            "class Item: pass\n"
            "value = 1 + 2\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {
            ("sample.py", 1, "Choice", "Item"),
            ("sample.py", 2, "Direct", "Item"),
        })
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])

    def test_dotted_package_targets_distinguish_definitions_from_values(self) -> None:
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/sub.py", "class Item: pass\nsize = 2 * 3\n")
        self.add_file("sample.py",
            "import pkg.sub\n"
            "from pkg import sub\n"
            "type Item = pkg.sub.Item\n"
            "type Size = sub.size\n"
            "copy = sub\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {("sample.py", 3, "Item", "pkg.sub.Item")})
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])

    def test_assignment_expression_binds_its_target(self) -> None:
        self.add_file("sample.py",
            "def old(): pass\n"
            "wrapped = (holder := old)\n"
            "again = holder\n"
            "size = (limit := 1 + 2)\n"
            "copy = limit\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {
            ("sample.py", 2, "holder", "old"),
            ("sample.py", 2, "wrapped", "old"),
            ("sample.py", 3, "again", "holder"),
        })
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])

    def test_import_choice_follows_a_definition_out_of_a_cycle(self) -> None:
        self.add_file("source.py", "def old(): pass\n")
        self.add_file("first.py",
            "from second import peer\n"
            "from source import old\n"
            "choice = peer if flag else old\n")
        self.add_file("second.py", "from first import choice as peer\nwrapped = peer\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {
            ("first.py", 3, "choice", "peer"),
            ("first.py", 3, "choice", "old"),
            ("second.py", 2, "wrapped", "peer"),
        })
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])

    def test_elisp_long_alias_chain_to_computed_value_passes(self) -> None:
        chain = "".join(f"(defalias 'qg-step-{step} 'qg-step-{step - 1})\n" for step in range(1, 301))
        self.add_file("sample.el", "(defalias 'qg-step-0 (choose-target))\n" + chain)
        self.assertEqual(self.check_shims(PARTIAL_EXIT)["outcome"], "pass")

    def test_elisp_choice_only_judges_returned_names(self) -> None:
        self.add_file("sample.el",
            "(defun qg-old () nil)\n"
            "(defalias 'qg-if (if flag 'message 'qg-old 'car))\n"
            "(defalias 'qg-and (and 'qg-old 'message))\n"
            "(defalias 'qg-progn (progn (prepare) 'qg-old))\n")
        self.assert_shim("sample.el", 4, "qg-progn", "qg-old")

    def test_conditional_expression_judges_definitions(self) -> None:
        self.add_file("sample_source.py", "def remote(): pass\n")
        (self.external / "qg_external_shim.py").write_text("class Target: pass\n", encoding="utf-8")
        self.add_file("sample.py",
            "def old(): pass\n"
            "def other(): pass\n"
            "value = 1\n"
            "new = old if flag else value\n"
            "both = old if flag else other\n"
            "choice = value or old\n"
            "type ChoiceAlias = old if flag else None\n"
            "from sample_source import remote\n"
            "from qg_external_shim import Target as ext\n"
            "import pathlib\n"
            "mixed = remote if flag else pathlib\n"
            "later = mixed\n"
            "external_mixed = ext if flag else pathlib\n"
            "external_later = external_mixed\n"
            "missing_mixed = ext if flag else qg_missing\n"
            "missing_later = missing_mixed\n")
        self.add_file("sample.el",
            "(defun qg-fn () nil)\n"
            "(defun qg-other () nil)\n"
            "(defalias 'qg-new (if flag 'qg-fn 'message))\n"
            "(defalias 'qg-both (if flag 'qg-fn 'qg-other))\n"
            "(defalias 'qg-cond (cond (flag 'qg-fn) (t 'message)))\n"
            "(defalias 'qg-or (or 'message 'qg-fn))\n")
        check = self.check_shims(1)
        self.assert_finding_pairs(check, {
            ("sample.py", 4, "new", "old"),
            ("sample.py", 5, "both", "old"),
            ("sample.py", 5, "both", "other"),
            ("sample.py", 6, "choice", "old"),
            ("sample.py", 7, "ChoiceAlias", "old"),
            ("sample.py", 11, "mixed", "remote"),
            ("sample.py", 12, "later", "mixed"),
            ("sample.el", 3, "qg-new", "qg-fn"),
            ("sample.el", 4, "qg-both", "qg-fn"),
            ("sample.el", 4, "qg-both", "qg-other"),
            ("sample.el", 5, "qg-cond", "qg-fn"),
            ("sample.el", 6, "qg-or", "qg-fn"),
        })
        not_measured = report_strings(check, "measurement", "not_measured")
        for message in (
            "sample.py:15: missing_mixed aliases qg_missing: target not measured (unresolved)",
            "sample.py:16: missing_later aliases missing_mixed: target not measured (unresolved)",
        ):
            self.assertIn(message, not_measured)

    def test_name_chains_keep_finding_definitions_and_pass_values(self) -> None:
        self.add_file("sample.py",
            "class Original: pass\n"
            "def old(): pass\n"
            "factory = lambda: None\n"
            "a = old\n"
            "b = a\n"
            "c = b\n"
            "Klass = Original\n"
            "K2 = Klass\n"
            "f = factory\n"
            "f2 = f\n"
            "wrapped = (holder := old)\n"
            "computed = 1 + 2\n"
            "value_chain = computed\n"
            "value_alias = value_chain\n")
        self.add_file("sample.el",
            "(defun qg-fn () nil)\n"
            "(defclass qg-class () nil)\n"
            "(defalias 'qg-quoted '(lambda () nil))\n"
            "(defalias 'qg-quoted-alias 'qg-quoted)\n"
            "(defalias 'qg-a 'qg-fn)\n"
            "(defalias 'qg-b 'qg-a)\n"
            "(defalias 'qg-c 'qg-b)\n"
            "(defalias 'qg-k 'qg-class)\n"
            "(defalias 'qg-k2 'qg-k)\n"
            "(defalias 'qg-computed (choose-target))\n"
            "(defalias 'qg-value 'qg-computed)\n")
        check = self.check_shims(1)
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assert_finding_pairs(check, {
            ("sample.py", 4, "a", "old"),
            ("sample.py", 5, "b", "a"),
            ("sample.py", 6, "c", "b"),
            ("sample.py", 7, "Klass", "Original"),
            ("sample.py", 8, "K2", "Klass"),
            ("sample.py", 9, "f", "factory"),
            ("sample.py", 10, "f2", "f"),
            ("sample.py", 11, "holder", "old"),
            ("sample.py", 11, "wrapped", "old"),
            ("sample.el", 4, "qg-quoted-alias", "qg-quoted"),
            ("sample.el", 5, "qg-a", "qg-fn"),
            ("sample.el", 6, "qg-b", "qg-a"),
            ("sample.el", 7, "qg-c", "qg-b"),
            ("sample.el", 8, "qg-k", "qg-class"),
            ("sample.el", 9, "qg-k2", "qg-k"),
        })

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
        self.assertEqual(python_syntax.declared_exports(tree), {"unused", "renamed", "also_unused"})
        self.assertEqual([row.alias for row, _ in rows], ["renamed", "one", "two", "unavailable"])
        self.assertEqual([binding for _, binding in rows[1:]], [True, True, None])
        self.assertNotIn("two", bindings)
        self.assertEqual([bindings[name] for name in ("a", "b", "one", "path")], [
            False, False, False, python_lang._ImportedSymbol("sample.py", "pathlib", ()),
        ])

    def test_python_static_exports_in_concatenated_sequences(self) -> None:
        tree = ast.parse(
            '__all__ = ("first",) + (computed_name, "second")\n'
            '__all__ += plugin_exports()\n'
        )
        self.assertEqual(python_syntax.declared_exports(tree), {"first", "second"})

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
