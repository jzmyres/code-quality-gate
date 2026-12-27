"""Measure the names production files give other files through the gate command."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG, FixtureCase, only_finding, output, report_rows, report_text,
)

from quality_gate import adapters, checks, languages, module_depth
from quality_gate.files import SourceLanguage

__all__ = ()




class ModuleDepthTests(FixtureCase):
    """Exercise per-file name counts with disposable repositories."""

    def setUp(self) -> None:
        """Commit the initial files so the move check can resolve its base."""
        super().setUp()
        self.commit_all()

    def _measure(self, files: dict[str, str], outcome: str | None = None) -> dict[str, object]:
        """Judge the files at the standard bound, or at zero when no outcome is expected."""
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in files.items():
            self.add_file(path, content)
        if not any(path.endswith(".py") for path in files):
            self.add_file("fixture.py", "")
        self.write_config(BASE_CONFIG + """
[checks.module-depth]
adapter = "module_depth"
""")
        self.git("add", "-A")
        bound = module_depth._STANDARD_BOUND if outcome is not None else 0
        with mock.patch.object(module_depth, "_STANDARD_BOUND", bound):
            result = self.run_qg("check", "--only", "module-depth", "--json")
        check = self.check_by_id(self.parse_json(result), "module-depth")
        outcome = outcome or ("fail" if check["findings"] else "pass")
        self.assertEqual(result.returncode, 0 if outcome == "pass" else 1, output(result))
        self.assertIn(f"module-depth: {check['reason']}", output(result))
        self.assertEqual(check["outcome"], outcome)
        self.assertNotIn("enforcement", check)
        return check

    def test_interface_counts_only_module_level_definitions(self) -> None:
        check = self._measure({
            "a/defs.py": (
                "def anchor():\n"
                "    local_value = 1\n"
                "    return local_value\n\n"
                "class Box:\n"
                "    attr_value = 2\n"
                "    def method_value(self):\n"
                "        return self.attr_value\n"
            ),
            "b/user.py": (
                "from a.defs import anchor\n"
                "print(local_value, attr_value)\n"
                "Box().method_value()\n"
            ),
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_a_stdlib_import_does_not_count_against_a_same_named_definition(self) -> None:
        check = self._measure({
            "a/defs.py": "def partial():\n    pass\n\ndef other():\n    pass\n",
            "b/user.py": "from a.defs import other\nfrom functools import partial\npartial()\n",
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_an_attribute_of_a_local_call_is_not_an_imported_use(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": (
                "from a.defs import shared\n"
                "def use(make):\n"
                "    return make().shared()\n"
            ),
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_uses_count_only_against_the_file_they_resolve_to(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n\ndef other():\n    pass\n",
            "b/defs.py": "def shared():\n    pass\n",
            "c/use.py": (
                "from a.defs import other\nfrom b.defs import shared\n"
                "shared()\nother()\n"
            ),
            "d/use.py": (
                "from a.defs import other\n"
                "shared = 1\n"
                "print(shared, other())\n"
            ),
        })
        rows = self._module_rows(check)
        self.assertEqual(rows["a"]["interface"], 1)
        self.assertEqual(rows["b"]["interface"], 1)
        self.assertEqual(rows["c"]["interface"], 0)
        self.assertEqual(rows["d"]["interface"], 0)

    def _assert_interface(self, files: dict[str, str], width: int) -> None:
        self.assertEqual(self._module_rows(self._measure(files))["a"]["interface"], width)

    def test_a_local_that_shadows_an_imported_name_is_not_a_use_of_it(self) -> None:
        for user in (
            "def use(shared):\n    return shared()\n",
            "def use():\n    shared = 1\n    return shared\n",
            "print([shared for shared in (1, 2)])\n",
        ):
            with self.subTest(user=user):
                self._assert_interface({
                    "a/defs.py": "def shared():\n    pass\n",
                    "b/user.py": f"from a.defs import shared\n{user}",
                }, 0)

    def test_a_name_imported_from_the_file_counts_under_its_alias(self) -> None:
        self._assert_interface({
            "a/defs.py": "def partial():\n    pass\n",
            "b/user.py": "from a.defs import partial as bound\nbound()\n",
        }, 1)

    def test_an_explicit_reexport_counts_against_the_defining_file(self) -> None:
        self._assert_interface({
            "a/defs.py": "def shared():\n    pass\n",
            "a/face.py": "from .defs import shared as shared\n",
            "b/user.py": "from a.face import shared as bound\nbound()\n",
        }, 1)

    def test_a_loaded_module_counts_only_the_names_reached_through_it(self) -> None:
        for load in (
            "import runpy\nloaded = runpy.run_path('../a/defs.py')\nloaded.shared()\n",
            "import importlib\nimportlib.import_module('a.defs').shared()\n",
            (
                "import importlib.util\n"
                "def load():\n"
                "    spec = importlib.util.spec_from_file_location('defs', '../a/defs.py')\n"
                "    loaded = importlib.util.module_from_spec(spec)\n"
                "    spec.loader.exec_module(loaded)\n"
                "    return loaded.shared\n"
            ),
        ):
            with self.subTest(load=load):
                self._assert_interface({
                    "a/defs.py": "loader = 1\n\ndef partial():\n    pass\n\ndef shared():\n    pass\n",
                    "b/user.py": f"from functools import partial\n{load}partial()\n",
                }, 1)

    def test_a_moved_function_local_or_class_body_name_does_not_count(self) -> None:
        inner = (
            "def hold():\n    local_value = 2\n    return local_value\n"
            "class Box:\n    attr_value = 2\n    def moved(self): return 2\n"
        )
        check = self._judge_change({
            "a/defs.py": f"def one(): return 1\n{inner}",
            "b/user.py": "from a.defs import one\nprint(one())\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "c/moved.py": inner,
            "b/user.py": (
                "from a.defs import one\nimport c.moved\n"
                "print(one(), local_value, attr_value, moved)\n"
            ),
        }, 1)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def _module_rows(self, check: dict[str, object]) -> dict[str, dict[str, object]]:
        """Read the number of names each folder's one defining file gives other files."""
        rows: dict[str, dict[str, object]] = {name: {"interface": 0} for name in "abcd"}
        for finding in report_rows(check, "findings"):
            rows[report_text(finding, "file").partition("/")[0]] = {"interface": finding["count"]}
        return rows

    def test_elisp_symbol_classification_follows_the_walk(self) -> None:
        for definition, use, width in (
            ("(defvar limit 1)", "(defun f () (cond (limit 1)))", 1),
            ("(defun limit () 1)", "(pcase x (_ limit))", 0),
            ("(defvar limit 1)", "(funcall 'limit)", 1),
        ):
            with self.subTest(use=use):
                check = self._measure({
                    "a/defs.el": f"{definition}\n(provide 'defs)\n",
                    "b/user.el": f"(require 'defs)\n{use}\n",
                })
                self.assertEqual(self._module_rows(check)["a"]["interface"], width)

    def test_an_invalid_diff_base_is_reported_without_a_bound_verdict(self) -> None:
        self.write_config(BASE_CONFIG + "\n[checks.module-depth]\nadapter = \"module_depth\"\n")
        result = self.run_qg("check", "--only", "module-depth", "--json", "--diff-base", "no-such-revision")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(self.parse_json(result), "module-depth")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("no-such-revision", str(check["reason"]))

    def test_a_file_at_the_bound_passes_and_one_name_over_fails(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound)]
        source = "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(names))
        user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({"a/defs.py": source, "b/user.py": user}, outcome="pass")
        self.assertEqual(report_rows(check, "findings"), [])
        over = [*names, "extra_name"]
        source = "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(over))
        user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in over)
        extra = "from a.defs import extra_name\nextra_name()\n"
        check = self._measure({
            "a/defs.py": source, "b/user.py": user, "c/extra.py": extra,
        }, outcome="fail")
        finding = only_finding(check)
        self.assertEqual(finding["subject"], "a/defs.py")
        self.assertEqual(finding["rule"], "module_depth/bound")
        self.assertEqual((finding["count"], finding["bound"]), (bound + 1, bound))
        self.assertEqual(
            report_rows(finding, "names")[0],
            {"name": "extra_name", "files": ["b/user.py", "c/extra.py"]},
        )
        message = report_text(finding, "message")
        self.assertIn(
            f"file a/defs.py has {bound + 1} names used by other files, over the bound {bound}",
            message,
        )
        self.assertIn("extra_name (b/user.py, c/extra.py)", message)
        self.assertLess(message.index("extra_name"), message.index("entry_0"))

    def _judge_change(
        self, base: dict[str, str], change: dict[str, str | None], bound: int | None = None,
    ) -> dict[str, object]:
        """Commit BASE, write CHANGE over it, where None deletes a file, and judge the change."""
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in base.items():
            self.add_file(path, content)
        self.write_config(BASE_CONFIG + "\n[checks.module-depth]\nadapter = \"module_depth\"\n")
        self.commit_all("base")
        for path, changed in change.items():
            if changed is None:
                (self.repo / path).unlink()
            else:
                self.add_file(path, changed)
        self.commit_all("change")
        effective = module_depth._STANDARD_BOUND if bound is None else bound
        with mock.patch.object(module_depth, "_STANDARD_BOUND", effective):
            result = self.run_qg("check", "--only", "module-depth", "--json", "--diff-base", "HEAD^")
        return self.check_by_id(self.parse_json(result), "module-depth")

    def test_moving_used_names_to_a_new_file_still_counts_against_the_base_file(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound)]
        definitions = {name: f"def {name}():\n    return {index}\n" for index, name in enumerate(names)}
        base_defs = "".join(definitions.values())
        base_user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        moved_names = names[-5:]
        kept = [*names[:-5], "added_name"]
        definitions["added_name"] = "def added_name():\n    return 99\n"
        moved_defs = "".join(definitions[name] for name in moved_names)
        kept_defs = "".join(definitions[name] for name in kept)
        user = (
            f"from a.defs import {', '.join(kept)}\n"
            f"from c.moved import {', '.join(moved_names)}\n"
            + "".join(f"{name}()\n" for name in [*kept, *moved_names])
        )
        finding = only_finding(self._judge_change(
            {"a/defs.py": base_defs, "b/user.py": base_user},
            {"a/defs.py": kept_defs, "c/moved.py": moved_defs, "b/user.py": user},
        ))
        self.assertEqual((finding["subject"], finding["rule"]), ("a/defs.py", "module_depth/move"))
        self.assertEqual((finding["count"], finding["bound"]), (bound + 1, bound))
        self.assertEqual({row["name"] for row in report_rows(finding, "names")}, {*names, "added_name"})

    def test_moving_a_name_into_its_only_users_file_lowers_the_count(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound + 2)]
        definitions = {name: f"def {name}():\n    return {index}\n" for index, name in enumerate(names)}
        moved_name, kept = names[0], names[1:]
        finding = only_finding(self._judge_change(
            {
                "a/defs.py": "".join(definitions.values()),
                "b/user.py": "from a.defs import *\n" + "".join(f"{name}()\n" for name in names),
            },
            {
                "a/defs.py": "".join(definitions[name] for name in kept),
                "b/user.py": (
                    f"{definitions[moved_name]}\ndef local_user():\n    {moved_name}()\n"
                    f"from a.defs import {', '.join(kept)}\n"
                    + "".join(f"{name}()\n" for name in kept)
                ),
            },
        ))
        self.assertEqual((finding["subject"], finding["rule"]), ("a/defs.py", "module_depth/bound"))
        self.assertEqual(finding["count"], bound + 1)
        self.assertNotIn(moved_name, {row["name"] for row in report_rows(finding, "names")})

    def test_a_deleted_file_keeps_the_names_moved_out_of_it(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": None,
            "c/first.py": "def one(): return 1\n",
            "c/second.py": "def two(): return 2\n",
            "b/user.py": "from c.first import one\nfrom c.second import two\none()\ntwo()\n",
        }, 1)
        finding = only_finding(check)
        self.assertEqual((finding["file"], finding["rule"]), ("a/defs.py", "module_depth/move"))
        self.assertIn("2 of them moved out by this change", report_text(finding, "message"))

    def test_a_moved_definition_counts_after_its_body_is_edited(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "c/moved.py": "def two(): return 1 + 1\n",
            "b/user.py": "from a.defs import one\nfrom c.moved import two\none()\ntwo()\n",
        }, 1)
        finding = only_finding(check)
        self.assertEqual((finding["file"], finding["count"]), ("a/defs.py", 2))

    def test_a_private_helper_moved_out_is_not_a_name_other_files_use(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def helper(): return 1\ndef one(): return helper()\n",
            "b/user.py": "from a.defs import one\none()\n",
        }, {
            "a/defs.py": "from c.moved import helper\ndef one(): return helper()\n",
            "c/moved.py": "def helper(): return 1\n",
        }, 1)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_a_duplicate_deleted_in_favour_of_an_unchanged_file_is_not_a_move(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "c/kept.py": "def two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "b/user.py": "from a.defs import one\nfrom c.kept import two\none()\ntwo()\n",
        }, 1)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_names_moved_out_of_a_deleted_test_file_do_not_count_against_it(self) -> None:
        check = self._judge_change({
            "tests/defs": "#!/usr/bin/env python3\ndef one(): return 1\ndef two(): return 2\n",
            "tests/kept": "#!/usr/bin/env python3\n",
        }, {
            "tests/defs": None,
            "c/first.py": "def one(): return 1\n",
            "c/second.py": "def two(): return 2\n",
            "b/user.py": "from c.first import one\nfrom c.second import two\none()\ntwo()\n",
        }, 1)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_a_changed_file_without_a_reader_leaves_the_move_rule_measured(self) -> None:
        (self.repo / "a.py").unlink(missing_ok=True)
        base_files = {
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
            "b/unread.el": "(setq value 1)\n",
            "b/unread.js": "function unread() {}\n",
        }
        for path, content in base_files.items():
            self.add_file(path, content)
        self.write_config(BASE_CONFIG + '\n[checks.module-depth]\nadapter = "module_depth"\n')
        self.commit_all("base")
        self.add_file("a/defs.py", "def one(): return 1\n")
        self.add_file(
            "b/user.py",
            "from a.defs import one\nfrom c.moved import two\none()\ntwo()\n",
        )
        self.add_file("c/moved.py", "def two(): return 2\n")
        self.add_file("b/unread.js", "function changed() {}\n")
        self.commit_all("change")
        lisp = adapters.language_drivers()[SourceLanguage.LISP]
        drivers = {
            **adapters.language_drivers(),
            SourceLanguage.LISP: replace(lisp, shape_facts=None),
        }
        with mock.patch.object(checks, "language_drivers", return_value=drivers), mock.patch.object(
            module_depth, "_STANDARD_BOUND", 1,
        ):
            result, document = self.run_json("--only", "module-depth", "--diff-base", "HEAD^")
        self.assertEqual(result.returncode, 1, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn(
            "inventory/unclassified-file: b/unread.js: unclassified "
            "(programming language suffix .js has no reader; move or rename it)",
            result.stderr,
        )
        check = self.check_by_id(document, "module-depth")
        self.assertEqual(only_finding(check)["rule"], "module_depth/move")

    def test_an_over_bound_fixture_file_in_the_gate_tree_fails(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound + 1)]
        source = "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(names))
        user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({
            "quality_gate/module_depth.py": "",
            "a/defs.py": source,
            "b/user.py": user,
        }, outcome="fail")
        finding = only_finding(check)
        self.assertEqual((finding["file"], finding["rule"]), ("a/defs.py", "module_depth/bound"))
        self.assertEqual((finding["count"], finding["bound"], finding["blocking"]),
                         (bound + 1, bound, True))
        self.assertIn("names used by other files", report_text(finding, "message"))

    def test_a_refused_shape_file_is_reported_without_module_rows(self) -> None:
        self.add_file("a/one.py", "def one():\n    return 1\n")
        self.add_file("a/odd.py", "def odd():\n    return 1\n")
        self.add_file("b/user.py", "from a.one import one\nprint(one())\n")
        self.write_config(BASE_CONFIG + '\n[checks.module-depth]\nadapter = "module_depth"\n')
        self.git("add", "-A")
        python = adapters.language_drivers()[SourceLanguage.PYTHON]
        read = python.shape_facts
        assert read is not None

        def shape_facts(
            sources: languages.ShapeSources,
        ) -> Mapping[str, languages.FileIndex[languages.FunctionShape]]:
            if "a/odd.py" in sources.contents:
                raise ValueError("refused by the test reader")
            return read(sources)

        registry = {
            **adapters.language_drivers(),
            SourceLanguage.PYTHON: replace(python, shape_facts=shape_facts),
        }
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            result, document = self.run_json("--only", "module-depth")
        check = self.check_by_id(document, "module-depth")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["reason"], "cannot read a/odd.py: refused by the test reader")
        self.assertNotIn("measurement", check)
