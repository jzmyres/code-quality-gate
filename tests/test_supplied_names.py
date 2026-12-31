"""Follow used names through the files that forward them, by the depth and the graph checks."""
from __future__ import annotations

import shutil
from unittest import mock

from support import (
    BASE_CONFIG, PARTIAL_EXIT, FixtureCase, output, report_array, report_rows, report_text,
)

from quality_gate import module_depth

__all__ = ()

CORE, PACKAGE, CALLER = "pkg/core.py", "pkg/__init__.py", "app/main.py"
CHECKS = """
[checks.module-depth]
adapter = "module_depth"

[checks.module-graph]
adapter = "module_graph"
"""

type _Users = dict[str, dict[str, list[str]]]


def _definitions(names: list[str]) -> str:
    return "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(names))


def _calls(names: list[str], prefix: str = "") -> str:
    return "".join(f"{prefix}{name}()\n" for name in names)


def _spellings(names: list[str]) -> dict[str, tuple[str, str]]:
    """Give the package source and the caller source of each way to pass the names on."""
    listed, renamed = ", ".join(names), ", ".join(f"{name} as {name}" for name in names)
    selected = f"from pkg import {listed}\n{_calls(names)}"
    assigned = "".join(f"{name} = core.{name}\n" for name in names)
    return {
        "assigned from the module": (f"from . import core\n{assigned}", selected),
        "imported and listed": (f"from .core import {listed}\n__all__ = {names}\n", selected),
        "imported under the same name": (f"from .core import {renamed}\n", selected),
        "read from the package": (
            f"from .core import {renamed}\n", f"import pkg\n{_calls(names, 'pkg.')}",
        ),
        "imported absolutely": (f"from pkg.core import {listed}\n", selected),
        "imported with a star": ("from .core import *\n", selected),
        "imported and taken with a star": (
            f"from .core import {listed}\n", f"from pkg import *\n{_calls(names)}",
        ),
    }


class _SuppliedNamesFixture(FixtureCase):
    def fresh_tree(self, files: dict[str, str]) -> None:
        """Seed a new repository that holds only these source files."""
        shutil.rmtree(self.repo)
        self._seed_repo()
        (self.repo / "a.py").unlink()
        for path, content in files.items():
            self.add_file(path, content)
        self.write_config(BASE_CONFIG + CHECKS)
        self.git("add", "-A")

    def judge(
        self, files: dict[str, str], *, bound: int | None = None,
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        """Run both checks on a fresh tree and return the document and each check."""
        self.fresh_tree(files)
        return self.run_checks(bound)

    def run_checks(
        self, bound: int | None, *arguments: str,
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        """Run both checks, at the standard bound unless the test names one."""
        effective = module_depth._STANDARD_BOUND if bound is None else bound
        with mock.patch.object(module_depth, "_STANDARD_BOUND", effective):
            result, document = self.run_json("--only", "module-depth", "module-graph", *arguments)
        depth, graph = (self.check_by_id(document, name) for name in ("module-depth", "module-graph"))
        satisfied = bool(depth["satisfied"] and graph["satisfied"])
        self.assertEqual(result.returncode, PARTIAL_EXIT if satisfied else 1, output(result))
        return document, depth, graph

    @staticmethod
    def users(check: dict[str, object]) -> _Users:
        """Map each reported file's names to the files that use them."""
        return {
            report_text(finding, "file"): {
                report_text(row, "name"): [str(path) for path in report_array(row, "files")]
                for row in report_rows(finding, "names")
            }
            for finding in report_rows(check, "findings")
        }

    def assert_users(self, files: dict[str, str], expected: _Users) -> None:
        """Require these names and users, and nothing left unmeasured."""
        _document, depth, _graph = self.judge(files, bound=0)
        self.assertEqual(self.users(depth), expected)
        self.assertNotEqual(depth["outcome"], "unsupported")

    @staticmethod
    def unmeasured(document: dict[str, object], check: str) -> dict[str, str]:
        """Map the place of each use a check could not resolve to the reason."""
        return {
            report_text(row, "subject"): report_text(row, "reason")
            for row in report_rows(document, "ledger")
            if row["check"] == check and row["status"] == "not measured" and "subject" in row
        }

    @staticmethod
    def rules(check: dict[str, object]) -> list[tuple[str, str]]:
        """List the rule and place of each finding."""
        return [
            (report_text(row, "rule").rpartition("/")[2], report_text(row, "location").partition(" ")[0])
            for row in report_rows(check, "findings")
        ]


class ForwardedNameTests(_SuppliedNamesFixture):
    """Count one interface for the same uses, however the package spells them."""

    def judge_one_owner(
        self, names: list[str], package: str, caller: str,
    ) -> tuple[dict[str, object], dict[str, object]]:
        """Run both checks where one inner file defines every name."""
        _document, depth, graph = self.judge({CORE: _definitions(names), PACKAGE: package, CALLER: caller})
        return depth, graph

    def test_every_spelling_stays_clean_at_the_bound(self) -> None:
        names = [f"f{index}" for index in range(18)]
        for spelling, (package, caller) in _spellings(names).items():
            with self.subTest(spelling=spelling):
                depth, graph = self.judge_one_owner(names, package, caller)
                self.assertEqual((depth["outcome"], depth["findings"]), ("pass", []))
                self.assertEqual((graph["outcome"], graph["findings"]), ("pass", []))

    def test_every_spelling_reports_the_package_and_the_owner_over_the_bound(self) -> None:
        names = [f"f{index}" for index in range(19)]
        for spelling, (package, caller) in _spellings(names).items():
            with self.subTest(spelling=spelling):
                depth, graph = self.judge_one_owner(names, package, caller)
                owner_users = [CALLER, PACKAGE] if "core.f0" in package else [CALLER]
                self.assertEqual(self.users(depth), {
                    PACKAGE: dict.fromkeys(names, [CALLER]), CORE: dict.fromkeys(names, owner_users),
                })
                self.assertEqual((graph["outcome"], graph["findings"]), ("pass", []))

    def test_every_spelling_reports_the_package_alone_when_two_owners_share_the_names(self) -> None:
        names = [f"f{index}" for index in range(19)]
        left, right = names[:10], names[10:]
        for spelling, (_package, caller) in _spellings(names).items():
            first = _spellings(left)[spelling][0].replace("core", "left")
            second = _spellings(right)[spelling][0].replace("core", "right")
            second = second.replace("__all__ =", "__all__ +=")
            with self.subTest(spelling=spelling):
                _document, depth, graph = self.judge({
                    "pkg/left.py": _definitions(left), "pkg/right.py": _definitions(right),
                    PACKAGE: first + second, CALLER: caller,
                })
                self.assertEqual(self.users(depth), {PACKAGE: dict.fromkeys(names, [CALLER])})
                self.assertEqual((graph["outcome"], graph["findings"]), ("pass", []))

    def test_a_renamed_chain_counts_each_file_under_its_own_spelling(self) -> None:
        self.assert_users({
            CORE: _definitions(["made"]),
            "pkg/middle.py": "from . import core as inner\nkept = inner.made\n",
            PACKAGE: "from pkg.middle import kept as shown\n",
            CALLER: "from pkg import shown as local\nlocal()\n",
        }, {
            PACKAGE: {"shown": [CALLER]}, "pkg/middle.py": {"kept": [CALLER]},
            CORE: {"made": [CALLER, "pkg/middle.py"]},
        })

    def test_a_name_counts_once_for_repeated_uses_and_lists_each_caller_once(self) -> None:
        self.assert_users({
            CORE: _definitions(["made"]), PACKAGE: "from .core import made\n",
            CALLER: "import pkg\nfrom pkg import made\nmade()\nmade()\npkg.made()\n",
            "app/other.py": "from pkg import made as again\nagain()\n",
        }, {
            PACKAGE: {"made": [CALLER, "app/other.py"]}, CORE: {"made": [CALLER, "app/other.py"]},
        })

    def test_a_deleted_name_and_a_class_attribute_keep_the_imported_use(self) -> None:
        self.assert_users({
            CORE: _definitions(["first", "second"]),
            CALLER: (
                "from pkg.core import first, second\nfirst()\ndel first\n"
                "class Box:\n    second = second\n"
            ),
        }, {CORE: {"first": [CALLER], "second": [CALLER]}})

    def test_a_dotted_import_alias_enters_the_child_even_if_the_package_binds_a_function(self) -> None:
        self.assert_users({
            CORE: "from .other import made as shown\n",
            "pkg/other.py": _definitions(["made"]),
            PACKAGE: _definitions(["core"]),
            CALLER: "import pkg.core as inner\ninner.shown()\n",
        }, {CORE: {"shown": [CALLER]}, "pkg/other.py": {"made": [CALLER]}})

    def test_a_direct_read_does_not_authorize_a_shadowed_loader(self) -> None:
        self.assert_users({
            CORE: _definitions(["made", "other"]),
            CALLER: (
                "import runpy\nfrom pkg.core import other\nother()\n"
                "def use(runpy):\n    return runpy.run_path('../pkg/core.py').made()\n"
            ),
        }, {CORE: {"other": [CALLER]}})

    def test_names_of_a_file_run_as_main_are_not_used_by_its_caller(self) -> None:
        self.assert_users({
            CORE: _definitions(["made", "other"]),
            CALLER: (
                "import runpy\nfrom pkg.core import other\nother()\n"
                "runpy.run_path('../pkg/core.py', run_name='__main__').made()\n"
            ),
        }, {CORE: {"other": [CALLER]}})


class ForwardedMoveTests(_SuppliedNamesFixture):
    """Keep what a file declares apart from what it forwards when a change is judged."""

    def judge_change(
        self, base: dict[str, str], change: dict[str, str | None], bound: int | None,
    ) -> dict[str, object]:
        """Commit the base and the change over it, and return the depth check of the change."""
        self.fresh_tree(base)
        self.commit_all("base")
        for path, content in change.items():
            if content is None:
                (self.repo / path).unlink()
            else:
                self.add_file(path, content)
        self.commit_all("change")
        return self.run_checks(bound, "--diff-base", "HEAD^")[1]

    def test_names_split_over_two_files_count_against_the_deleted_owner(self) -> None:
        names = [f"f{index}" for index in range(19)]
        left, right = names[:10], names[10:]
        caller = f"from pkg import {', '.join(names)}\n{_calls(names)}"
        depth = self.judge_change({
            CORE: _definitions(names), PACKAGE: f"from .core import {', '.join(names)}\n", CALLER: caller,
        }, {
            CORE: None, "pkg/left.py": _definitions(left), "pkg/right.py": _definitions(right),
            PACKAGE: f"from .left import {', '.join(left)}\nfrom .right import {', '.join(right)}\n",
        }, None)
        self.assertEqual(
            {(row["file"], row["rule"], row["count"]) for row in report_rows(depth, "findings")},
            {(PACKAGE, "module_depth/bound", 19), (CORE, "module_depth/move", 19)},
        )

    def test_a_name_moved_out_and_forwarded_still_counts_against_the_file(self) -> None:
        depth = self.judge_change({
            CORE: _definitions(["first", "second"]),
            CALLER: "from pkg.core import first, second\nfirst()\nsecond()\n",
        }, {
            CORE: "from .inner import second\ndef first():\n    return 1\n",
            "pkg/inner.py": _definitions(["second"]),
        }, 1)
        self.assertEqual(self.users(depth), {CORE: {"first": [CALLER], "second": [CALLER]}})


class UnresolvedNameTests(_SuppliedNamesFixture):
    """Name each use without one proved source, and give no clean result for it."""

    def assert_unresolved(self, files: dict[str, str], place: str, *parts: str) -> _Users:
        """Require one located reason and an unsatisfied check, and return the proved users."""
        document, depth, _graph = self.judge(files)
        unmeasured = self.unmeasured(document, "module-depth")
        self.assertEqual(list(unmeasured), [place])
        for part in parts:
            self.assertIn(part, unmeasured[place])
        self.assertEqual(
            (depth["outcome"], depth["satisfied"], depth["findings"]), ("unsupported", False, []),
        )
        _document, depth, _graph = self.judge(files, bound=0)
        self.assertFalse(depth["satisfied"])
        return self.users(depth)

    def test_reading_both_providers_keeps_the_ambiguous_selection_located(self) -> None:
        files = {
            CORE: _definitions(["made"]), "pkg/other.py": _definitions(["made"]),
            PACKAGE: "from .core import made\nfrom .other import made\n",
            CALLER: "import pkg, pkg.core, pkg.other\npkg.core.made()\npkg.other.made()\npkg.made()\n",
        }
        document, depth, graph = self.judge(files, bound=0)
        for check in (depth, graph):
            gaps = self.unmeasured(document, str(check["id"]))
            self.assertEqual(list(gaps), [f"{CALLER}:4"])
            self.assertIn("name made", gaps[f"{CALLER}:4"])
            self.assertFalse(check["satisfied"])
        self.assertEqual(self.users(depth), {
            path: {"made": [CALLER]} for path in (PACKAGE, CORE, "pkg/other.py")
        })

    def test_a_name_bound_twice_counts_at_the_forwarding_file_only(self) -> None:
        self.assertEqual(self.assert_unresolved({
            "pkg/left.py": _definitions(["made"]), "pkg/right.py": _definitions(["made"]),
            PACKAGE: "try:\n    from .left import made\nexcept ImportError:\n    from .right import made\n",
            CALLER: "from pkg import made\n\nmade()\n",
        }, f"{CALLER}:3", "name made", "pkg/left.py, pkg/right.py"), {PACKAGE: {"made": [CALLER]}})

    def test_a_name_rebound_to_a_new_value_has_no_proved_owner(self) -> None:
        self.assertEqual(self.assert_unresolved({
            CORE: _definitions(["made"]),
            PACKAGE: "from .core import made\ndef clear():\n    global made\n    made = None\n",
            CALLER: "import pkg\npkg.made()\n",
        }, f"{CALLER}:2", "name made", CORE), {PACKAGE: {"made": [CALLER]}})

    def test_two_stars_that_give_the_same_name_are_ambiguous(self) -> None:
        self.assertEqual(self.assert_unresolved({
            "pkg/left.py": _definitions(["made"]), "pkg/right.py": _definitions(["made"]),
            CALLER: "from pkg.left import *\nfrom pkg.right import *\nmade()\n",
        }, f"{CALLER}:3", "name made", "pkg/left.py, pkg/right.py"), {})

    def test_a_star_from_a_computed_export_list_is_ambiguous(self) -> None:
        self.assertEqual(self.assert_unresolved({
            CORE: "def made():\n    return 1\n__all__ = [name for name in dir()]\n",
            CALLER: "from pkg.core import *\nmade()\n",
        }, f"{CALLER}:2", "name made", CORE), {})

    def test_a_star_through_a_forwarded_export_list_is_ambiguous(self) -> None:
        self.assertEqual(self.assert_unresolved({
            CORE: f"{_definitions(['made'])}__all__ = ['made']\n",
            PACKAGE: "from .core import *\nfrom .core import __all__\n",
            CALLER: "from pkg import *\nmade()\n",
        }, f"{CALLER}:2", "name made", PACKAGE), {})

    def test_names_that_binding_forwards_in_a_loop_have_no_owner(self) -> None:
        self.assertEqual(self.assert_unresolved({
            "pkg/left.py": "from .right import made\n", "pkg/right.py": "from .left import made\n",
            CALLER: "from pkg.left import made\nmade()\n",
        }, f"{CALLER}:2", "name made", "in a loop"), {
            "pkg/left.py": {"made": [CALLER]}, "pkg/right.py": {"made": [CALLER]},
        })

    def test_a_name_that_a_module_function_computes_has_no_owner(self) -> None:
        self.assertEqual(self.assert_unresolved({
            PACKAGE: "def __getattr__(name):\n    return name\n", CALLER: "import pkg\nprint(pkg.made)\n",
        }, f"{CALLER}:2", "name made", f"{PACKAGE} computes made"), {})

    def test_a_name_that_the_module_does_not_bind_is_reported(self) -> None:
        self.assertEqual(self.assert_unresolved({
            CORE: "", CALLER: "from pkg.core import made\nmade()\n",
        }, f"{CALLER}:2", "name made", f"{CORE} does not bind made"), {})

    def test_an_unresolved_use_keeps_an_independent_finding(self) -> None:
        names = [f"f{index}" for index in range(19)]
        document, depth, _graph = self.judge({
            CORE: _definitions(names), "pkg/other.py": _definitions(["made"]),
            PACKAGE: "from .other import made\nmade = None\n",
            CALLER: f"import pkg\nfrom pkg.core import {', '.join(names)}\n{_calls(names)}pkg.made()\n",
        })
        self.assertEqual((depth["outcome"], depth["satisfied"]), ("fail", False))
        self.assertEqual(list(self.users(depth)), [CORE])
        self.assertEqual(list(self.unmeasured(document, "module-depth")), [f"{CALLER}:22"])

    def test_a_cycle_of_files_without_a_forwarding_loop_resolves(self) -> None:
        document, depth, graph = self.judge({
            "pkg/left.py": "from . import right\ndef made():\n    return right.held()\n",
            "pkg/right.py": "from .left import made\ndef held():\n    return 1\n",
            CALLER: "from pkg.right import made\nmade()\n",
        }, bound=0)
        self.assertEqual(self.unmeasured(document, "module-depth"), {})
        self.assertEqual(self.users(depth), {
            "pkg/left.py": {"made": [CALLER]},
            "pkg/right.py": {"held": ["pkg/left.py"], "made": [CALLER]},
        })
        self.assertIn("cycle", [rule for rule, _place in self.rules(graph)])

    def test_a_star_resolves_through_a_literal_export_list(self) -> None:
        self.assert_users({
            CORE: "def _kept():\n    return 1\ndef left_out():\n    return 1\n__all__ = ['_kept']\n",
            PACKAGE: "from .core import *\n__all__ = ['_kept']\n",
            CALLER: "from pkg import *\n_kept()\nprint(left_out)\n",
        }, {PACKAGE: {"_kept": [CALLER]}, CORE: {"_kept": [CALLER]}})


class CrossingTests(_SuppliedNamesFixture):
    """Judge each dependency at the file entered, and what a selected member leads to by its own rules."""

    def graph(self, files: dict[str, str], options: str = "") -> dict[str, object]:
        """Return the graph check of a fresh tree."""
        self.fresh_tree(files)
        self.write_config(BASE_CONFIG + CHECKS + options)
        return self.run_checks(None)[2]

    def test_a_child_module_reached_through_the_package_bypasses_it(self) -> None:
        for package, caller, line in (
            ("", "from pkg import core\ncore.made()\n", 1),
            ("from . import core\n", "import pkg\npkg.core.made()\n", 2),
            ("", "import pkg as alias\nalias.core.made()\n", 2),
            ("from . import core as inner\n", "from pkg import inner\ninner.made()\n", 1),
            ("from . import core\ninner = core\n", "import pkg\nheld = pkg.inner\n", 2),
        ):
            with self.subTest(package=package, caller=caller):
                graph = self.graph({CORE: _definitions(["made"]), PACKAGE: package, CALLER: caller})
                self.assertEqual(self.rules(graph), [("subtree-internal", f"{CALLER}:{line}")])
                self.assertIn(CORE, report_text(report_rows(graph, "findings")[0], "location"))

    def test_a_function_named_like_its_child_is_a_value_of_the_package(self) -> None:
        for caller in ("from pkg import core\ncore()\n", "import pkg\npkg.core()\n"):
            with self.subTest(caller=caller):
                _document, depth, graph = self.judge({
                    CORE: _definitions(["core"]), PACKAGE: "from .core import core\n", CALLER: caller,
                }, bound=0)
                self.assertEqual((graph["outcome"], graph["findings"]), ("pass", []))
                self.assertEqual(self.users(depth), {
                    PACKAGE: {"core": [CALLER]}, CORE: {"core": [CALLER]},
                })

    def test_a_forwarded_member_keeps_the_file_cycle_through_the_package(self) -> None:
        graph = self.graph({
            CORE: _definitions(["made"]),
            PACKAGE: "from .core import made as made\nfrom app.main import other\n",
            CALLER: "from pkg import made\ndef other():\n    return made()\n",
        })
        self.assertIn(("cycle", f"{CALLER}:1,"), self.rules(graph))

    def test_a_forwarded_member_keeps_the_folder_cycle_through_the_package(self) -> None:
        graph = self.graph({
            "top/shared.py": _definitions(["made"]), "top/app/__init__.py": "",
            "top/pkg/__init__.py": "from ..shared import made as made\nimport top.app\n",
            "top/app/main.py": "from top.pkg import made\nmade()\n", "top/__init__.py": "",
        })
        self.assertIn("folder-cycle", [rule for rule, _place in self.rules(graph)])

    def test_a_member_forwarded_from_a_program_is_a_dependency_on_it(self) -> None:
        for spelling, (package, caller) in _spellings(["made"]).items():
            with self.subTest(spelling=spelling):
                graph = self.graph(
                    {CORE: _definitions(["made"]), PACKAGE: package, CALLER: caller},
                    f'programs = ["{CORE}"]\n',
                )
                line = 1 if caller.startswith("from pkg import made") else 2
                self.assertIn(("program-dependency", f"{CALLER}:{line}"), self.rules(graph))

    def test_a_suite_that_selects_a_member_of_another_suite_is_reported(self) -> None:
        for support, caller, line in (
            ("from other_test import made\n", "from support import made\n", 1),
            ("import other_test\nmade = other_test.made\n", "import support\nsupport.made()\n", 2),
        ):
            with self.subTest(caller=caller):
                graph = self.graph({
                    "support.py": f"{support}import unrelated_test\nown = 1\n",
                    "other_test.py": "made = str\ndef test_fixture():\n    pass\n",
                    "unrelated_test.py": "def test_fixture():\n    pass\n",
                    "caller_test.py": f"{caller}def test_fixture():\n    pass\n",
                    "plain_test.py": "from support import own\ndef test_fixture():\n    pass\n",
                })
                self.assertEqual(self.rules(graph), [("suite-import", f"caller_test.py:{line}")])
                self.assertIn("caller_test.py -> other_test.py", str(graph["findings"]))

    def test_a_forwarding_loop_leaves_the_callers_selection_unmeasured(self) -> None:
        document, _depth, graph = self.judge({
            CORE: "from pkg import made\n", PACKAGE: "from .core import made\n",
            CALLER: "import pkg\npkg.made()\n",
        })
        gaps = self.unmeasured(document, "module-graph")
        self.assertIn(f"{CALLER}:2", gaps)
        self.assertIn("in a loop", gaps[f"{CALLER}:2"])
        self.assertIn("cycle", [rule for rule, _place in self.rules(graph)])

    def test_an_ambiguous_member_withholds_the_graph_result(self) -> None:
        document, _depth, graph = self.judge({
            "pkg/left.py": _definitions(["made"]), "pkg/right.py": _definitions(["made"]),
            PACKAGE: "try:\n    from .left import made\nexcept ImportError:\n    from .right import made\n",
            CALLER: "from pkg import made\nmade()\n",
        })
        self.assertEqual((graph["outcome"], graph["satisfied"]), ("unsupported", False))
        unmeasured = self.unmeasured(document, "module-graph")
        self.assertEqual(list(unmeasured), [f"{CALLER}:1"])
        self.assertIn("pkg/left.py, pkg/right.py", unmeasured[f"{CALLER}:1"])
        self.assertEqual(self.unmeasured(document, "module-depth").keys(), {f"{CALLER}:2"})
