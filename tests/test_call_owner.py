"""Exercise the optional call_owner adapter and its Python resolution rules."""
from __future__ import annotations

import dataclasses
import importlib
import unittest
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    PARTIAL_EXIT,
    FixtureCase,
    fixture_context,
    report_array,
    report_object,
    report_rows,
    report_text,
)

from quality_gate import adapters, checks, ledger, policy, python_syntax

__all__ = ()


def _config(calls: list[str] | None = None, *, extra: str = "", import_roots: list[str] | None = None) -> str:
    prefix = BASE_CONFIG
    if import_roots is not None:
        roots = ", ".join(f'"{root}"' for root in import_roots)
        prefix = f"python_import_roots = [{roots}]\n" + prefix
    if calls is None:
        return prefix + '\n[checks.call-owner]\nadapter = "call_owner"\n' + extra
    formatted = ", ".join(f'"{name}"' for name in calls)
    return prefix + f'\n[checks.call-owner]\nadapter = "call_owner"\ncalls = [{formatted}]\n' + extra


def _location_paths(finding: dict[str, object]) -> list[str]:
    return [str(report_object(loc)["path"]) for loc in report_array(finding, "locations")]


class CallOwnerPolicyTests(FixtureCase):
    def _expect_config_error(self, config_text: str, expected: str) -> None:
        self.write_config(config_text)
        result = self.run_qg("check", "--only", "call-owner")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(expected, result.stderr)

    def test_valid_opt_in_and_descriptor_contract(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        descriptor = adapters.ADAPTERS["call_owner"]
        self.assertEqual(descriptor.name, "call_owner")
        self.assertEqual(descriptor.keys, ("calls",))
        self.assertEqual(descriptor.layer, policy.Layer.ARCHITECTURE)
        self.assertEqual(descriptor.measures, "tree")
        self.assertEqual(descriptor.location_coverage, "complete")
        self.assertFalse(descriptor.runs_suite)
        self.assertFalse(descriptor.judges_tests)
        self.assertFalse(descriptor.judges_non_code)
        self.assertFalse(descriptor.file_local)
        self.assertFalse(descriptor.affected_by_change)
        self.assertFalse(descriptor.profile_rule.required)
        self.assertEqual(descriptor.profile_rule.threshold, 0)
        self.assertEqual(descriptor.profile_rule.driver, "call_owner")
        self.assertEqual(tuple(rule.id for rule in descriptor.rules), ("multiple-owners",))
        self.assertEqual(descriptor.rules[0].languages, ("python",))
        self.write_config(_config(["sqlite3.connect", "subprocess.Popen"]))
        check = adapters.load_config(self.repo).checks["call-owner"]
        self.assertEqual(check.metric_version, "call-owner/1")
        self.assertEqual(check.evidence, ("static",))
        self.assertEqual(check.threshold, 0)

    def test_omitted_check_never_invokes_registered_driver(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        self.add_file("app.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        original = adapters.LANGUAGE_DRIVERS["python"]
        bound = original.call_owner
        assert bound is not None
        spy = mock.Mock(wraps=bound)
        patched = dict(adapters.LANGUAGE_DRIVERS)
        patched["python"] = dataclasses.replace(original, call_owner=spy)

        self.write_config(BASE_CONFIG)
        omitted_cfg = adapters.load_config(self.repo)
        with mock.patch.object(checks, "language_drivers", return_value=patched):
            for identifier in omitted_cfg.checks:
                checks._run_check(
                    omitted_cfg.checks[identifier],
                    workspace=checks._CheckWorkspace(
                        root=self.repo, config=omitted_cfg, files=["app.py"], classes={"app.py": "python"},
                    ),
                    execution=checks._CheckExecution(prior={}),
                    destination=checks._CheckDestination(prefix=identifier, evidence_dir=self.repo),
                )
        spy.assert_not_called()

        self.write_config(_config(["sqlite3.connect"]))
        enabled_cfg = adapters.load_config(self.repo)
        with mock.patch.object(checks, "language_drivers", return_value=patched):
            checks._run_check(
                enabled_cfg.checks["call-owner"],
                workspace=checks._CheckWorkspace(
                    root=self.repo, config=enabled_cfg, files=["app.py"], classes={"app.py": "python"},
                ),
                execution=checks._CheckExecution(prior={}),
                destination=checks._CheckDestination(prefix="call-owner", evidence_dir=self.repo),
            )
        spy.assert_called_once()

    def test_missing_and_empty_calls_are_rejected(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        for text, expected in (
            (_config(None), "checks.call-owner.calls"),
            (_config([]), "an empty list"),
        ):
            with self.subTest(expected=expected):
                self._expect_config_error(text, expected)

    def test_invalid_target_spellings_and_duplicates_are_rejected(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        cases = [
            (["connect"], "calls[0]"),
            (["sqlite3.*"], "calls[0]"),
            (["sqlite3.connect+"], "calls[0]"),
            (["sqlite3.connect()"], "calls[0]"),
            (["sqlite3..connect"], "calls[0]"),
            ([".connect"], "calls[0]"),
            (["sqlite3."], "calls[0]"),
            (["sqlite3. connect"], "calls[0]"),
            (["sqlite3.def"], "calls[0]"),
            ([" sqlite3.connect"], "calls[0]"),
            (["sqlite3.connect", "sqlite3.connect"], "duplicate 'sqlite3.connect'"),
        ]
        for targets, expected in cases:
            with self.subTest(targets=targets):
                self._expect_config_error(_config(targets), expected)

    def test_unknown_policy_keys_are_rejected(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        for extra_key in (
            'owner_modules = ["a.py"]\n',
            'allowed_sites = ["a.py"]\n',
            "threshold = 1\n",
            "exceptions = []\n",
        ):
            key_name = extra_key.split("=", maxsplit=1)[0].strip()
            with self.subTest(key=key_name):
                self._expect_config_error(
                    _config(["sqlite3.connect"], extra=extra_key),
                    f"checks.call-owner.{key_name}: unknown key",
                )


class CallOwnerResolutionTests(FixtureCase):
    def _run_check(
        self,
        calls: list[str],
        *,
        import_roots: list[str] | None = None,
        extra_flags: tuple[str, ...] = (),
    ) -> tuple[int, dict[str, object], str]:
        self.assertIn("call_owner", adapters.ADAPTERS)
        self.write_config(_config(calls, import_roots=import_roots))
        result, document = self.run_json("--only", "call-owner", *extra_flags)
        return result.returncode, self.check_by_id(document, "call-owner"), result.stderr

    def _assert_passes(
        self, calls: list[str], *, import_roots: list[str] | None = None,
    ) -> dict[str, object]:
        code, check, stderr = self._run_check(calls, import_roots=import_roots)
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True), stderr)
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        return check

    def _assert_unsupported(
        self,
        calls: list[str],
        needle: str,
        *,
        import_roots: list[str] | None = None,
    ) -> dict[str, object]:
        code, check, stderr = self._run_check(calls, import_roots=import_roots)
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False), stderr)
        not_measured = report_array(check, "measurement", "not_measured")
        self.assertTrue(any(needle in str(item) for item in not_measured), not_measured)
        return check

    def _assert_owners(
        self,
        calls: list[str],
        expected_paths: list[str],
        *,
        subject: str | None = None,
        import_roots: list[str] | None = None,
        extra_flags: tuple[str, ...] = (),
    ) -> dict[str, object]:
        code, check, stderr = self._run_check(calls, import_roots=import_roots, extra_flags=extra_flags)
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("fail", False), stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0]["rule"], "call_owner/multiple-owners")
        self.assertEqual(findings[0]["subject"], subject or calls[0])
        self.assertEqual(findings[0]["value"], len(expected_paths) - 1)
        self.assertEqual(_location_paths(findings[0]), expected_paths)
        return findings[0]

    def test_dynamic_modules_block_only_matching_calls(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect(':memory:')\n")
        prefix = "import importlib\ndef open_db(name): return importlib.import_module(name)"
        self.add_file("b.py", prefix + ".unrelated()\n")
        self._assert_passes(["sqlite3.connect"])
        self.add_file("b.py", prefix + ".connect(':memory:')\n")
        self._assert_unsupported(["sqlite3.connect"], "b.py:2")

    def test_single_owner_multiple_calls_passes(self) -> None:
        self.add_file(
            "storage.py",
            "import sqlite3\n"
            "def first():\n    return sqlite3.connect('a.db')\n"
            "def second():\n    return sqlite3.connect('b.db')\n",
        )
        self._assert_passes(["sqlite3.connect"])

    def test_two_and_five_owners_report_exact_cardinality(self) -> None:
        self.add_file("one.py", "import sqlite3\nsqlite3.connect('1.db')\n")
        self.add_file("two.py", "from sqlite3 import connect\nconnect('2.db')\n")
        finding = self._assert_owners(["sqlite3.connect"], ["one.py", "two.py"])
        message = report_text(finding, "message")
        self.assertIn("sqlite3.connect has 2 production owners", message)
        self.assertIn("one.py:2", message)
        self.assertIn("two.py:2", message)

        for name in ("three", "four", "five"):
            self.add_file(f"{name}.py", "import sqlite3 as db\ndb.connect('x.db')\n")
        self._assert_owners(
            ["sqlite3.connect"],
            ["five.py", "four.py", "one.py", "three.py", "two.py"],
        )

    def test_multiple_targets_are_judged_independently(self) -> None:
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("p1.py", "import subprocess\nsubprocess.Popen(['echo'])\n")
        self.add_file("p2.py", "from subprocess import Popen\nPopen(['echo'])\n")
        self._assert_owners(
            ["sqlite3.connect", "subprocess.Popen"], ["p1.py", "p2.py"], subject="subprocess.Popen",
        )

    def test_aliases_local_imports_and_single_binding_aliases(self) -> None:
        self.add_file("a.py", "import sqlite3 as db\ndef f():\n    return db.connect('a.db')\n")
        self.add_file(
            "b.py",
            "def f():\n    from sqlite3 import connect as open_db\n"
            "    factory = open_db\n    return factory('b.db')\n",
        )
        self._assert_owners(["sqlite3.connect"], ["a.py", "b.py"])

    def test_relative_imports_package_reexports_and_qualified_module_alias(self) -> None:
        self.add_file("src/pkg/__init__.py", "from .engine import open_conn as connect_db\n")
        self.add_file("src/pkg/engine.py", "def open_conn():\n    return 1\n")
        self.add_file("src/pkg/sub/a.py", "from .. import engine\nengine.open_conn()\n")
        self.add_file("src/pkg/sub/b.py", "from pkg import connect_db\nconnect_db()\n")
        self._assert_owners(
            ["pkg.engine.open_conn"], ["src/pkg/sub/a.py", "src/pkg/sub/b.py"], import_roots=["src"],
        )

    def test_import_after_conditional_late_global_and_defining_module_call(self) -> None:
        self.add_file("owner.py", "import sqlite3\nsqlite3.connect('a')\n")
        self.add_file(
            "after_branch.py",
            "if __debug__:\n    pass\nimport sqlite3\ndef f():\n    return sqlite3.connect('b')\n",
        )
        self._assert_owners(["sqlite3.connect"], ["after_branch.py", "owner.py"])

        (self.repo / "after_branch.py").unlink()
        self.add_file(
            "late_global.py",
            "def f():\n    return sqlite3.connect('b')\nimport sqlite3\nf()\n",
        )
        self._assert_owners(["sqlite3.connect"], ["late_global.py", "owner.py"])

        self.add_file("src/lib.py", "def op():\n    return 1\ndef caller():\n    return op()\n")
        self.add_file("src/other.py", "from lib import op\nop()\n")
        self._assert_owners(["lib.op"], ["src/lib.py", "src/other.py"], import_roots=["src"])

    def test_late_module_rebinding_after_function_def_is_detected(self) -> None:
        self.add_file("owner.py", "import sqlite3\nsqlite3.connect('a')\n")
        self.add_file(
            "late_rebind.py",
            "db = None\ndef f():\n    return db.connect(':memory:')\nimport sqlite3 as db\nf()\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "late_rebind.py:3")

    def test_immediate_class_call_uses_the_binding_at_execution(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect('a')\n")
        body = "class C:\n    value = f(':memory:')\n"
        self.add_file("b.py", "import sqlite3\nf = sqlite3.connect\n" + body + "f = str\n")
        self._assert_owners(["sqlite3.connect"], ["a.py", "b.py"])
        self.add_file("b.py", "import sqlite3\nf = str\n" + body + "f = sqlite3.connect\n")
        self._assert_passes(["sqlite3.connect"])

    def test_second_caller_with_uncertain_bindings_blocks_a_clean_verdict(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect(':memory:')\n")
        self.add_file("facade.py", "from sqlite3 import connect\n")
        self.add_file("other.py", "def connect(x): return x\n")
        cases = (
            (
                "import sqlite3\nf = sqlite3.connect\n"
                "def helper(): return f(':memory:')\nhelper()\nf = str\n",
                3,
            ),
            (
                "def f(flag):\n    if flag: import facade as db\n    else: import other as db\n"
                "    return db.connect(':memory:')\nf(True)\n",
                4,
            ),
            (
                "import sqlite3, os\ndef f(flag, name):\n    db = sqlite3 if flag else os\n"
                "    return vars(db)[name](':memory:')\nf(True, 'connect')\n",
                4,
            ),
            ("import sqlite3\nf = str\ng = lambda: f('b')\nf = sqlite3.connect\ng()\n", 3),
            ("import facade, other, sys\ndb = facade if sys.argv else other\ndb.connect('b')\n", 3),
            ("import sqlite3, os, sys\ndb = sqlite3 if sys.argv else os\nvars(db)['connect']('b')\n", 3),
            ("import sys,sqlite3\nmods = sys.modules if sys.argv else {}\nmods['sqlite3'].connect('b')\n", 3),
            ("import sqlite3 as db\nglobals()['db'].connect('b')\ndb = None\n", 2),
            (
                "import sys, sqlite3\nlookup = locals if sys.argv else globals\n"
                "lookup()['sqlite3'].connect('b')\n",
                3,
            ),
        )
        for source, line in cases:
            with self.subTest(source=source):
                self.add_file("b.py", source)
                self._assert_unsupported(["sqlite3.connect"], f"b.py:{line}")

    def test_exported_attribute_on_conditional_base_withholds_both_target_spellings(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect(':memory:')\n")
        self.add_file("other.py", "def connect(x): return x\n")
        self.add_file(
            "bridge.py", "import sqlite3, other, sys\nfn = (sqlite3 if sys.argv else other).connect\n",
        )
        self.add_file("b.py", "from bridge import fn\nfn(':memory:')\n")
        for target in ("sqlite3.connect", "bridge.fn"):
            with self.subTest(target=target):
                self._assert_unsupported([target], "b.py:2")

    def test_class_comprehension_and_lambda_skip_class_locals(self) -> None:
        self.add_file("owner.py", "import sqlite3\nsqlite3.connect('a')\n")
        self.add_file(
            "cls_comp.py",
            "from sqlite3 import connect\n"
            "class Box:\n"
            "    connect = str\n"
            "    xs = [connect('b') for _ in range(1)]\n",
        )
        self._assert_owners(["sqlite3.connect"], ["cls_comp.py", "owner.py"])

        (self.repo / "cls_comp.py").unlink()
        self.add_file(
            "cls_lambda.py",
            "from sqlite3 import connect\n"
            "class Box:\n"
            "    connect = str\n"
            "    fn = lambda self: connect('b')\n",
        )
        self._assert_owners(["sqlite3.connect"], ["cls_lambda.py", "owner.py"])

    def test_reexport_cycles_terminate_and_withhold_certainty_for_target(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.add_file("src/pkg/a.py", "from .b import target\n")
        self.add_file("src/pkg/b.py", "from .a import target\n")
        self.add_file("src/pkg/c.py", "from .a import target\ntarget()\n")
        self.add_file("src/pkg/x.py", "from .y import helper\n")
        self.add_file("src/pkg/y.py", "from .x import helper\n")
        self.add_file("src/pkg/z.py", "from .x import helper\nhelper()\n")
        evidence = reader.measure_call_owner(
            self.repo,
            [
                "src/pkg/a.py", "src/pkg/b.py", "src/pkg/c.py",
                "src/pkg/x.py", "src/pkg/y.py", "src/pkg/z.py",
            ],
            ("src",),
            frozenset({"pkg.a.target"}),
        )
        self.assertEqual([row.path for row in evidence], ["src/pkg/c.py"])
        self.assertEqual(evidence[0].status, "ambiguous")
        self.assertIn("cycle", evidence[0].detail)

    def test_target_configured_as_reexport_matches_direct_and_reexport_calls(self) -> None:
        self.add_file("src/pkg/__init__.py", "from .real import open_conn\n")
        self.add_file("src/pkg/real.py", "def open_conn():\n    return 1\n")
        self.add_file("src/u1.py", "from pkg import open_conn\nopen_conn()\n")
        self.add_file("src/u2.py", "from pkg.real import open_conn\nopen_conn()\n")
        self._assert_owners(["pkg.open_conn"], ["src/u1.py", "src/u2.py"], import_roots=["src"])

    def test_constructors_decorators_references_and_suffix_non_matches(self) -> None:
        self.add_file(
            "real_one.py",
            "import torch.cuda\n"
            "def make(value):\n"
            "    if isinstance(value, torch.cuda.CUDAGraph):\n        return None\n"
            "    return torch.cuda.CUDAGraph()\n",
        )
        self.add_file("dec_one.py", "import pkg\n@pkg.register()\ndef first():\n    pass\n")
        self.add_file("dec_two.py", "from pkg import register\n@register\ndef second():\n    pass\n")
        self.add_file(
            "unrelated.py",
            "class Local:\n    def CUDAGraph(self):\n        return 1\n"
            "    def use(self, obj):\n        return (self.CUDAGraph(), obj.CUDAGraph())\n"
            "def register():\n    return 2\nregister()\n",
        )
        self._assert_owners(
            ["torch.cuda.CUDAGraph", "pkg.register"], ["dec_one.py", "dec_two.py"], subject="pkg.register",
        )

    def test_shadowing_closures_lambdas_comprehensions_and_class_scope(self) -> None:
        self.add_file(
            "owner.py",
            "import sqlite3\nclass Box:\n    sqlite3 = None\n"
            "    def method(self):\n        return sqlite3.connect('a.db')\n",
        )
        self.add_file(
            "shadowed.py",
            "import sqlite3\nfrom sqlite3 import connect\n"
            "def param_shadow(sqlite3, connect):\n    return sqlite3.connect('a'), connect('b')\n"
            "def reassign_shadow():\n    factory = sqlite3.connect\n"
            "    factory = lambda path: path\n    return factory('a')\n"
            "fn = lambda connect: connect('a')\n"
            "items = [connect('a') for connect in [str]]\n",
        )
        self.add_file(
            "closure.py",
            "import sqlite3\ndef outer():\n    factory = sqlite3.connect\n"
            "    def inner():\n        return factory('b.db')\n    return inner\n",
        )
        self._assert_owners(["sqlite3.connect"], ["closure.py", "owner.py"])

    def test_conditional_alternatives_facade_reexports_and_ifexp(self) -> None:
        self.add_file(
            "same.py",
            "def load(flag):\n"
            "    if flag:\n        import sqlite3 as db\n"
            "    else:\n        import sqlite3 as db\n"
            "    return db.connect('a.db')\n",
        )
        self._assert_passes(["sqlite3.connect"])

        self.add_file(
            "ambig_mod.py",
            "def f(flag):\n"
            "    if flag:\n        import sqlite3 as db\n"
            "    else:\n        import other as db\n"
            "    return db.connect('b')\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "ambig_mod.py:6")

        (self.repo / "ambig_mod.py").unlink()
        self.add_file(
            "ifexp.py",
            "import sqlite3\n"
            "def alt(x):\n    return x\n"
            "def f(flag):\n    fn = sqlite3.connect if flag else alt\n    return fn('b')\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "ifexp.py:6")

        (self.repo / "ifexp.py").unlink()
        self.add_file("src/facade.py", "from sqlite3 import connect\n")
        self.add_file(
            "src/bridge.py",
            "def load(flag):\n    pass\n"
            "if True:\n    pass\n"
            "if __debug__:\n    from facade import connect\n"
            "else:\n    from other import connect\n",
        )
        self.add_file("src/user.py", "from bridge import connect\nconnect('b')\n")
        self._assert_unsupported(["sqlite3.connect"], "src/user.py:2", import_roots=["src"])

    def test_conditional_facade_in_function_unknown_alt_and_conditional_reexport(self) -> None:
        self.add_file("facade.py", "from sqlite3 import connect\n")
        self.add_file("other.py", "def connect(x):\n    return x\n")
        self.add_file(
            "fn_facade.py",
            "def f(flag):\n"
            "    if flag:\n        from facade import connect\n"
            "    else:\n        from other import connect\n"
            "    return connect('b')\n"
            "f(True)\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "fn_facade.py:6")

        (self.repo / "fn_facade.py").unlink()
        self.add_file(
            "unknown_alt.py",
            "import sqlite3\n"
            "def f(flag, alt):\n"
            "    fn = sqlite3.connect if flag else alt\n"
            "    return fn('b')\n"
            "f(False, str)\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "unknown_alt.py:4")

        (self.repo / "unknown_alt.py").unlink()
        self.add_file(
            "bridge.py",
            "import os, sqlite3, sys\nfn = sqlite3.connect if sys.argv else os.stat\n",
        )
        self.add_file("user.py", "from bridge import fn\nfn('x')\n")
        self._assert_unsupported(["bridge.fn"], "user.py:2")

    def test_same_file_conditional_and_dynamic_combinations_withhold_pass(self) -> None:
        self.add_file(
            "owner_dyn.py",
            "import os, torch.cuda\n"
            "torch.cuda.CUDAGraph()\n"
            "def f(flag):\n"
            "    db = getattr(torch, 'cuda') if flag else os\n"
            "    return db.CUDAGraph()\n",
        )
        self._assert_unsupported(["torch.cuda.CUDAGraph"], "owner_dyn.py:5")

        (self.repo / "owner_dyn.py").unlink()
        self.add_file(
            "owner_glob.py",
            "import os, sqlite3, sys\n"
            "sqlite3.connect('a')\n"
            "db = sqlite3 if sys.argv else os\n"
            "globals()['db'].connect('b')\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "owner_glob.py:4")

        (self.repo / "owner_glob.py").unlink()
        self.add_file(
            "owner_pure.py",
            "import subprocess\n"
            "subprocess.Popen(['echo'])\n"
            "def f(flag, alt):\n"
            "    launch = subprocess.Popen if flag else alt\n"
            "    return launch(['echo'])\n",
        )
        self._assert_unsupported(["subprocess.Popen"], "owner_pure.py:5")

    def test_conditional_dynamic_escapes_and_globals_shadowing(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect('a')\n")
        self.add_file(
            "b.py",
            "import os, sqlite3\n"
            "def f(flag, name):\n"
            "    db = sqlite3 if flag else os\n"
            "    return getattr(db, name)('b')\n"
            "f(True, 'connect')\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "b.py:4")

        (self.repo / "b.py").unlink()
        self.add_file(
            "c.py",
            "import sqlite3\ndef f(sqlite3):\n    return globals()['sqlite3'].connect('b')\nf(None)\n",
        )
        self._assert_unsupported(["sqlite3.connect"], "c.py:3")

        (self.repo / "a.py").unlink()
        (self.repo / "c.py").unlink()
        self.add_file("t.py", "import torch.cuda\ntorch.cuda.CUDAGraph()\n")
        self.add_file(
            "u.py",
            "import os, torch\n"
            "def f(flag, var):\n"
            "    db = getattr(torch, var) if flag else os\n"
            "    return db.CUDAGraph()\n",
        )
        self._assert_unsupported(["torch.cuda.CUDAGraph"], "u.py:4")

    def test_dynamic_lookup_chains_and_negative_controls(self) -> None:
        self.add_file("graph.py", "import torch.cuda\ntorch.cuda.CUDAGraph()\n")
        self.add_file("dtype.py", "import torch\ndef get_dtype(name):\n    return getattr(torch, name)\n")
        self._assert_passes(["torch.cuda.CUDAGraph"])

        cases = [
            ("esc_const.py", "import torch\ngetattr(torch, 'cuda').CUDAGraph()\n", "esc_const.py:2"),
            (
                "esc_alias.py",
                "import torch\ndef f(var):\n    m = getattr(torch, var)\n    return m.CUDAGraph()\n",
                "esc_alias.py:4",
            ),
            (
                "dyn_cuda.py",
                "import torch.cuda\ndef f(name):\n    return getattr(torch.cuda, name)\n",
                "dyn_cuda.py:3",
            ),
        ]
        for filename, source, needle in cases:
            with self.subTest(filename=filename):
                self.add_file(filename, source)
                self._assert_unsupported(["torch.cuda.CUDAGraph"], needle)
                (self.repo / filename).unlink()

    def test_namespace_lookups_vars_constant_key_and_reexport_owner_dynamic(self) -> None:
        self.add_file("owner.py", "import sqlite3\nsqlite3.connect('a')\n")
        self.add_file("vars_const.py", "import sqlite3\nver = vars(sqlite3)['sqlite_version']\n")
        self.add_file("unrelated.py", "def read(obj, key):\n    return getattr(obj, key)\n")
        self._assert_passes(["sqlite3.connect"])

        cases = [
            ("glob.py", "import sqlite3\nglobals()['sqlite3'].connect('b')\n", "glob.py:2"),
            (
                "mods.py",
                "from sys import modules as mods\nmods['sqlite3'].connect('b')\n",
                "mods.py:2",
            ),
            (
                "loc.py",
                "from sqlite3 import connect\ndef f():\n    return locals()['connect']('b')\n",
                "loc.py:3",
            ),
        ]
        for filename, source, needle in cases:
            with self.subTest(filename=filename):
                self.add_file(filename, source)
                self._assert_unsupported(["sqlite3.connect"], needle)
                (self.repo / filename).unlink()

        (self.repo / "owner.py").unlink()
        self.add_file("src/pkg/__init__.py", "from sqlite3 import connect as open_conn\n")
        self.add_file("src/use.py", "from pkg import open_conn\nopen_conn('a')\n")
        self.add_file("src/dyn.py", "import sqlite3\ndef f(name):\n    return getattr(sqlite3, name)\n")
        self._assert_unsupported(["pkg.open_conn"], "src/dyn.py:3", import_roots=["src"])

    def test_stale_target_and_test_only_target_are_unmeasured(self) -> None:
        self.add_file("app.py", "def ok():\n    return 1\n")
        self.add_file("tests/test_app.py", "import sqlite3\nsqlite3.connect('test.db')\n")
        self._assert_unsupported(
            ["sqlite3.connect"], "sqlite3.connect: no resolved production calls",
        )

    def test_syntax_error_fails_cleanly(self) -> None:
        self.add_file("broken.py", "def incomplete(\n")
        code, check, stderr = self._run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual(check["execution"], "error")
        self.assertIn("broken.py", report_text(check, "reason"))

    def test_mixed_languages_exclude_non_python_without_missing_reader_error(self) -> None:
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("helper.sh", "#!/bin/sh\necho hi\n")
        self.add_file("notes.md", "plain text\n")
        check = self._assert_passes(["sqlite3.connect"])
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))

    def test_whole_tree_detects_unchanged_owner_when_changed_file_adds_second_caller(self) -> None:
        self.add_file("first.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.commit_all("initial owner")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("second.py", "import sqlite3\nsqlite3.connect('b.db')\n")
        self._assert_owners(["sqlite3.connect"], ["first.py", "second.py"], extra_flags=("--diff-base", base))

    def test_missing_python_reader_reports_missing_reader_not_excluded_or_stale(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        descriptor = adapters.ADAPTERS["call_owner"]
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("helper.sh", "#!/bin/sh\necho hi\n")
        self.write_config(_config(["sqlite3.connect"]))
        config = adapters.load_config(self.repo)
        drivers = dict(adapters.language_drivers())
        drivers["python"] = dataclasses.replace(drivers["python"], call_owner=None)
        context = dataclasses.replace(
            fixture_context(root=self.repo, config=config, check=config.checks["call-owner"]),
            files=["db.py", "helper.sh"],
            classes={"db.py": "python", "helper.sh": "bash"},
            inventory_files=["db.py", "helper.sh"],
            language_drivers=drivers,
        )
        run = descriptor.run
        assert run is not None
        result = run(context)
        ledger.record(context, descriptor, result, {})
        self.assertEqual((result.outcome, result.satisfied), ("unsupported", False))
        measurement = result.measurement or {}
        self.assertIn("missing_readers", measurement)
        self.assertEqual(
            measurement["missing_readers"],
            [{"language": "python", "driver": "call_owner", "paths": ["db.py"]}],
        )
        self.assertNotIn("stale target", result.reason or "")
        rows = {row["language"]: row for row in result.ledger if row.get("kind") != "gap"}
        self.assertEqual(rows["python"]["status"], "not measured")
        self.assertEqual(rows["python"]["reason"], "no call_owner reader")
        self.assertEqual(rows["python"]["paths"], ["db.py"])
        self.assertEqual(rows["bash"]["status"], "excluded")

    def test_parses_each_file_once_for_multiple_targets(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.add_file("a.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("b.py", "import subprocess\nsubprocess.Popen(['echo'])\n")
        with mock.patch.object(reader, "read_python", wraps=python_syntax.read_python) as parse:
            evidence = reader.measure_call_owner(
                self.repo,
                ["a.py", "b.py"],
                (".",),
                frozenset({"sqlite3.connect", "subprocess.Popen", "os.system"}),
            )
        self.assertEqual(parse.call_count, 2)
        self.assertEqual(
            [(row.target, row.path) for row in evidence],
            [("sqlite3.connect", "a.py"), ("subprocess.Popen", "b.py")],
        )


class CallOwnerBindingTests(FixtureCase):
    def _assert_sites(
        self, source: str, expected: list[tuple[int, str]], *dependencies: str,
    ) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.add_file("b.py", source)
        evidence = reader.measure_call_owner(
            self.repo, ["b.py", *dependencies], (".",), frozenset({"sqlite3.connect"}),
        )
        self.assertEqual([(row.path, row.line, row.status) for row in evidence], [
            ("b.py", line, status) for line, status in expected
        ])

    def test_reexport_targets_share_all_call_sites(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.add_file("bridge.py", "from sqlite3 import connect as fn\n")
        self.add_file("b.py", "from bridge import fn\nfn(':memory:')\n")
        self.add_file("a.py", "import sqlite3\nsqlite3.connect(':memory:')\n")
        targets = ("bridge.fn", "sqlite3.connect")
        rows = reader.measure_call_owner(
            self.repo, ["a.py", "bridge.py", "b.py"], (".",), frozenset(targets),
        )
        self.assertEqual(
            [(row.target, row.path, row.status) for row in rows],
            [(target, path, "resolved") for target in targets for path in ("a.py", "b.py")],
        )

    def test_dynamic_modules_require_a_matching_suffix(self) -> None:
        for lookup in ("sys.modules[key]", "sys.modules.get(key)", "importlib.import_module(key)"):
            with self.subTest(lookup=lookup):
                self._assert_sites(
                    f"import sys, importlib\ndef use(key):\n    db = {lookup}\n"
                    "    db.unrelated()\n    db.connect(':memory:')\n",
                    [(5, "ambiguous")],
                )

    def test_namespace_get_tracks_constant_variable_and_conditional_keys(self) -> None:
        for lookup in (
            "vars(sqlite3).get('connect', None)", "vars(sqlite3).get(key)",
            "globals().get('sqlite3').connect", "globals().get(key).connect",
            "locals().get('sqlite3').connect", "locals().get(key).connect",
            "sys.modules.get('sqlite3').connect", "(sys.modules if key else {}).get(key).connect",
            "(vars(sqlite3) if key else {}).get('connect')",
        ):
            with self.subTest(lookup=lookup):
                self._assert_sites(
                    f"import sqlite3, sys\nkey = sys.argv[1]\n{lookup}(':memory:')\n", [(3, "ambiguous")],
                )

    def test_transitive_facade_dynamic_and_star_lookups(self) -> None:
        self.add_file("bridge.py", "from sqlite3 import connect as fn\n")
        self.add_file("facade.py", "from bridge import fn as open_conn\n")
        for lookup in ("getattr(facade, name)", "vars(facade)[name]"):
            with self.subTest(lookup=lookup):
                self._assert_sites(
                    f"import facade\ndef use(name): return {lookup}(':memory:')\n",
                    [(2, "ambiguous")], "bridge.py", "facade.py",
                )
        self._assert_sites("from facade import *\n", [(1, "ambiguous")], "bridge.py", "facade.py")
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.add_file("b.py", "from sqlite3 import *\n")
        rows = reader.measure_call_owner(
            self.repo, ["b.py", "bridge.py", "facade.py"], (".",), frozenset({"facade.open_conn"}),
        )
        self.assertEqual([(row.target, row.status) for row in rows], [("facade.open_conn", "ambiguous")])

    def test_global_writes_reach_live_and_deferred_callers(self) -> None:
        self._assert_sites(
            "import sqlite3\nf = str\ndef helper(): return f('b')\n"
            "def init():\n    global f\n    f = sqlite3.connect\ninit()\nf('b')\nhelper()\n",
            [(3, "ambiguous"), (8, "ambiguous")],
        )
        self._assert_sites(
            "class Setup:\n    def init(self):\n        global f\n"
            "        from sqlite3 import connect as f\nSetup().init()\nf('b')\n", [(6, "resolved")],
        )

    def test_closures_capture_late_and_nonlocal_bindings(self) -> None:
        definitions = ("def use(): return f('b')", "async def use(): return f('b')", "use = lambda: f('b')")
        for definition in definitions:
            with self.subTest(definition=definition):
                self._assert_sites(
                    f"def outer():\n    f = str\n    {definition}\n    f('unrelated')\n"
                    "    from sqlite3 import connect as f\n    return use\n", [(3, "ambiguous")],
                )
        self._assert_sites(
            "import sqlite3\ndef outer():\n    f = str\n    def use(): return f('b')\n"
            "    def init():\n        nonlocal f\n        f = sqlite3.connect\n    init()\n    use()\n",
            [(4, "ambiguous")],
        )

    def test_match_fallthrough_depends_on_unguarded_default(self) -> None:
        for pattern in ("1", "_ if False", "capture if False"):
            with self.subTest(pattern=pattern):
                self._assert_sites(
                    f"from sqlite3 import connect as f\nmatch 2:\n    case {pattern}: f = str\nf('b')\n",
                    [(4, "ambiguous")],
                )
        self._assert_sites("from sqlite3 import connect as f\nmatch 2:\n    case _: f = str\nf('b')\n", [])

    def test_loop_back_edges_reach_earlier_calls(self) -> None:
        for loop in ("for i in range(2)", "async for i in stream", "while keep_going()"):
            with self.subTest(loop=loop):
                self._assert_sites(
                    f"import sqlite3\nasync def run(stream):\n    f = str\n    {loop}:\n"
                    "        if ready(): f('b')\n        f = sqlite3.connect\n", [(5, "ambiguous")],
                )

    def test_exceptions_keep_intermediate_writes(self) -> None:
        for handler in ("except ZeroDivisionError", "finally"):
            with self.subTest(handler=handler):
                self._assert_sites(
                    "import sqlite3\nf = str\ntry:\n    f = sqlite3.connect\n    1/0\n    f = str\n"
                    f"{handler}:\n    f('b')\n", [(8, "ambiguous")],
                )

    def test_comprehension_walrus_and_parallel_unpacking(self) -> None:
        for assignment in (
            "[(f := sqlite3.connect) for _ in range(1)]", "f, g = sqlite3.connect, str",
            "[g, f] = [str, sqlite3.connect]", "g = sqlite3.connect\ng, f = str, g",
        ):
            with self.subTest(assignment=assignment):
                self._assert_sites(
                    f"import sqlite3\n{assignment}\nf('b')\n", [(3 + assignment.count("\n"), "resolved")],
                )

    def test_nested_alias_flow_through_annotations_and_pattern_captures(self) -> None:
        self._assert_sites(
            "import sqlite3\ndef outer(data: dict) -> object:\n"
            "    def use(): return f('b')\n"
            "    try:\n        with resource() as handle:\n            f: object = sqlite3.connect\n"
            "    except ValueError as error:\n        f = str\n"
            "    match data:\n        case {'key': item, **rest}: f = bytes\n"
            "    return use\n",
            [(3, "ambiguous")],
        )

    def test_assignment_expression_and_deletion_in_live_scope(self) -> None:
        self._assert_sites(
            "import sqlite3\ncount = 0\ncount += 1\n(f := sqlite3.connect)('b')\n"
            "del f\nf = str\nf('unrelated')\n",
            [(4, "resolved")],
        )

    def test_dynamic_attribute_on_tracked_module_dictionary_entry(self) -> None:
        self._assert_sites(
            "import sys\ndef use(name): return getattr(sys.modules.get('sqlite3'), name)('b')\n",
            [(2, "ambiguous")],
        )

    def test_growing_export_cycle_does_not_hide_an_unrelated_owner(self) -> None:
        self.add_file("bridge.py", "from bridge import nested\nnested = nested.child\n")
        self._assert_sites("import sqlite3\nsqlite3.connect('b')\n", [(2, "resolved")], "bridge.py")

    def test_no_configured_calls_requires_no_source_reads(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        reader = importlib.import_module("quality_gate.python_call_owner")
        self.assertEqual(reader.measure_call_owner(self.repo, ["missing.py"], (".",), frozenset()), [])

    def test_deferred_calls_preserve_prior_and_later_bindings(self) -> None:
        helper = "def helper(): return f(':memory:')\n"
        assign = "f = sqlite3.connect\n"
        reset = "f = str\n"
        cases = (
            (helper + assign + "helper()\n", 2, "resolved"),
            (reset + "helper = lambda: f(':memory:')\n" + assign + "helper()\n", 3, "ambiguous"),
            (reset + helper + assign + "helper()\n" + reset, 3, "ambiguous"),
            (reset + helper + "if sys.argv: f = sqlite3.connect\nhelper()\n", 3, "ambiguous"),
            (
                reset + helper + "if sys.argv:\n    f = sqlite3.connect\n    helper()\n" + reset,
                3, "ambiguous",
            ),
            (
                assign + helper + "if sys.argv:\n    helper()\n    f = str\nelse:\n    f = bytes\n",
                3, "ambiguous",
            ),
        )
        for source, line, status in cases:
            with self.subTest(source=source):
                self._assert_sites("import sqlite3, sys\n" + source, [(line, status)])

    def test_global_history_crosses_blocks_and_respects_lexical_declarations(self) -> None:
        for block in ("for _ in range(1):", "try:", "if True:"):
            with self.subTest(block=block):
                finish = "finally: pass\n" if block == "try:" else ""
                self._assert_sites(
                    "import sqlite3\nasync def helper(): return f('b')\n"
                    f"{block}\n    f = sqlite3.connect\n    f = str\n{finish}",
                    [(2, "ambiguous")],
                )
        self._assert_sites(
            "from sqlite3 import connect\ndef outer(connect):\n"
            "    def inner():\n        global connect\n        connect('b')\n"
            "    def shadow():\n        nonlocal connect\n        connect('b')\n        connect = str\n",
            [(5, "resolved")],
        )

    def test_facade_modules_resolve_attributes_after_the_choice(self) -> None:
        self.add_file("facade.py", "from sqlite3 import connect\n")
        self.add_file("other.py", "def connect(x): return x\n")
        self.add_file("bridge.py", "import facade, other, sys\ndb = facade if sys.argv else other\n")
        cases = (
            (
                "import facade, other\ndef f(flag):\n    db = facade if flag else other\n"
                "    return db.connect('b')\nf(True)\n",
                4,
            ),
            ("from bridge import db\ndb.connect('b')\n", 2),
        )
        for source, line in cases:
            with self.subTest(source=source):
                self._assert_sites(source, [(line, "ambiguous")], "facade.py", "other.py", "bridge.py")

    def test_attribute_on_conditional_module_survives_assignment_and_export(self) -> None:
        self.add_file("other.py", "def connect(x): return x\n")
        for module in ("os", "other"):
            with self.subTest(module=module):
                binding = f"import sqlite3, {module}, sys\nfn = (sqlite3 if sys.argv else {module}).connect\n"
                self._assert_sites(binding + "fn('b')\n", [(3, "ambiguous")], "other.py")
                self._assert_sites(
                    binding + "def helper(): return fn('b')\nhelper()\n", [(3, "ambiguous")], "other.py",
                )
                self.add_file("bridge.py", binding)
                self._assert_sites(
                    "from bridge import fn\nfn('b')\n", [(2, "ambiguous")], "bridge.py", "other.py",
                )

    def test_conditional_module_lookups_keep_dynamic_evidence(self) -> None:
        for lookup in (
            "vars(db)['connect']", "vars(db)[name]", "getattr(db, name)", "getattr(db, 'connect')",
            "locals()['db'].connect", "db.__dict__['connect']",
        ):
            with self.subTest(lookup=lookup):
                self._assert_sites(
                    "import sqlite3, os\ndef f(flag, name):\n    db = sqlite3 if flag else os\n"
                    f"    return {lookup}(':memory:')\nf(True, 'connect')\n",
                    [(4, "ambiguous")],
                )

    def test_conditional_namespace_and_lookup_aliases(self) -> None:
        cases = (
            ("if sys.argv: db = sqlite3\nelse: db = os\nvars(db)['connect']('b')\n", 4),
            ("key = 'sqlite3'\ntable = globals() if sys.argv else {}\ntable[key].connect('b')\n", 4),
            ("table = sqlite3.__dict__ if sys.argv else {}\ntable['connect']('b')\n", 3),
            ("table = vars(sqlite3)\ntable['connect']('b')\n", 3),
            ("table = vars(sqlite3) if sys.argv else {}\ntable['connect']('b')\n", 3),
            ("table = globals() if sys.argv else {}\ntable['sqlite3'].connect('b')\n", 3),
            ("lookup = vars if sys.argv else dict\nlookup(sqlite3)['connect']('b')\n", 3),
            ("mods = sys.modules if sys.argv else {}\nmods['sqlite3'].connect('b')\n", 3),
            ("lookup = getattr if sys.argv else str\nlookup(sqlite3, 'connect')('b')\n", 3),
            ("lookup = locals if sys.argv else globals\nlookup()['sqlite3'].connect('b')\n", 3),
            ("if sys.argv:\n    db = sqlite3\n    globals()['db'].connect('b')\ndb = None\n", 4),
            ("import sqlite3 as db\nglobals()['db'].connect('b')\ndb = None\n", 3),
        )
        for source, line in cases:
            with self.subTest(source=source):
                self._assert_sites("import sqlite3, os, sys\n" + source, [(line, "ambiguous")])

    def test_local_and_global_namespaces_distinguish_shadowed_bindings(self) -> None:
        self._assert_sites(
            "import sqlite3 as db\ndef f(db):\n    locals()['db'].connect('b')\n"
            "    globals()['db'].connect('b')\nf(None)\n",
            [(4, "ambiguous")],
        )
        self._assert_sites(
            "db = None\ndef f():\n    import sqlite3 as db\n    globals()['db'].connect('b')\n"
            "    locals()['db'].connect('b')\n",
            [(5, "ambiguous")],
        )


class CallOwnerUnitTests(unittest.TestCase):
    def test_aggregate_combines_findings_and_ambiguous_sites(self) -> None:
        self.assertIn("call_owner", adapters.ADAPTERS)
        module = importlib.import_module("quality_gate.call_owner")
        evidence_cls = module.CallEvidence
        rows = [
            evidence_cls(target="a.b", path="p1.py", line=2, enclosing="f", status="resolved"),
            evidence_cls(target="a.b", path="p2.py", line=5, enclosing="g", status="resolved"),
            evidence_cls(
                target="c.d", path="p3.py", line=9, enclosing="h", status="ambiguous",
                detail="conditional binding",
            ),
        ]
        findings, owner_map, not_measured, unmeasured = module._aggregate(("a.b", "c.d", "e.f"), rows)
        self.assertEqual([item.subject for item in findings], ["a.b"])
        self.assertEqual(findings[0].value, 1)
        self.assertEqual(owner_map, {"a.b": ["p1.py", "p2.py"], "c.d": [], "e.f": []})
        self.assertEqual(len(not_measured), 2)
        self.assertEqual(len(unmeasured), 1)
        self.assertEqual(Path(unmeasured[0].path).as_posix(), "p3.py")
