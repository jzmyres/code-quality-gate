"""Exercise the optional call_owner adapter and its Python resolution rules."""
from __future__ import annotations

import dataclasses
import unittest
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG, PARTIAL_EXIT, FixtureCase, fixture_context, output, report_array, report_object,
    report_rows, report_text,
)

from quality_gate import adapters, call_owner, policy, python_call_owner, python_syntax
from quality_gate.call_owner import CallEvidence

__all__ = ()


def _config(calls: list[str] | None = None, *, extra: str = "", import_roots: list[str] | None = None) -> str:
    prefix = BASE_CONFIG
    if import_roots is not None:
        roots = ", ".join(f'"{root}"' for root in import_roots)
        prefix = f"python_import_roots = [{roots}]\n" + prefix
    if calls is None:
        return prefix + "\n[checks.call-owner]\nadapter = \"call_owner\"\n" + extra
    formatted = ", ".join(f'"{name}"' for name in calls)
    return prefix + f'\n[checks.call-owner]\nadapter = "call_owner"\ncalls = [{formatted}]\n' + extra


def _location_paths(finding: dict[str, object]) -> list[str]:
    return [str(report_object(loc)["path"]) for loc in report_array(finding, "locations")]


class CallOwnerPolicyTests(FixtureCase):
    def test_valid_opt_in_and_descriptor_contract(self) -> None:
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
        loaded = adapters.load_config(self.repo)
        check = loaded.checks["call-owner"]
        self.assertEqual(check.metric_version, "call-owner/1")
        self.assertEqual(check.evidence, ("static",))
        self.assertEqual(check.threshold, 0)

    def test_omitted_check_adds_no_call_owner_work(self) -> None:
        self.write_config(BASE_CONFIG)
        self.add_file("app.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        with mock.patch.object(python_call_owner, "measure_call_owner") as measure:
            result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        measure.assert_not_called()
        self.assertNotIn("call-owner", [row["id"] for row in report_rows(document, "checks")])

    def test_missing_and_empty_calls_are_rejected(self) -> None:
        for text, expected in (
            (_config(None), "checks.call-owner.calls"),
            (_config([]), "an empty list"),
        ):
            with self.subTest(expected=expected):
                self.write_config(text)
                result = self.run_qg("check", "--only", "call-owner")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(expected, result.stderr)

    def test_invalid_target_spellings_and_duplicates_are_rejected(self) -> None:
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
                self.write_config(_config(targets))
                result = self.run_qg("check", "--only", "call-owner")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(expected, result.stderr)

    def test_unknown_policy_keys_are_rejected(self) -> None:
        for extra_key in (
            'owner_modules = ["a.py"]\n',
            'allowed_sites = ["a.py"]\n',
            "threshold = 1\n",
            "exceptions = []\n",
        ):
            key_name = extra_key.split("=", maxsplit=1)[0].strip()
            with self.subTest(key=key_name):
                self.write_config(_config(["sqlite3.connect"], extra=extra_key))
                result = self.run_qg("check", "--only", "call-owner")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f"checks.call-owner.{key_name}: unknown key", result.stderr)


class CallOwnerResolutionTests(FixtureCase):
    def run_check(
        self,
        calls: list[str],
        *,
        import_roots: list[str] | None = None,
        extra_flags: tuple[str, ...] = (),
    ) -> tuple[int, dict[str, object], str]:
        self.write_config(_config(calls, import_roots=import_roots))
        result, document = self.run_json("--only", "call-owner", *extra_flags)
        return result.returncode, self.check_by_id(document, "call-owner"), result.stderr

    def test_single_owner_multiple_calls_passes(self) -> None:
        self.add_file(
            "storage.py",
            "import sqlite3\n"
            "def first():\n    return sqlite3.connect('a.db')\n"
            "def second():\n    return sqlite3.connect('b.db')\n",
        )
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])

    def test_two_and_five_owners_report_exact_cardinality(self) -> None:
        self.add_file("one.py", "import sqlite3\nsqlite3.connect('1.db')\n")
        self.add_file("two.py", "from sqlite3 import connect\nconnect('2.db')\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("fail", False))
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "call_owner/multiple-owners")
        self.assertEqual(findings[0]["subject"], "sqlite3.connect")
        self.assertEqual(findings[0]["value"], 1)
        self.assertIn("sqlite3.connect has 2 production owners", report_text(findings[0], "message"))
        self.assertIn("one.py:2", report_text(findings[0], "message"))
        self.assertIn("two.py:2", report_text(findings[0], "message"))

        for name in ("three", "four", "five"):
            self.add_file(f"{name}.py", "import sqlite3 as db\ndb.connect('x.db')\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["value"], 4)

    def test_multiple_targets_are_judged_independently(self) -> None:
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("p1.py", "import subprocess\nsubprocess.Popen(['echo'])\n")
        self.add_file("p2.py", "from subprocess import Popen\nPopen(['echo'])\n")
        code, check, stderr = self.run_check(["sqlite3.connect", "subprocess.Popen"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual([item["subject"] for item in findings], ["subprocess.Popen"])
        self.assertEqual(findings[0]["value"], 1)

    def test_aliases_local_imports_and_single_binding_aliases(self) -> None:
        self.add_file(
            "a.py",
            "import sqlite3 as db\n"
            "def f():\n    return db.connect('a.db')\n",
        )
        self.add_file(
            "b.py",
            "def f():\n"
            "    from sqlite3 import connect as open_db\n"
            "    factory = open_db\n"
            "    return factory('b.db')\n",
        )
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(findings[0]["value"], 1)
        self.assertEqual(_location_paths(findings[0]), ["a.py", "b.py"])

    def test_relative_imports_package_reexports_and_qualified_module_alias(self) -> None:
        self.add_file("src/pkg/__init__.py", "from .engine import open_conn as connect_db\n")
        self.add_file("src/pkg/engine.py", "def open_conn():\n    return 1\n")
        self.add_file("src/pkg/sub/a.py", "from .. import engine\nengine.open_conn()\n")
        self.add_file("src/pkg/sub/b.py", "from pkg import connect_db\nconnect_db()\n")
        code, check, stderr = self.run_check(["pkg.engine.open_conn"], import_roots=["src"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(findings[0]["subject"], "pkg.engine.open_conn")
        self.assertEqual(findings[0]["value"], 1)
        self.assertEqual(_location_paths(findings[0]), ["src/pkg/sub/a.py", "src/pkg/sub/b.py"])

    def test_reexport_cycle_terminates_cleanly(self) -> None:
        self.add_file("src/pkg/a.py", "from .b import target\n")
        self.add_file("src/pkg/b.py", "from .a import target\n")
        self.add_file("src/pkg/c.py", "from .a import target\ntarget()\n")
        evidence = python_call_owner.measure_call_owner(
            self.repo,
            ["src/pkg/a.py", "src/pkg/b.py", "src/pkg/c.py"],
            ("src",),
            frozenset({"pkg.a.target"}),
        )
        self.assertEqual([row.path for row in evidence], ["src/pkg/c.py"])
        self.assertEqual(evidence[0].status, "resolved")

    def test_target_configured_as_reexport_matches_direct_and_reexport_calls(self) -> None:
        self.add_file("src/pkg/__init__.py", "from .real import open_conn\n")
        self.add_file("src/pkg/real.py", "def open_conn():\n    return 1\n")
        self.add_file("src/u1.py", "from pkg import open_conn\nopen_conn()\n")
        self.add_file("src/u2.py", "from pkg.real import open_conn\nopen_conn()\n")
        code, check, stderr = self.run_check(["pkg.open_conn"], import_roots=["src"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(findings[0]["subject"], "pkg.open_conn")
        self.assertEqual(findings[0]["value"], 1)

    def test_constructors_decorators_references_and_suffix_non_matches(self) -> None:
        self.add_file(
            "real_one.py",
            "import torch.cuda\n"
            "def make(value):\n"
            "    if isinstance(value, torch.cuda.CUDAGraph):\n"
            "        return None\n"
            "    return torch.cuda.CUDAGraph()\n",
        )
        self.add_file(
            "dec_one.py",
            "import pkg\n"
            "@pkg.register()\n"
            "def first():\n    pass\n",
        )
        self.add_file(
            "dec_two.py",
            "from pkg import register\n"
            "@register\n"
            "def second():\n    pass\n",
        )
        self.add_file(
            "unrelated.py",
            "class Local:\n"
            "    def CUDAGraph(self):\n        return 1\n"
            "    def use(self, obj):\n        return (self.CUDAGraph(), obj.CUDAGraph())\n"
            "def register():\n    return 2\n"
            "register()\n",
        )
        code, check, stderr = self.run_check(["torch.cuda.CUDAGraph", "pkg.register"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual([item["subject"] for item in findings], ["pkg.register"])
        self.assertEqual(_location_paths(findings[0]), ["dec_one.py", "dec_two.py"])

    def test_shadowing_closures_lambdas_comprehensions_and_class_scope(self) -> None:
        self.add_file(
            "owner.py",
            "import sqlite3\n"
            "class Box:\n"
            "    sqlite3 = None\n"
            "    def method(self):\n"
            "        return sqlite3.connect('a.db')\n",
        )
        self.add_file(
            "shadowed.py",
            "import sqlite3\n"
            "from sqlite3 import connect\n"
            "def param_shadow(sqlite3, connect):\n"
            "    return sqlite3.connect('a'), connect('b')\n"
            "def reassign_shadow():\n"
            "    factory = sqlite3.connect\n"
            "    factory = lambda path: path\n"
            "    return factory('a')\n"
            "fn = lambda connect: connect('a')\n"
            "items = [connect('a') for connect in [str]]\n",
        )
        self.add_file(
            "closure.py",
            "import sqlite3\n"
            "def outer():\n"
            "    factory = sqlite3.connect\n"
            "    def inner():\n"
            "        return factory('b.db')\n"
            "    return inner\n",
        )
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(_location_paths(findings[0]), ["closure.py", "owner.py"])

    def test_conditional_imports_and_same_target_branches(self) -> None:
        self.add_file(
            "same.py",
            "def load(flag):\n"
            "    if flag:\n"
            "        import sqlite3 as db\n"
            "    else:\n"
            "        import sqlite3 as db\n"
            "    return db.connect('a.db')\n",
        )
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))

        self.add_file(
            "ambig.py",
            "def load(flag):\n"
            "    if flag:\n"
            "        from sqlite3 import connect as open_db\n"
            "    else:\n"
            "        from other import connect as open_db\n"
            "    return open_db('a.db')\n",
        )
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        not_measured = report_array(check, "measurement", "not_measured")
        self.assertTrue(any("ambig.py:6" in str(item) for item in not_measured), not_measured)

    def test_dynamic_lookups_withhold_pass_without_flagging_unrelated_code(self) -> None:
        self.add_file("owner.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("unrelated.py", "def read(obj, key):\n    return getattr(obj, key)\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))

        self.add_file("dyn.py", "import sqlite3\nfn = getattr(sqlite3, 'connect')\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        not_measured = report_array(check, "measurement", "not_measured")
        self.assertTrue(any("dyn.py:2" in str(item) for item in not_measured), not_measured)

    def test_root_package_dynamic_lookup_ignores_unrelated_deep_target(self) -> None:
        self.add_file("graph.py", "import torch.cuda\ntorch.cuda.CUDAGraph()\n")
        self.add_file("dtype.py", "import torch\ndef get_dtype(name):\n    return getattr(torch, name)\n")
        code, check, stderr = self.run_check(["torch.cuda.CUDAGraph"])
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))
        self.add_file(
            "dyn_cuda.py",
            "import torch.cuda\ndef lookup(name):\n    return getattr(torch.cuda, name)\n",
        )
        code, check, stderr = self.run_check(["torch.cuda.CUDAGraph"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        not_measured = report_array(check, "measurement", "not_measured")
        self.assertTrue(any("dyn_cuda.py:3" in str(item) for item in not_measured), not_measured)

    def test_stale_target_and_test_only_target_are_unmeasured(self) -> None:
        self.add_file("app.py", "def ok():\n    return 1\n")
        self.add_file("tests/test_app.py", "import sqlite3\nsqlite3.connect('test.db')\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        not_measured = report_array(check, "measurement", "not_measured")
        self.assertTrue(
            any("sqlite3.connect: no resolved production calls" in str(item) for item in not_measured),
            not_measured,
        )

    def test_syntax_error_fails_cleanly(self) -> None:
        self.add_file("broken.py", "def incomplete(\n")
        code, check, stderr = self.run_check(["sqlite3.connect"])
        self.assertEqual(code, 1, stderr)
        self.assertEqual(check["execution"], "error")
        self.assertIn("broken.py", report_text(check, "reason"))

    def test_mixed_languages_exclude_non_python_without_missing_reader_error(self) -> None:
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("helper.sh", "#!/bin/sh\necho hi\n")
        self.add_file("notes.md", "plain text\n")
        self.write_config(_config(["sqlite3.connect"]))
        result, document = self.run_json("--only", "call-owner")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(document, "call-owner")
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))
        bash_rows = [
            row for row in report_rows(document, "ledger")
            if row["check"] == "call-owner" and row["language"] == "bash"
        ]
        self.assertEqual(len(bash_rows), 1)
        self.assertEqual(bash_rows[0]["status"], "excluded")

    def test_whole_tree_detects_unchanged_owner_when_changed_file_adds_second_caller(self) -> None:
        self.add_file("first.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.commit_all("initial owner")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("second.py", "import sqlite3\nsqlite3.connect('b.db')\n")
        code, check, stderr = self.run_check(["sqlite3.connect"], extra_flags=("--diff-base", base))
        self.assertEqual(code, 1, stderr)
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 1)
        self.assertEqual(_location_paths(findings[0]), ["first.py", "second.py"])

    def test_missing_python_reader_withholds_pass(self) -> None:
        self.add_file("db.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.write_config(_config(["sqlite3.connect"]))
        config = adapters.load_config(self.repo)
        drivers = dict(adapters.language_drivers())
        drivers["python"] = dataclasses.replace(drivers["python"], call_owner=None)
        context = dataclasses.replace(
            fixture_context(root=self.repo, config=config, check=config.checks["call-owner"]),
            files=["db.py"],
            classes={"db.py": "python"},
            inventory_files=["db.py"],
            language_drivers=drivers,
        )
        run = call_owner.ADAPTER.run
        assert run is not None
        result = run(context)
        self.assertEqual((result.outcome, result.satisfied), ("unsupported", False))

    def test_parses_each_file_once_for_multiple_targets(self) -> None:
        self.add_file("a.py", "import sqlite3\nsqlite3.connect('a.db')\n")
        self.add_file("b.py", "import subprocess\nsubprocess.Popen(['echo'])\n")
        with mock.patch.object(
            python_call_owner, "read_python", wraps=python_syntax.read_python,
        ) as reader:
            evidence = python_call_owner.measure_call_owner(
                self.repo,
                ["a.py", "b.py"],
                (".",),
                frozenset({"sqlite3.connect", "subprocess.Popen", "os.system"}),
            )
        self.assertEqual(reader.call_count, 2)
        self.assertEqual(
            [(row.target, row.path) for row in evidence],
            [("sqlite3.connect", "a.py"), ("subprocess.Popen", "b.py")],
        )


class CallOwnerUnitTests(unittest.TestCase):
    def test_aggregate_combines_findings_and_ambiguous_sites(self) -> None:
        rows = [
            CallEvidence(target="a.b", path="p1.py", line=2, enclosing="f", status="resolved"),
            CallEvidence(target="a.b", path="p2.py", line=5, enclosing="g", status="resolved"),
            CallEvidence(
                target="c.d", path="p3.py", line=9, enclosing="h", status="ambiguous",
                detail="conditional binding",
            ),
        ]
        findings, owner_map, not_measured, unmeasured = call_owner._aggregate(("a.b", "c.d", "e.f"), rows)
        self.assertEqual([item.subject for item in findings], ["a.b"])
        self.assertEqual(findings[0].value, 1)
        self.assertEqual(owner_map, {"a.b": ["p1.py", "p2.py"], "c.d": [], "e.f": []})
        self.assertEqual(len(not_measured), 2)
        self.assertEqual(len(unmeasured), 1)
        self.assertEqual(Path(unmeasured[0].path).as_posix(), "p3.py")
