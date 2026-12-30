"""Judge working trees and committed changes through the public command."""
from collections.abc import Callable, Mapping
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

from support import FixtureCase, fixture_context, output, report_object, report_rows, report_strings

from quality_gate import adapters, checks, python_lang, runner
from quality_gate.adapter_core import CatalogRule
from quality_gate.payload import payload_digest


class ChangeTests(FixtureCase):
    """Check how the gate selects a base and detects regressions in each static check."""

    def setUp(self) -> None:
        """Declare the static readers used in this isolated policy."""
        super().setUp()
        self.write_config(self.read_file("quality-gate.toml") + """
[checks.change]
adapter = "change"

[checks.shape]
adapter = "shape"

[checks.unused]
adapter = "unused"
""")

    def test_reuse_static_results(self) -> None:
        """Run each candidate reader once even when change is selected first."""
        self.add_file("a.py", "print(1)\n")
        self.commit_all()
        check, _ = self.run_json("--only", "change", "shape", "unused", "--diff-base", "HEAD")
        self.assertEqual(check.returncode, 0, output(check))
        self.assertEqual(output(check).count("check: unused (unused)"), 1)
        check, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertIn("change: candidate unused finished", check.stderr)

    def test_base_history_reads_share_one_checkout_digest(self) -> None:
        """History reads on the same base must pay for its contents only once."""
        self.add_file("entry.py", "def abandoned(): return 1\n")
        self.commit_all()
        self.add_file("entry.py", "def abandoned(): return 2\n")
        counts = self.base / "checkout-reads"

        def record(root: Path) -> str:
            if (root / "entry.py").is_file() and root != self.repo:
                with counts.open("a") as stream:
                    print("scan", file=stream)
            return payload_digest(root)

        with mock.patch.object(runner, "payload_digest", record):
            result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(counts.read_text().splitlines(), ["scan"])

    def test_dynamic_sites(self) -> None:
        """Count gaps independently of their location and of unused definitions."""
        self.add_file("a.py", "def dormant(): return 1\nexec(input())\n")
        self.commit_all()
        self.add_file("a.py", "exec(input())\n")
        clean, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(clean.returncode, 0, output(clean))
        self.add_file("a.py", "exec(input())\nexec(input())\n")
        worse, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(worse.returncode, 1, output(worse))
        self.assertIn("unmeasured sites 1 -> 2", worse.stdout)
        self.assertIn("1 rules better, 3 worse", worse.stdout)

    def test_first_production_function(self) -> None:
        """Compare a tests-only tree against its first production decision."""
        self.add_file("tests/test_app.py", "import unittest\n")
        self.commit_all()
        self.add_file("app.py", "def choose(x): return x if x else 1\nprint(choose(0))\n")
        _, document = self.run_json("--only", "change", "--diff-base", "HEAD")
        check = self.check_by_id(document, "change")
        subjects = [row["subject"] for row in report_rows(check, "findings")]
        self.assertNotIn("missing complexity facts", str(subjects))
        self.assertIn("production decisions 0 -> 1 without a test proved red", str(subjects))

    def test_growth_and_dead_code(self) -> None:
        """Accept deletion and tested growth while rejecting more dead code."""
        self.add_file("a.py", "def dormant(): return 1\n")
        self.commit_all()
        self.git("switch", "-c", "topic")
        self.add_file("a.py", "print('hello')\n")
        self.commit_all("fix (remove dormant code)")
        result, _ = self.run_json("--only", "change")
        self.assertEqual(result.returncode, 0, output(result))
        self.add_file("a.py", "def double(x): return x * 2\nprint(double(3))\n")
        self.add_file(
            "tests/test_double.py",
            "from a import double\n\ndef test_double():\n    assert double(3) == 6\n",
        )
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("complexity", result.stdout)
        self.assertIn("lines", result.stdout)
        self.add_file("a.py", "def lost(): return 1\ndef forgotten(): return 2\n")
        self.commit_all("feat (add output)")
        result, _ = self.run_json("--only", "change")
        self.assertIn("change/findings", result.stdout)
        self.assertIn("unused", result.stdout)

    def test_missing_inputs(self) -> None:
        """Missing history and malformed code cannot pass."""
        self.assertIn("--diff-base", output(self.run_qg("check", "--only", "change")))
        self.commit_all()
        self.add_file("a.py", "def broken(\n")
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertNotEqual(result.returncode, 0)

    def test_remote_without_head(self) -> None:
        """Require a remote branch and use its history when fetch omitted the HEAD alias."""
        self.commit_all()
        self.git("remote", "add", "origin", ".")
        missing = self.run_qg("check", "--only", "shape")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("cannot resolve the default branch base", output(missing))
        self.add_file("a.py", "def extra(): return 3\n")
        self.commit_all("refactor (extract extra)")
        for branch in ("master", "main"):
            reference = f"refs/remotes/origin/{branch}"
            self.git("update-ref", reference, "HEAD^")
            result, doc = self.run_json("--only", "shape")
            self.assertIn(reference, result.stdout)
            check = self.check_by_id(doc, "shape")
            self.assertEqual(report_rows(check, "measurement", "refactor_commits")[0]["status"], "pass")

    def test_default_range(self) -> None:
        """Reject a refactor that raises complexity since the branch forked from main."""
        self.commit_all()
        self.git("switch", "-c", "topic")
        self.add_file("a.py", "def extra(): return 3\n")
        self.commit_all("refactor (extract a constant)")
        flat, _ = self.run_json("--only", "shape")
        self.assertEqual(flat.returncode, 0, output(flat))
        self.add_file("a.py", "def extra(flag): return 3 if flag else 0\n")
        self.commit_all("refactor (extract extra)")
        result, _ = self.run_json("--only", "shape")
        self.assertIn("shape/RC", result.stdout)

    def test_intermediate(self) -> None:
        """A transient name is evidence only on a newly added literal line."""
        self.add_file("app.py", "print('gone.txt')\n")
        self.commit_all()
        self.git("switch", "-c", "topic")
        temporary = self.add_file("gone.txt", "staging\n")
        self.commit_all("feat (stage a file)")
        temporary.unlink()
        self.commit_all("fix (remove staging file)")
        clean, _ = self.run_json("--only", "change")
        self.assertEqual(clean.returncode, 0, output(clean))
        self.add_file("app.py", "print('gone.txt')\nprint('gone.txt')\n")
        result, _ = self.run_json("--only", "change")
        self.assertIn("change/intermediate", result.stdout)

    def test_repeated_intermediate_occurrences(self) -> None:
        """Keep identical obsolete literals at different sites without repeating a location."""
        self.add_file("live.py", "print('before')\n")
        self.commit_all()
        obsolete = self.add_file("cache.txt", "obsolete\n")
        self.commit_all("feat (add temporary cache)")
        obsolete.unlink()
        self.add_file("live.py", "print('cache.txt', 'cache.txt')\nprint('cache.txt')\n")
        result, doc = self.run_json("--only", "change", "--diff-base", "HEAD^")
        self.assertEqual(result.returncode, 1, output(result))
        verdict = self.check_by_id(doc, "change")
        self.assertEqual(len(report_rows(verdict, "findings")), 2)

    def test_added_literals(self) -> None:
        """Select only added production literals for the intermediate reference check."""
        from quality_gate import shape

        self.add_file("live.py", "print('before')\n")
        self.commit_all()
        self.add_file("live.py", "print('before')\nprint('after')\n")
        self.add_file("tests/test_text.py", "print('fixture')\n")
        clean, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(clean.returncode, 0, output(clean))
        context = fixture_context(root=self.repo)
        context.inventory_files.extend(["live.py", "tests/test_text.py"])
        context.classes.update({"live.py": "python", "tests/test_text.py": "python-test"})
        self.assertEqual(list(shape.added_literals(context, "HEAD")), [("live.py", 2, "after")])

    def test_policy_cannot_relax_the_verdict(self) -> None:
        """Reject an attempted threshold instead of swallowing a regression."""
        self.commit_all()
        clean, _ = self.run_json("--only", "change")
        self.assertEqual(clean.returncode, 0, output(clean))
        policy = self.read_file("quality-gate.toml")
        self.write_config(policy.replace('[checks.change]', '[checks.change]\nthreshold = 5'))
        result, _ = self.run_json("--only", "change")
        self.assertNotEqual(result.returncode, 0, output(result))

    def test_more_dead_code_despite_simpler_calls(self) -> None:
        """Report a new unused definition even when a commit removes recursion."""
        self.add_file("a.py", "def recur(): return recur()\nrecur()\n")
        self.commit_all()
        self.add_file("a.py", "def obsolete(): return 1\n")
        self.commit_all("feat (simplify dispatch)")
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD^")
        self.assertIn("unused/definition 0 -> 1 occurrences", result.stdout)


def _export_module(name: str, count: int) -> str:
    """Emit a module defining COUNT public functions."""
    lines = ['"""Exported helpers."""']
    for index in range(count):
        lines.append(f"def entry_{name}_{index}() -> int:\n    return {index}\n")
    return "\n".join(lines) + "\n"


def _export_caller(imports: dict[str, int]) -> str:
    """Emit a module calling every listed exported function."""
    lines = ['"""Caller module."""']
    calls: list[str] = []
    for name, count in imports.items():
        names = ", ".join(f"entry_{name}_{index}" for index in range(count))
        lines.append(f"from {name} import {names}")
        calls.extend(f"entry_{name}_{index}()" for index in range(count))
    lines.append(f"TOTAL = sum([{', '.join(calls)}])")
    return "\n".join(lines) + "\n"


_FLOOR = (
    'target-version = "py312"\nline-length = 88\n[lint]\n'
    'select = ["E", "F", "W", "B", "N", "ANN", "RUF100", "PLR0124", '
    '"FBT", "PLR0913", "D100", "D101", "D102", "D103", "SIM"]\n'
)
_UNITTEST = (
    "import unittest\n\nclass Sample(unittest.TestCase):\n"
    "    def test_one(self):\n        self.assertTrue(True)\n"
)
_LINT = '[checks.lint]\nadapter = "lint"\n'
_TYPES = '[checks.types]\nadapter = "types"\n'
_VERIFY_POLICY = (
    '[checks.tests]\nadapter = "tests"\n[checks.tests.python]\n'
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
    '[checks.verification]\nadapter = "verification"\n'
)
_EL_HEAD = ";;; quiet.el --- sample -*- lexical-binding: t; -*-\n"


class ChangeRuleTests(FixtureCase):
    """Exercise per-rule comparison, units, real-tool neutralization, dual policy and attacks."""

    def _policy(self, extra: str = "") -> None:
        self.write_config('schema = 2\n[checks.change]\nadapter = "change"\n' + extra)

    def _run_change(
        self, env: dict[str, str] | None = None,
    ) -> tuple[CompletedProcess[str], dict[str, object]]:
        return self.run_json("--only", "change", "--diff-base", "HEAD", env=env or self.default_tool_env())

    def _rule_map(
        self, doc: dict[str, object],
    ) -> dict[tuple[str, str], dict[str, object]]:
        verdict = self.check_by_id(doc, "change")
        measurement = verdict.get("measurement")
        rows = measurement.get("rules", []) if isinstance(measurement, dict) else []
        return {
            (str(row["check"]), str(row["rule"])): row
            for row in rows
            if row.get("config", "candidate") == "candidate"
        }

    def _case(
        self, policy: str, base_files: Mapping[str, str], cand_files: Mapping[str, str | None],
        expected_rc: int, *needles: str, label: str = "",
    ) -> dict[str, object]:
        self._policy(policy)
        for path in ("app.py", "other.py", "third.py", "run.sh", "quiet.el", "extra.js",
                     "ruff.toml", ".ruff.toml", "tests/test_app.py"):
            target = self.repo / path
            if target.exists():
                target.unlink()
        for path, content in base_files.items():
            self.add_file(path, content)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", f"base {label}")
        for path, body in cand_files.items():
            if body is None:
                (self.repo / path).unlink(missing_ok=True)
            else:
                self.add_file(path, body)
        result, doc = self._run_change()
        text = output(result)
        self.assertEqual(result.returncode, expected_rc, f"{label}: {text}")
        for needle in needles:
            self.assertIn(needle, text, f"{label}: {text}")
        assert isinstance(doc, dict)
        return doc

    def test_catalog_rules_declare_valid_units(self) -> None:
        """Every catalog rule must declare one of the four units; missing or unknown fails."""
        allowed = {"occurrences", "excess", "edges", "nodes"}
        factory: Callable[..., CatalogRule] = CatalogRule
        with self.assertRaises(TypeError):
            factory("missing", ())
        with self.assertRaises(ValueError):
            CatalogRule("bad", (), unit="points")
        for owner, rules in (*checks.BUILTIN_RULES.items(), *(
            (k, d.rules) for k, d in adapters.ADAPTERS.items()
        )):
            for rule in rules:
                with self.subTest(owner=owner, rule=rule.id):
                    self.assertIn(rule.unit, allowed)

    def test_file_structure_and_rule_accounting(self) -> None:
        """Check splits, merges, rule swaps, second edges, cycles, rename growth and report order."""
        lint = '[checks.lint]\nadapter = "lint"\n'
        two = '"""M."""\n\n\ndef alpha():\n    return 1\n\n\ndef beta():\n    return 2\n'
        doc = self._case(lint, {"app.py": two}, {
            "app.py": None,
            "other.py": '"""A."""\n\n\ndef alpha():\n    return 1\n',
            "third.py": '"""B."""\n\n\ndef beta():\n    return 2\n',
        }, 0, label="split lint")
        self.assertEqual(self._rule_map(doc)[("lint", "lint/ruff:D103")]["after"], 2)
        self._case(lint, {
            "app.py": '"""A."""\n\n\ndef f() -> int:\n    """R."""\n    u = 1\n    return 2\n',
        }, {
            "app.py": 'def f() -> int:\n    """R."""\n    return 2\n',
        }, 1, "1 rules better, 1 worse", "lint/ruff:D100 1 -> 2",
            "lint/ruff:F841 1 -> 0", label="swap")
        graph = '[checks.module-graph]\nadapter = "module_graph"\n'
        self.add_file("lib/__init__.py", "")
        self.add_file("lib/secret.py", "def first():\n    return 1\n\ndef second():\n    return 2\n")
        self._case(graph, {"app.py": "from lib.secret import first\nfirst()\n"},
                   {"app.py": "from lib.secret import first\nfrom lib.secret import second\n"
                    "first()\nsecond()\n"},
                   1, "module_graph/subtree-internal 1 -> 2 edges", label="second edge")
        doc = self._case(graph, {
            "app.py": "import other\n", "other.py": "import app\n", "third.py": "x = 1\n",
        }, {
            "app.py": "import other\n", "other.py": "import third\n", "third.py": "import app\n",
        }, 1, "module_graph/cycle 2 -> 3 edges", label="cycle 2->3")
        row = self._rule_map(doc)[("module-graph", "module_graph/cycle")]
        self.assertEqual((row["before"], row["after"], row["unit"]), (2, 3, "edges"))
        depth = '[checks.module-depth]\nadapter = "module_depth"\n'
        (self.repo / "lib" / "secret.py").unlink()
        (self.repo / "lib" / "__init__.py").unlink()
        self._case(depth, {
            "app.py": _export_module("defs", 20),
            "other.py": _export_caller({"app": 20}).replace("entry_app_", "entry_defs_"),
        }, {
            "app.py": None, "third.py": _export_module("defs", 20),
            "other.py": _export_caller({"third": 20}).replace("entry_third_", "entry_defs_"),
        }, 0, label="rename steady")
        self._case(depth, {
            "app.py": _export_module("defs", 20),
            "other.py": _export_caller({"app": 20}).replace("entry_app_", "entry_defs_"),
        }, {
            "app.py": None, "third.py": _export_module("defs", 22),
            "other.py": _export_caller({"third": 22}).replace("entry_third_", "entry_defs_"),
        }, 1, "module_depth/bound 2 -> 4 excess", label="rename grow")
        self._case(depth, {
            "app.py": _export_module("left", 21), "other.py": _export_module("right", 21),
            "third.py": (
                _export_caller({"app": 21, "other": 21})
                .replace("entry_app_", "entry_left_").replace("entry_other_", "entry_right_")
            ),
        }, {
            "app.py": _export_module("left", 22), "other.py": None,
            "third.py": _export_caller({"app": 22}).replace("entry_app_", "entry_left_"),
        }, 0, label="merge smaller")
        moved_body = _export_module("defs", 20).split("def entry_defs_10")[1].replace(
            "() -> int:", "def entry_defs_10() -> int:", 1,
        )
        self._case(depth, {
            "app.py": _export_module("defs", 20),
            "other.py": _export_caller({"app": 20}).replace("entry_app_", "entry_defs_"),
        }, {
            "app.py": _export_module("defs", 10), "third.py": moved_body,
            "other.py": (
                '"""C."""\nfrom app import ' + ", ".join(f"entry_defs_{i}" for i in range(10))
                + "\nfrom third import " + ", ".join(f"entry_defs_{i}" for i in range(10, 20))
                + "\nTOTAL = sum([" + ", ".join(f"entry_defs_{i}()" for i in range(20)) + "])\n"
            ),
        }, 1, "module_depth/move 0 -> 2 excess", label="split 20 exports")
        long_text = "a" * 120
        base_code = (
            "def f1(a, b, c, d, e, f):\n    u = 1\n    if a == a:\n        return 1\n"
            f"    return '{long_text}'\ndef f2(flag: bool):\n    try:\n        eval('1')\n"
            "    except Exception:\n        pass\n"
        )
        self._case(lint, {"app.py": base_code}, {
            "app.py": '"""C."""\n\n\ndef f1() -> int:\n    """R."""\n    return 1\n',
        }, 0, "rules better, 0 worse", "best:", label="best cap")

    def test_clone_nodes_unit(self) -> None:
        """Clone uses single nodes unit: rename/qualify/wrap passes; +20 terms and statements fail."""
        body = "\n".join(f"    total += value + {i}" for i in range(12))

        def pair(key: str = "'k'", extra: str = "") -> str:
            return (
                "def compute(value: int, table: dict[str, int]) -> int:\n"
                f"    total = table[\n        {key}\n    ]\n{body}\n{extra}    return total\n"
            )

        doc = self._case(
            '[checks.clones]\nadapter = "clones"\n',
            {"app.py": pair(), "other.py": pair()},
            {"app.py": pair("Names.VERY_LONG_QUALIFIED_KEY"),
             "other.py": pair("Names.VERY_LONG_QUALIFIED_KEY")},
            0, label="clone rename",
        )
        rules = self._rule_map(doc)
        self.assertEqual(rules.get(("clones", "clones/clone"), {}).get("unit"), "nodes")
        row = rules[("clones", "clones/clone")]
        before = row["before"]
        self.assertEqual((row["unit"], before), ("nodes", row["after"]))
        assert isinstance(before, int)
        self.assertGreater(before, 0)
        terms = " + ".join(f"value + {i}" for i in range(20))
        self._case(
            '[checks.clones]\nadapter = "clones"\n',
            {"app.py": pair(), "other.py": pair()},
            {"app.py": pair().replace("return total", f"return total + {terms}"),
             "other.py": pair().replace("return total", f"return total + {terms}")},
            1, "clones/clone", "nodes", label="clone +20 terms",
        )
        self._case(
            '[checks.clones]\nadapter = "clones"\n',
            {"app.py": pair(), "other.py": pair()},
            {"app.py": pair(extra="    total += 3\n    total -= 7\n"),
             "other.py": pair(extra="    total += 3\n    total -= 7\n")},
            1, "clones/clone", "nodes", label="clone +2 stmts",
        )

    def test_real_tool_suppression_attacks(self) -> None:
        """Compare real reader diagnostics with source exclusions."""
        cases = (
            ("noqa F401 caught on new import", _LINT,
             {"app.py": '"""A."""\nVALUE = 1\n', "tests/test_app.py": _UNITTEST},
             {"app.py": '"""A."""\nimport os  # noqa: F401\n'}, 1, ("lint/ruff:F401",)),
            ("mypy ignore_errors fails", _TYPES + _VERIFY_POLICY,
             {"app.py": '"""A."""\nX: int = 1\n', "tests/test_app.py": _UNITTEST},
             {"app.py": '"""A."""\n# mypy: ignore_errors\nX: int = "bad"\n'}, 1,
             ("types/mypy:app.py", "verification/suppression-blanket")),
            ("shellcheck separate shell=bash and disable lines", _LINT,
             {"run.sh": '#!/bin/bash\necho "$1"\n', "tests/test_app.py": _UNITTEST},
             {"run.sh": "# shellcheck shell=bash\n# shellcheck disable=SC2086\necho $1\n"}, 1,
             ("lint/shellcheck:SC2086",)),
            ("shellcheck mixed directive refused", _LINT,
             {"run.sh": '#!/bin/bash\necho "$1"\n', "tests/test_app.py": _UNITTEST},
             {"run.sh": '#!/bin/bash\n# shellcheck shell=bash disable=SC2086\necho "$1"\n'}, 1,
             ("lint/shellcheck:run.sh",)),
            ("elisp no-byte-compile hides undefined fn", _LINT + _VERIFY_POLICY,
             {"quiet.el": _EL_HEAD + '(defun quiet-fn ()\n  "Return."\n  1)\n',
              "tests/test_app.py": _UNITTEST},
             {"quiet.el": (
                 ";;; quiet.el --- s -*- lexical-binding: t; no-byte-compile: t; "
                 "byte-compile-warnings: nil; -*-\n"
                 '(defun quiet-fn ()\n  "Return."\n  (missing-helper-fn))\n'
             )},
             1, ("lint/byte-compile", "verification/suppression-blanket")),
        )
        for label, policy, base_f, cand_f, rc, needles in cases:
            with self.subTest(case=label):
                if policy == _TYPES + _VERIFY_POLICY:
                    entries = python_lang.measure_suppressions("app.py", cand_f["app.py"])
                    self.assertEqual([site[2] for site in entries[1]], [True])
                    self._case(_VERIFY_POLICY, base_f, cand_f, rc, *needles[1:], label=label)
                    continue
                self._case(policy, base_f, cand_f, rc, *needles, label=label)

    def test_suppression_scope(self) -> None:
        """Compare selected and blanket directives across scopes."""
        from quality_gate import elisp_lang, shell_lang, shell_syntax, verification
        from quality_gate.languages import Suppressions

        long_unused = "import os as " + "x" * 105
        cases = (
            ("noqa narrow to codes passes", _LINT + _VERIFY_POLICY,
             {"ruff.toml": _FLOOR, "app.py": f'"""A."""\n{long_unused}  # noqa\n',
              "tests/test_app.py": _UNITTEST},
             {"ruff.toml": _FLOOR, "app.py": f'"""A."""\n{long_unused}  # noqa: E501, F401\n'}, 0, ()),
            ("noqa to blanket fails", _LINT + _VERIFY_POLICY,
             {"app.py": '"""A."""\nx = 1  # noqa: E501\n', "tests/test_app.py": _UNITTEST},
             {"app.py": '"""A."""\nx = 1  # noqa\n'}, 1, ("verification/suppression-blanket",)),
            ("mypy disallow-untyped-defs=False fails", _TYPES + _VERIFY_POLICY,
             {"app.py": '"""A."""\nX: int = 1\n', "tests/test_app.py": _UNITTEST},
             {"app.py": '"""A."""\n# mypy: disallow-untyped-defs=False\nX: int = 1\n'}, 1,
             ("verification/suppression-blanket",)),
            ("mypy narrow ignore-errors to type ignore", _TYPES + _VERIFY_POLICY,
             {"app.py": '"""A."""\n# mypy: ignore-errors\nX: int = "bad"\n',
              "tests/test_app.py": _UNITTEST},
             {"app.py": '"""A."""\nX: int = "bad"  # type: ignore[assignment]\n'}, 0, ()),
            ("shellcheck range to all on unchanged echo", _LINT + _VERIFY_POLICY,
             {"run.sh": "#!/bin/bash\n# shellcheck disable=SC2000-SC2005\necho $1\n",
              "tests/test_app.py": _UNITTEST},
             {"run.sh": "#!/bin/bash\n# shellcheck disable=all\necho $1\n"}, 1,
             ("verification/suppression-blanket 0 -> 1",)),
            ("lisp same-line extra form fails", _LINT + _VERIFY_POLICY,
             {"quiet.el": _EL_HEAD + '(defun quiet-fn (v)\n  "Return V."\n  (with-no-warnings v))\n',
              "tests/test_app.py": _UNITTEST},
             {"quiet.el": _EL_HEAD + '(defun quiet-fn (v)\n  "Return V."\n'
              '  (with-suppressed-warnings ((obsolete old)) (with-no-warnings v)))\n'},
             1, ("verification/suppression",)),
            ("lisp narrow with-no-warnings passes", _LINT + _VERIFY_POLICY,
             {"quiet.el": _EL_HEAD + '(defun quiet-fn (v)\n  "Return V."\n  (with-no-warnings v))\n',
              "tests/test_app.py": _UNITTEST},
             {"quiet.el": _EL_HEAD + '(defun quiet-fn (v)\n  "Return V."\n'
              '  (with-suppressed-warnings ((obsolete old)) v))\n'},
             0, ()),
        )
        label, policy, original, changed, status, expected = cases[1]
        self._case(policy, original, changed, status, *expected, label=label)
        for label, _policy, base_f, cand_f, rc, needles in cases:
            with self.subTest(case=label):
                path = next(key for key in cand_f if not key.endswith(".toml"))
                amounts: list[dict[str, int]] = []
                for files in (base_f, cand_f):
                    content = files[path]
                    assert isinstance(content, str)
                    self.add_file(path, content)
                    rows: Suppressions
                    if path.endswith(".py"):
                        rows = python_lang.measure_suppressions(path, content)
                    elif path.endswith(".sh"):
                        _, rows = next(shell_lang.measure_suppressions(
                            self.repo, [path], parse_shell=shell_syntax.GRAPH_SHELL_PARSER,
                        ))
                    else:
                        _, rows = next(elisp_lang.measure_suppressions(self.repo, [path]))
                    measured = verification._measure_exclusions(path, rows, include_static=True)
                    amounts.append({item.rule: int(item.value) for item in measured})
                before, after = amounts
                worse = {key for key in after if after[key] > before.get(key, 0)}
                self.assertEqual(bool(worse), bool(rc))
                for needle in needles:
                    self.assertIn(needle.split()[0], worse)

    def test_shellcheck_directives(self) -> None:
        """Only disable-only directives can hide a warning during ordinary lint."""
        from quality_gate import shell_lint
        from quality_gate.lint import LintSpec

        spec = mock.Mock(spec=LintSpec, budget_seconds=30, ignore_suppressions=True)
        self.add_file("run.sh", '#!/bin/bash\n# shellcheck disable=SC2086\necho $1\n')
        rows = shell_lint.measure(self.repo, ["run.sh"], spec)
        self.assertEqual([row.rule for row in rows], ["SC2086"])
        self.add_file("run.sh", '#!/bin/bash\n# shellcheck shell=bash disable=SC2086\necho "$1"\n')
        rows = shell_lint.measure(self.repo, ["run.sh"], spec)
        self.assertEqual([row.rule for row in rows], ["run.sh:2:# shellcheck shell=bash disable=SC2086"])
        self.add_file("run.sh", "#!/bin/bash\n# shellcheck extended-analysis=false\nexit 1\necho finished\n")
        rows = shell_lint.measure(self.repo, ["run.sh"], spec)
        self.assertEqual(
            [row.rule for row in rows],
            ["SC2317", "run.sh:2:# shellcheck extended-analysis=false"],
        )

    def test_replacing_an_attribute_with_a_skip(self) -> None:
        """A deleted attribute cannot offset the call on the same line."""
        self._case(
            _VERIFY_POLICY,
            {"tests/test_app.py": "import pytest\n" + _UNITTEST + "\nassert response.skip == 0\n"},
            {"tests/test_app.py": "import pytest\n" + _UNITTEST + "\npytest.skip('later')\n"},
            1, "verification/skipped", label="different skip expression",
        )

    def test_skip_identity_and_import_resolution(self) -> None:
        """Skips resolve to framework imports or self.skipTest and ignore line shifts."""
        from quality_gate import elisp_lang, verification

        doc = self._case(
            _VERIFY_POLICY,
            {
                "app.py": "def f(x):\n    skip = {'a'}\n    return x in skip or x in skip\n",
                "tests/t.py": "from warnings import warn as skip\nskip('pending')\n",
                "tests/u.py": (
                    "import pytest\n\n@pytest.mark.skipif(False, reason='r')\ndef test_a():\n    pass\n"
                ),
                "tests/m.py": "import pytest\n\ndef test_a():\n    pytest.skip('later')\n",
            },
            {
                "tests/t.py": "from pytest import skip\nskip('pending')\n",
                "tests/u.py": (
                    "import pytest\n\n@pytest.mark.skipif(True, reason='r')\ndef test_a():\n    pass\n"
                ),
                "tests/m.py": "import pytest\n\n\ndef test_a():\n    pytest.skip('later')\n",
            },
            1, "verification/skipped", label="import-resolved skips",
        )
        worse = [
            row["rule"] for row in self._rule_map(doc).values()
            if int(str(row["after"])) > int(str(row["before"]))
        ]
        self.assertEqual(
            sorted(worse),
            [
                "verification/skipped:tests/t.py::skip('pending')",
                "verification/skipped:tests/u.py:test_a:@pytest.mark.skipif(True, reason='r')",
            ],
        )

        def counts(path: str, source: str) -> dict[str, int]:
            self.add_file(path, source)
            if path.endswith(".py"):
                rows = python_lang.measure_suppressions(path, source)
            else:
                _, rows = next(elisp_lang.measure_suppressions(self.repo, [path]))
            return {
                item.subject: int(item.value)
                for item in verification._measure_exclusions(path, rows, include_static=True)
                if item.rule == "verification/skipped"
            }

        twice = counts(
            "tests/t.py",
            "import pytest\n\ndef test_a():\n    pytest.skip('later')\n    pytest.skip('later')\n",
        )
        self.assertEqual(list(twice.values()), [2])
        el_before = counts("tests/t.el", _EL_HEAD + '(ert-deftest a () (ert-skip-unless nil))\n')
        el_after = counts("tests/t.el", _EL_HEAD + '(ert-deftest a () (ert-skip "later"))\n')
        self.assertNotEqual(set(el_before), set(el_after))
        self_skip = counts(
            "tests/u.py", _UNITTEST.replace("self.assertTrue(True)", "self.skipTest('later')"),
        )
        self.assertEqual(list(self_skip.values()), [1])

    def test_skip_cover_and_unlisted_skip_attacks(self) -> None:
        """Import-resolved calls and decorators catch aliases, xfail, SkipTest, with_args and ert-skip."""
        from quality_gate.verification import _source_exemptions

        cases = (
            ("imported alias",
             "from pytest import skip as defer\ndefer('later')\n",
             "verification/skipped"),
            ("pytest.xfail",
             "import pytest\n\ndef test_x():\n    pytest.xfail('later')\n",
             "verification/skipped"),
            ("raise SkipTest",
             _UNITTEST.replace("self.assertTrue(True)", "raise unittest.SkipTest('x')"),
             "verification/skipped"),
            ("pragma no cover",
             "def f(v):\n    if v:  # pragma: no cover\n        return 1\n    return 0\n",
             "verification/no-cover"),
            ("U8 with_args",
             "import pytest\n\n@pytest.mark.skip.with_args('x')\ndef test_x():\n    pass\n",
             "verification/skipped"),
            ("isinstance executes skip call",
             "import pytest\n\ndef bad():\n    return isinstance(1, pytest.skip('later'))\n",
             "verification/skipped"),
            ("isinstance tuple executes skip call",
             "import pytest\n\ndef bad():\n    return isinstance(1, (int, pytest.skip('later')))\n",
             "verification/skipped"),
            ("except executes skip call",
             "import pytest\n\ndef bad(fn):\n    try:\n        return fn()\n"
             "    except pytest.skip('later'):\n        return None\n",
             "verification/skipped"),
            ("except tuple executes skip call",
             "import pytest\n\ndef bad(fn):\n    try:\n        return fn()\n"
             "    except (ValueError, pytest.skip('later')):\n        return None\n",
             "verification/skipped"),
        )
        self._case(
            _VERIFY_POLICY,
            {"quiet.el": _EL_HEAD + '(defun f () "R." 1)\n', "tests/test_app.py": _UNITTEST},
            {"quiet.el": _EL_HEAD + '(defun f () "R." (ert-skip-unless nil) 1)\n'},
            1, "verification/skipped", label="ert-skip-unless",
        )

        files = {"app.py": "def choose(flag):\n    return 1 if flag else 0\n"}
        expected = {}
        for index, (_label, code, rule) in enumerate(cases):
            path = f"tests/test_sample_{index}.py" if rule else f"example_{index}.py"
            files[path] = code
            if rule:
                expected[f"exclusions:{path}:{rule.split('/')[1]}"] = rule
        self._case(
            _VERIFY_POLICY, {"app.py": "VALUE = 1\n", "tests/test_app.py": _UNITTEST},
            files, 1, *sorted(set(expected.values())), label="static test exclusions",
        )
        rows = _source_exemptions(
            fixture_context(root=self.repo), list(files), frozenset(), include_static=True,
        )
        self.assertEqual(
            {(row.locations[0].path, row.rule) for row in rows if row.locations},
            {(subject.split(":")[1], rule) for subject, rule in expected.items()},
        )

    def test_dual_policy_and_unlisted_policy_attacks(self) -> None:
        """Any policy weakening (ruff, checks, adapter, error_root, interior, corrupt base) fails."""
        clean = (
            '"""A."""\n\n\ndef pair(left: int, right: int) -> int:\n'
            '    """Add."""\n    return left + right\n'
        )
        nested = (
            '"""A."""\n\n\ndef pair(left: int, right: int) -> int:\n    """Add."""\n'
            '    if left > 0:\n        if right > 0:\n            return 1\n    return 0\n'
        )
        policy = '[checks.lint]\nadapter = "lint"\n[checks.module-depth]\nadapter = "module_depth"\n'
        doc = self._case(policy, {"ruff.toml": _FLOOR, "app.py": clean},
                         {"ruff.toml": _FLOOR.replace(', "SIM"', ""), "app.py": nested},
                         1, "lint/ruff:SIM102", label="ruff drop rule")
        rules = report_rows(self.check_by_id(doc, "change"), "measurement", "rules")
        configs = {str(r.get("config")) for r in rules}
        self.assertEqual(configs, {"candidate", "base"})
        from quality_gate.lint import LintSpec

        historic = self.repo / "policy"
        historic.mkdir()
        (historic / "ruff.toml").write_text(_FLOOR, encoding="utf-8")
        spec = LintSpec((), 30, settings_root=historic)
        for updated, source, rule in (
            (_FLOOR.replace("88", "110"), f'"""A."""\nT = "{"a" * 90}"\n', "E501"),
            ('force-exclude = true\nexclude = ["app.py"]\n' + _FLOOR, nested, "SIM102"),
            (None, nested, "SIM102"),
        ):
            with self.subTest(config=updated):
                self.add_file("app.py", source)
                if updated is None:
                    (self.repo / "ruff.toml").unlink()
                else:
                    self.add_file("ruff.toml", updated)
                rows = python_lang.measure_lint(self.repo, ["app.py"], spec)
                self.assertIn(rule, [row.rule for row in rows])
        (historic / "ruff.toml").unlink()
        historic.rmdir()
        self._case('[checks.lint]\nadapter = "lint"\n', {"ruff.toml": _FLOOR, "app.py": clean},
                   {"ruff.toml": None, ".ruff.toml": _FLOOR.replace(', "SIM"', ""), "app.py": nested},
                   1, label="U5 switch ruff_config")
        doc = self._case('[checks.lint]\nadapter = "lint"\n',
                         {"ruff.toml": '[lint]\nignore = ["D100"]\n', "app.py": "V = 1\n"},
                         {"ruff.toml": "[lint]\nignore = []\n", "app.py": "V = 1\n"},
                         0, label="tighten ruff")
        self.assertEqual(self._rule_map(doc)[("lint", "lint/ruff:D100")]["before"], 2)
        self._policy(policy)
        self.add_file("app.py", clean)
        self.commit_all("base drop")
        self._policy('[checks.lint]\nadapter = "lint"\n')
        self.assertEqual(self._run_change()[0].returncode, 1)
        self._policy('[checks.lint]\nadapter = "comments"\n')
        result, _ = self._run_change()
        self.assertIn("adapter changed", output(result))
        self._policy(
            '[api_shape]\nerror_root = "app.AppError"\n[checks.api-shape]\nadapter = "api_shape"\n'
        )
        self.add_file("app.py", "class AppError(Exception):\n    pass\n")
        self.commit_all("base error_root")
        self._policy(
            '[api_shape]\nerror_root = "builtins.Exception"\n'
            '[checks.api-shape]\nadapter = "api_shape"\n'
        )
        self.add_file(
            "app.py", "class AppError(Exception):\n    pass\nclass BadError(ValueError):\n    pass\n",
        )
        result, _ = self._run_change()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("api_shape/foreign-exception", output(result))
        self._policy('[checks.interior]\nadapter = "untyped_interior"\nsources = ["json.loads"]\n')
        self.add_file("app.py", "import json\nDATA = json.loads('{}')\n")
        self.commit_all("base interior")
        self._policy('[checks.interior]\nadapter = "untyped_interior"\nsources = []\n')
        self.add_file("app.py", "import json\nDATA = json.loads('{}')\nMORE = json.loads('{}')\n")
        result, _ = self._run_change()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("untyped_interior", output(result))
        self.add_file("quality-gate.toml", "not valid toml = [")
        self.commit_all("corrupt base")
        self._policy('[checks.unused]\nadapter = "unused"\n')
        result, _ = self._run_change()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("unmeasured", output(result))

    def test_types_dynamic_unclassified_and_disappearing_reader(self) -> None:
        """Any/object/cast, exec, .js file, reader disappearance, identical runs twice."""
        from quality_gate import python_types

        self._case(
            _LINT,
            {"app.py": '"""A."""\n\n\ndef f(x: int) -> int:\n    """R."""\n    return x\n'},
            {"app.py": '"""A."""\nfrom typing import Any, cast\n\n\ndef f(x: Any) -> object:\n'
             '    """R."""\n    return cast(object, x)\n'},
            1, "lint/ruff:ANN401", label="any object cast",
        )
        escapes = python_types._escape_diagnostics(self.repo, ["app.py"])
        self.assertIn("types/cast", [f"types/{row.catalog_rule}" for row in escapes])
        self._case(
            '[checks.unused]\nadapter = "unused"\n',
            {"app.py": "VALUE = 1\n"}, {"app.py": "exec(input())\n"}, 1, "unmeasured sites", label="exec",
        )
        self._case(
            '[checks.unused]\nadapter = "unused"\n',
            {"app.py": "VALUE = 1\n"}, {"extra.js": "var x = 1;\n"}, 1,
            "inventory/unclassified-file", label="js file",
        )
        (self.repo / "extra.js").unlink(missing_ok=True)
        self._policy('[checks.lint]\nadapter = "lint"\n')
        self.add_file("app.py", "VALUE = 1\n")
        self.commit_all("base reader")
        no_sc = {**self.default_tool_env(), "PATH": self.restricted_path("git")}
        self.add_file("run.sh", "#!/bin/bash\nexit 0\n")
        disappeared, doc = self._run_change(env=no_sc)
        self.assertEqual(disappeared.returncode, 1, output(disappeared))
        self.assertIn("unmeasured", output(disappeared))
        self.commit_all("with sh")
        both, doc = self._run_change(env=no_sc)
        self.assertEqual(both.returncode, 0, output(both))
        measurement = report_object(self.check_by_id(doc, "change"), "measurement")
        self.assertIn("lint", report_strings(measurement, "unmeasured_on_both"))
        self.add_file("run2.sh", "#!/bin/bash\nexit 0\n")
        self.assertEqual(self._run_change(env=no_sc)[0].returncode, 1)
        self.commit_all("two scripts")
        (self.repo / "run2.sh").unlink()
        self.assertEqual(self._run_change(env=no_sc)[0].returncode, 1)
        self._policy('[checks.lint]\nadapter = "lint"\n[checks.unused]\nadapter = "unused"\n')
        (self.repo / "run.sh").unlink()
        self.commit_all("clean")
        first, first_doc = self._run_change()
        second, second_doc = self._run_change()
        for result, doc in ((first, first_doc), (second, second_doc)):
            self.assertEqual(result.returncode, 0, output(result))
            self.assertIn("0 rules better, 0 worse", output(result))
            measurement = report_object(self.check_by_id(doc, "change"), "measurement")
            self.assertFalse(
                {"total", "new_problems", "removed_problems", "moved_problems"} & measurement.keys(),
            )
        self.assertEqual(
            report_object(self.check_by_id(first_doc, "change"), "measurement")["rules"],
            report_object(self.check_by_id(second_doc, "change"), "measurement")["rules"],
        )

    def test_base_policy_unusable_reader_is_a_refusal(self) -> None:
        """A5: an unusable base-config lint result is reported as a refusal, never silently dropped."""
        self._policy('[checks.lint]\nadapter = "lint"\n')
        self.add_file("ruff.toml", _FLOOR)
        self.add_file("app.py", '"""A."""\nVALUE = 1\n')
        self.commit_all("base")
        self.add_file("ruff.toml", _FLOOR.replace("88", "100"))
        self.add_file("run.sh", "#!/bin/bash\nexit 0\n")
        no_sc = {**self.default_tool_env(), "PATH": self.restricted_path("git")}
        result, _ = self._run_change(env=no_sc)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("base config", output(result))
        self.assertIn("unmeasured", output(result))

    def test_incomplete_tool_run_is_refusal_without_improvements(self) -> None:
        """An incomplete mypy blocker run refuses comparison and awards no fixed debt."""
        (self.repo / "a.py").unlink()
        self._case(
            _TYPES, {}, {
                "app.py": '"""A."""\nVALUE: int = "bad"\n',
                "extra.py": '"""E."""\nX: int = 1\n',
                "extra/__init__.py": '"""P."""\nY: int = 2\n',
            },
            1, "types unmeasured", "Duplicate module", label="mypy blocker",
        )

    def test_changed_file_option(self) -> None:
        """Changing an option cannot trade away a stricter setting."""
        doc = self._case(
            _TYPES,
            {
                "app.py": '"""Module.\n\n"""\nVALUE: int = "bad"\n',
                "other.py": "# mypy: strict-optional\nX = 1\n",
            },
            {
                "app.py": '"""Module.\n# mypy: ignore-errors\n"""\nVALUE: int = "bad"\n',
                "other.py": "# mypy: warn-unreachable\nX = 1\n",
            },
            1, "types/mypy:app.py:2:# mypy: ignore-errors", "types/mypy:other.py:1:# mypy: warn-unreachable",
            label="file options compared per line",
        )
        rules = self._rule_map(doc)
        self.assertEqual(rules["types", "types/mypy:app.py:2:# mypy: ignore-errors"]["after"], 1)
        self.assertEqual(rules["types", "types/mypy:other.py:1:# mypy: warn-unreachable"]["after"], 1)

    def test_unchanged_file_options_are_neutralized(self) -> None:
        """File options stay compared verbatim while being neutralized so they cannot hide errors."""
        from quality_gate import python_types
        from quality_gate.type_check import TypesSpec

        self.add_file("a.py", '# mypy: ignore-errors\nX: int = "bad"\n')
        self.add_file("b.py", '# mypy: disable-error-code="assignment"\nX: int = "bad"\n')
        self.add_file("c.py", "# mypy: allow-untyped-defs\ndef f(x):\n    return x\n")
        self.add_file("d.py", '"""Doc.\n# mypy: ignore-errors\n"""\nX: int = "bad"\n')
        spec = mock.Mock(spec=TypesSpec, budget_seconds=30, python_import_roots=(), ignore_suppressions=True)
        rows = python_types.measure(self.repo, ["a.py", "b.py", "c.py", "d.py"], spec)
        self.assertEqual(
            {(row.path, row.rule) for row in rows},
            {
                ("a.py", "assignment"), ("a.py", "a.py:1:# mypy: ignore-errors"),
                ("b.py", "assignment"), ("b.py", 'b.py:1:# mypy: disable-error-code="assignment"'),
                ("c.py", "no-untyped-def"), ("c.py", "c.py:1:# mypy: allow-untyped-defs"),
                ("d.py", "assignment"), ("d.py", "d.py:2:# mypy: ignore-errors"),
            },
        )

    def test_mypy_skips_repo_walk_without_overrides(self) -> None:
        """Avoid walking the repository when no mypy suppression override is needed."""
        import os

        from quality_gate import python_types
        from quality_gate.type_check import TypesSpec

        self.add_file("pyproject.toml", "[tool.mypy]\nstrict = true\n")
        spec = mock.Mock(spec=TypesSpec, budget_seconds=30, python_import_roots=(), ignore_suppressions=True)
        clean = runner.RunResult((), runner.ExecutionOutcome.COMPLETED, 0)
        self.add_file("app.py", "X = 1  # type: ignore\n")
        with mock.patch.object(python_types, "run", return_value=clean) as invoke:
            self.assertEqual(python_types.measure(self.repo, ["app.py"], spec), [])
        self.assertNotEqual(invoke.call_args.kwargs["cwd"], self.repo)
        self.add_file("app.py", '"""A."""\n# mypy: strict-optional\nX: int = 1\n')
        with (
            mock.patch.object(os, "walk", side_effect=AssertionError("unexpected os.walk")),
            mock.patch.object(Path, "walk", side_effect=AssertionError("unexpected Path.walk")),
            mock.patch.object(python_types, "run", return_value=clean) as invoke,
        ):
            reports = python_types.measure(self.repo, ["app.py"], spec)
            self.assertEqual([row.rule for row in reports], ["app.py:2:# mypy: strict-optional"])
        self.assertNotEqual(invoke.call_args.kwargs["cwd"], self.repo)
        self.add_file("app.py", '"""A."""\nX: int = 1\n')
        with mock.patch.object(python_types, "run", return_value=clean) as invoke:
            self.assertEqual(python_types.measure(self.repo, ["app.py"], spec), [])
        self.assertEqual(invoke.call_args.kwargs["cwd"], self.repo)

    def test_identical_tree_with_common_suppressions_is_measured(self) -> None:
        """Ordinary directives and a project table allow an identical comparison with tool evidence."""
        files = {
            "app.py": '"""Example."""\nimport os  # noqa: F401\nX: int = "bad"  # type: ignore[assignment]\n',
            "run.sh": "#!/bin/bash\n# shellcheck disable=SC2086\necho $1\n",
            "pyproject.toml": "[tool.mypy]\nstrict = true\n",
        }
        doc = self._case(_LINT + _TYPES, files, files, 0, label="same inputs")
        rules = self._rule_map(doc)
        expected = (("lint", "ruff:F401"), ("lint", "shellcheck:SC2086"), ("types", "mypy:assignment"))
        for name, rule in expected:
            self.assertGreater(int(str(rules.get((name, f"{name}/{rule}"), {}).get("before", 0))), 0)
            row = rules[name, f"{name}/{rule}"]
            self.assertEqual(row["before"], row["after"])
