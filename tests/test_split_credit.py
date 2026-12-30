"""Tests for call-graph-free decision/excess comparison (shape/complexity)."""
from __future__ import annotations

import shutil
from collections.abc import Mapping

from support import (
    FixtureCase, PYTHON_TEST_HEADER, report_rows,
)



def _branched_fn(name: str, branches: int, *, args: str = "x", body_extra: str = "") -> str:
    """Build a valid Python function with cyclomatic complexity 1 + BRANCHES."""
    lines = [f"def {name}({args}):", "    acc = 0"]
    for idx in range(branches):
        lines.append(f"    if {args} == {idx}:")
        lines.append(f"        acc += {idx + 1}")
    if body_extra:
        lines.append(f"    {body_extra}")
    lines.append("    return acc")
    return "\n".join(lines) + "\n"


def _branched_elisp(name: str, branches: int, extra: str = "") -> str:
    checks = " ".join(f"(when (= x {idx}) (setq acc (+ acc {idx + 1})))" for idx in range(branches))
    return f"(defun {name} (x) (let ((acc 0)) {checks} {extra} acc))\n"


def _branched_sh(name: str, branches: int, extra: str = "") -> str:
    checks = "\n".join(
        f'  if [ "$1" = "{idx}" ]; then acc=$((acc + {idx + 1})); fi' for idx in range(branches)
    )
    tail = f"\n  {extra}" if extra else ""
    return f"{name}() {{\n  local acc=0\n{checks}{tail}\n  printf '%s' \"$acc\"\n}}\n"


def _indented(source: str) -> str:
    return "\n".join(f"    {line}" for line in source.splitlines())


def _has_complexity_finding(check: dict[str, object]) -> bool:
    return any("shape/complexity" in str(item["subject"]) for item in report_rows(check, "findings"))


_CHANGE_POLICY = """\
schema = 2

[checks.shape]
adapter = "shape"

[checks.change]
adapter = "change"
"""

_CRAP_POLICY = r"""
schema = 2

[checks.shape]
adapter = "shape"

[checks.python-tests]
adapter = "tests"
[checks.python-tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\d+) tests? in'

[checks.crap]
adapter = "crap"
[checks.crap.python]

[checks.change]
adapter = "change"
"""


class _SplitCreditCase(FixtureCase):
    policy = _CHANGE_POLICY

    def _clear_repo(self) -> None:
        for entry in list(self.repo.iterdir()):
            if entry.name == ".git":
                continue
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()

    def _setup(self, base_files: Mapping[str, str], head_files: Mapping[str, str]) -> str:
        self._clear_repo()
        self.write_config(self.policy)
        for path, text in base_files.items():
            self.add_file(path, text)
        self.commit_all("base")
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self._clear_repo()
        self.write_config(self.policy)
        for path, text in head_files.items():
            self.add_file(path, text)
        self.commit_all("candidate")
        return base_sha

    def _run_change(self, base_sha: str) -> tuple[dict[str, object], dict[str, object]]:
        result, document = self.run_json(
            "--only", "change", "--diff-base", base_sha, env=self.default_tool_env(),
        )
        check = self.check_by_id(document, "change")
        self.assertIn(result.returncode, (0, 1), result.stderr or result.stdout)
        measurement = check.get("measurement")
        rules = measurement.get("rules", []) if isinstance(measurement, dict) else []
        rows = [
            row for row in rules
            if row.get("rule") == "shape/complexity"
        ]
        self.assertEqual([row["unit"] for row in rows], ["excess"], check)
        return check, rows[0]

    def _run_change_text(self, base_sha: str) -> str:
        result = self.run_qg(
            "check", "--only", "change", "--diff-base", base_sha, env=self.default_tool_env(),
        )
        self.assertIn(result.returncode, (0, 1), result.stderr or result.stdout)
        return f"{result.stdout}\n{result.stderr}"

    def _run_crap(self, base_sha: str) -> dict[str, object]:
        _, doc = self.run_json("--only", "crap", "--diff-base", base_sha, env=self.default_tool_env())
        return self.check_by_id(doc, "crap")

    def _assert_neutral(
        self, check: dict[str, object], row: dict[str, object], expected: tuple[int, int, int, int],
    ) -> None:
        decisions, e0, e1, moved = expected
        self.assertEqual(row["decisions_before"], decisions)
        self.assertEqual(row["decisions_after"], decisions)
        self.assertEqual(row["before"], e0)
        self.assertEqual(row["after"], e1)
        self.assertEqual(row["moved_by_splitting"], moved)
        self.assertFalse(_has_complexity_finding(check))
        self.assertIn("0 rules better", str(check["summary"]))
        if moved:
            self.assertIn(f"{moved} excess moved by splitting", str(check["summary"]))


class CompareComplexityMathTests(_SplitCreditCase):
    """Verify the decision/excess rule across every (delta_D, delta_E) regime."""

    def test_decision_and_excess_deltas(self) -> None:
        """Check credit and moved debt across every (D, E) regime.

        Rows hold (label, D0, E0, D1, E1, credited, moved).
        """
        cases = [
            ("a: D up, E up (add branch over limit)", 9, 4, 10, 5, 0, 0),
            ("a: D up, E flat (add branch under limit)", 4, 0, 5, 0, 0, 0),
            ("a: D up, E down (split adding branch)", 9, 4, 10, 0, 0, 4),
            ("b: pure split (CC 10 -> 5+6)", 9, 4, 9, 0, 0, 4),
            ("b: split 15 -> 8+8", 14, 9, 14, 4, 0, 5),
            ("b: split saving 1 branch (CC 10 -> 5+5)", 9, 4, 8, 0, 1, 3),
            ("b: pure simplification over limit (CC 10 -> 6)", 9, 4, 5, 0, 4, 0),
            ("b: E fall smaller than D fall", 10, 2, 4, 0, 2, 0),
            ("b: D down, E flat (simplify under limit)", 4, 0, 3, 0, 0, 0),
            ("c: inline good helpers (CC 5+5 -> 9)", 8, 0, 8, 3, 0, 0),
            ("c: D down, E up (monotonicity)", 10, 0, 8, 3, 0, 0),
            ("neutral: no change", 9, 4, 9, 4, 0, 0),
        ]
        for label, d0, e0, d1, e1, credited, moved in cases:
            with self.subTest(label=label):
                source = {}
                for decisions, excess in ((d0, e0), (d1, e1)):
                    parts = [excess + 5] if excess else []
                    left = decisions - sum(parts)
                    while left:
                        parts.append(min(left, 5))
                        left -= parts[-1]
                    source[decisions, excess] = "".join(
                        _branched_fn(f"run_{idx}", n) for idx, n in enumerate(parts)
                    )
                base = self._setup({"app.py": "# initial\n" + source[d0, e0]}, {"app.py": source[d1, e1]})
                _, row = self._run_change(base)
                self.assertEqual(row["moved_by_splitting"], moved)
                self.assertEqual((int(str(row["before"])) - int(str(row["after"])) - moved)
                                 if e0 > e1 else 0, credited)


class DecisionReaderTests(_SplitCreditCase):
    """Check which definitions contribute to production totals."""

    def test_nested_extraction_preserves_refactor_decisions(self) -> None:
        """Count the conditional once across extraction into a local helper."""
        base = self._setup(
            {"app.py": "def run(xs): return [x if x else 0 for x in xs]\n"},
            {"app.py": "def run(xs):\n    def pick(x): return x if x else 0\n"
                       "    return [pick(x) for x in xs]\n"},
        )
        self.git("commit", "--amend", "-m", "refactor (extract selection)")
        _, doc = self.run_json("--only", "shape", "--diff-base", base)
        rows = report_rows(self.check_by_id(doc, "shape"), "findings")
        self.assertEqual([row for row in rows if row.get("rule") == "shape/RC"], [])

    def test_missing_proof(self) -> None:
        """A static comparison alone cannot prove behavior."""
        base = self._setup({"app.sh": _branched_sh("run", 0)}, {"app.sh": _branched_sh("run", 1)})
        check, _ = self._run_change(base)
        self.assertIn("did not run", str(check))

    def test_repeated_bodies(self) -> None:
        """Keep debt with the same registration across insertion and reorder."""
        short, long = _branched_fn("_", 0), _branched_fn("_", 7)
        for head in (short + long, short + long + short, long + _branched_fn("_", 8)):
            with self.subTest(head=head):
                base = self._setup({"app.py": long + short}, {"app.py": head})
                check, _ = self._run_change(base)
                self.assertEqual(_has_complexity_finding(check), head.startswith(long))

    def test_shift_embedded_programs(self) -> None:
        """Ignore host line shifts even when programs share a function name."""
        source = "".join(f'CODE_{n} = """\n{_branched_fn("run", n)}"""\n' for n in (0, 7))
        base = self._setup({"app.py": source}, {"app.py": "\n" + source})
        check, _ = self._run_change(base)
        self.assertFalse(_has_complexity_finding(check))

    def test_crossings(self) -> None:
        """Count each crossing once even if only the local definition moved."""
        helper = "def pick(x): return x if x else 0\n"
        outer = "def run():\n" + _indented(helper) + "\n    return pick(1)\n"
        for code in (helper, outer):
            for promote in (True, False):
                for extra in (0, 1):
                    with self.subTest(code=code, promote=promote, extra=extra):
                        old, new = (outer, code) if promote else (code, outer)
                        paths = ("tests/test_app.py", "app.py")
                        src, dst = paths if promote else paths[::-1]
                        base = self._setup({src: old}, {dst: new, "more.py": _branched_fn("more", extra)})
                        self.git("commit", "--amend", "-m", "refactor (move selection)")
                        _, doc = self.run_json("--only", "shape", "--diff-base", base)
                        rows = report_rows(self.check_by_id(doc, "shape"), "findings")
                        self.assertEqual(sum(row.get("rule") == "shape/RC" for row in rows), extra)

    def test_custom_check_id_enforces_complexity(self) -> None:
        """Resolve the complexity rule by adapter under a custom identifier."""
        self.policy = _CHANGE_POLICY.replace("checks.shape", "checks.functions")
        base = self._setup({"app.py": _branched_fn("run", 0)}, {"app.py": _branched_fn("run", 9)})
        check, row = self._run_change(base)
        self.assertEqual(row["check"], "functions")
        self.assertTrue(_has_complexity_finding(check))

    def test_debt_follows_a_renamed_function(self) -> None:
        """Match a moved body once even when its name changes."""
        base = self._setup({"a.py": _branched_fn("run", 8)}, {"b.py": _branched_fn("start", 8)})
        check, row = self._run_change(base)
        self._assert_neutral(check, row, (8, 3, 3, 0))

    def test_simplifying_one_function_cannot_fund_another(self) -> None:
        """Equal totals cannot hide a regression for a stable name."""
        old = _branched_fn("first", 8) + _branched_fn("second", 7)
        new = _branched_fn("first", 7) + _branched_fn("second", 8)
        base = self._setup({"app.py": old}, {"app.py": new})
        self.git("commit", "--amend", "-m", "feat (adjust selection)")
        check, row = self._run_change(base)
        self.assertEqual(row["before"], row["after"])
        self.assertTrue(_has_complexity_finding(check))

    def test_new_debt_in_local_and_embedded_code(self) -> None:
        """Check functions inside recognized programs and local scopes."""
        body = _branched_fn("choose", 7)
        programs = (f'PROGRAM = """\n{body}"""\n', f"def run():\n{_indented(body)}\n    return choose(1)\n")
        for source in programs:
            with self.subTest(source=source):
                base = self._setup({"app.py": "value = 1\n"}, {"app.py": source})
                check, _ = self._run_change(base)
                self.assertTrue(_has_complexity_finding(check))

    def test_embedding_preserves_decisions_and_excess(self) -> None:
        """Keep both totals when a function moves into a program literal."""
        body = _branched_fn("run", 9)
        base = self._setup({"app.py": body}, {"app.py": f'PROGRAM = """\n{body}"""\n'})
        check, row = self._run_change(base)
        self._assert_neutral(check, row, (9, 4, 4, 0))


class SplitReferenceTests(_SplitCreditCase):
    """Check split accounting across indirect references."""

    def test_imported_alias_split(self) -> None:
        """Keep a CC 10 -> 5+6 split via an imported alias neutral with 4 moved."""
        caller = (
            "from pkg.parts import step as tail\n\n"
            + _branched_fn("run", 4, body_extra="acc += tail(x)")
        )
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 9)},
            {"pkg/__init__.py": "", "pkg/parts.py": _branched_fn("step", 5), "pkg/app.py": caller},
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (9, 4, 0, 4))

    def test_callback_split(self) -> None:
        """Keep a CC 10 -> 5+6 split passed as a sorted(..., key=...) callback neutral."""
        split_src = (
            _branched_fn("step", 5) + "\n"
            + _branched_fn("run", 4, args="xs", body_extra="return sorted(xs, key=step)")
        )
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 9)},
            {"pkg/__init__.py": "", "pkg/app.py": split_src},
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (9, 4, 0, 4))

    def test_name_collision_has_no_invented_caller(self) -> None:
        """Report new CC 6 codec.parse via D (4 -> 9) while E stays 0 -> 0 (no invented caller)."""
        base_files = {
            "pkg/__init__.py": "",
            "pkg/client.py": _branched_fn("parse", 0),
            "pkg/app.py": _branched_fn("use", 4, body_extra="acc += client.parse(x)"),
        }
        base_sha = self._setup(base_files, {**base_files, "pkg/codec.py": _branched_fn("parse", 5)})
        check, row = self._run_change(base_sha)
        self.assertEqual((row["before"], row["after"]), (0, 0))
        self.assertEqual((row["decisions_before"], row["decisions_after"]), (4, 9))
        self.assertFalse(_has_complexity_finding(check))

    def test_helper_rename_and_module_move(self) -> None:
        """Keep covered CC 5+6 helper rename and whole-module move neutral in change and crap."""
        pair = _branched_fn("step", 4) + "\n" + _branched_fn("run", 5, body_extra="acc += step(x)")
        renamed = _branched_fn("helper", 4) + "\n" + _branched_fn("run", 5, body_extra="acc += helper(x)")
        moved = _branched_fn("helper", 4) + "\n" + _branched_fn("entry", 5, body_extra="acc += helper(x)")
        test_code = (
            PYTHON_TEST_HEADER
            + "import unittest\nfrom pkg.app import run, step\n"
            + "class PairTests(unittest.TestCase):\n"
            + "    def test_all(self):\n"
            + "        for val in range(6):\n"
            + "            self.assertGreaterEqual(run(val) + step(val), 0)\n"
        )
        test_moved = (
            PYTHON_TEST_HEADER
            + "import unittest\nfrom pkg.moved import entry, helper\n"
            + "class PairTests(unittest.TestCase):\n"
            + "    def test_all(self):\n"
            + "        for val in range(6):\n"
            + "            self.assertGreaterEqual(entry(val) + helper(val), 0)\n"
        )
        self.policy = _CRAP_POLICY
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": pair, "tests/test_app.py": test_code},
            {
                "pkg/__init__.py": "", "pkg/app.py": renamed,
                "tests/test_app.py": test_code.replace("step", "helper"),
            },
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (9, 0, 0, 0))
        self.assertEqual(self._run_crap(base_sha)["outcome"], "pass")

        (self.repo / "pkg/app.py").unlink()
        self.add_file("pkg/moved.py", moved)
        self.add_file("tests/test_app.py", test_moved)
        self.commit_all("move module")
        check2, row2 = self._run_change(base_sha)
        self._assert_neutral(check2, row2, (9, 0, 0, 0))
        self.assertEqual(self._run_crap(base_sha)["outcome"], "pass")

    def test_class_reference_isinstance(self) -> None:
        """Keep isinstance(x, Service) from inventing callers or credit.

        Adding a CC 6 method raises D (5 -> 10) while E stays 0 -> 0.
        """
        svc_base = "class Service:\n    pass\n"
        svc_method = f"class Service:\n{_indented(_branched_fn('op', 5))}\n"
        check_fn = _branched_fn("check", 4, body_extra="acc += 1 if isinstance(x, Service) else 0")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": svc_base + "\n" + check_fn},
            {"pkg/__init__.py": "", "pkg/app.py": svc_method + "\n" + check_fn},
        )
        check, row = self._run_change(base_sha)
        self.assertEqual((row["before"], row["after"]), (0, 0))
        self.assertEqual((row["decisions_before"], row["decisions_after"]), (5, 10))
        self.assertFalse(_has_complexity_finding(check))

        run_base = _branched_fn("run", 9, body_extra="acc += 1 if isinstance(x, Service) else 0")
        run_split = _branched_fn("run", 4, body_extra="acc += 1 if isinstance(x, Service) else 0")
        ext_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/ext.py": svc_base + "\n" + run_base},
            {
                "pkg/__init__.py": "",
                "pkg/ext.py": f"class Service:\n{_indented(_branched_fn('part', 5))}\n\n{run_split}",
            },
        )
        check2, row2 = self._run_change(ext_sha)
        self._assert_neutral(check2, row2, (10, 5, 0, 5))

    def test_package_reexport_and_wildcard_split(self) -> None:
        """Keep package re-export and wildcard-import splits neutral with 4 moved."""
        caller = "from pkg import parts\n\n" + _branched_fn("run", 4, body_extra="acc += parts.step(x)")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 9)},
            {"pkg/__init__.py": "from . import parts\n", "pkg/parts.py": _branched_fn("step", 5),
             "pkg/app.py": caller},
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (9, 4, 0, 4))

        wild = "from pkg.parts import *\n\n" + _branched_fn("run", 4, body_extra="acc += step(x)")
        self.add_file("pkg/app.py", wild)
        self.commit_all("wildcard")
        check2, row2 = self._run_change(base_sha)
        self._assert_neutral(check2, row2, (9, 4, 0, 4))


class SplitOutcomeTests(_SplitCreditCase):
    """Check split credit and standing complexity outcomes."""

    def test_splits_and_standing_crap_difference(self) -> None:
        """Verify splits, chains, new files, added branches, and standing crap.

        Pure splits are neutral (excess moved by splitting)
        and standing crap accepts covered split parts.
        """
        self.policy = _CRAP_POLICY
        test_split = (
            PYTHON_TEST_HEADER
            + "import unittest\nfrom pkg.app import run, step\n"
            + "class SplitTests(unittest.TestCase):\n"
            + "    def test_split(self):\n"
            + "        for val in range(10):\n"
            + "            self.assertGreaterEqual(run(val) + step(val), 0)\n"
        )
        split_src = _branched_fn("step", 5) + "\n" + _branched_fn("run", 4, body_extra="acc += step(x)")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 9)},
            {"pkg/__init__.py": "", "pkg/app.py": split_src, "tests/test_app.py": test_split},
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (9, 4, 0, 4))
        self.assertEqual(self._run_crap(base_sha)["outcome"], "pass")

        chain_src = (
            _branched_fn("h2", 3) + "\n"
            + _branched_fn("h1", 3, body_extra="acc += h2(x)") + "\n"
            + _branched_fn("run", 3, body_extra="acc += h1(x)")
        )
        self.add_file("pkg/app.py", chain_src)
        self.commit_all("chain")
        check_chain, row_chain = self._run_change(base_sha)
        self._assert_neutral(check_chain, row_chain, (9, 4, 0, 4))

        self.add_file("pkg/part.py", _branched_fn("step", 5))
        file_caller = "from pkg.part import step\n\n" + _branched_fn("run", 4, body_extra="acc += step(x)")
        self.add_file("pkg/app.py", file_caller)
        self.commit_all("new file")
        check_file, row_file = self._run_change(base_sha)
        self._assert_neutral(check_file, row_file, (9, 4, 0, 4))

        (self.repo / "pkg/part.py").unlink()
        bad_src = _branched_fn("step", 5) + "\n" + _branched_fn("run", 5, body_extra="acc += step(x)")
        self.add_file("pkg/app.py", bad_src)
        self.commit_all("branch added")
        check_bad, row_bad = self._run_change(base_sha)
        self.assertEqual((row_bad["decisions_before"], row_bad["decisions_after"]), (9, 10))
        self.assertFalse(_has_complexity_finding(check_bad))

    def test_15_into_8_plus_8(self) -> None:
        """Reject a second indebted function even when total debt falls."""
        split_src = _branched_fn("part", 7) + "\n" + _branched_fn("run", 7, body_extra="acc += part(x)")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 14)},
            {"pkg/__init__.py": "", "pkg/app.py": split_src},
        )
        self.git("commit", "--amend", "-m", "refactor (extract helper)")
        check, row = self._run_change(base_sha)
        self.assertTrue(_has_complexity_finding(check))
        self.assertEqual(row["moved_by_splitting"], 5)
        self.assertIn("0 rules better", str(check["summary"]))

    def test_extract_inline_callers_simplify_and_restore_difference(self) -> None:
        """Check extract, inline, second caller, simplify, and restore.

        Restoring a branching helper raises D without creating debt.
        """
        extracted = _branched_fn("part", 3) + "\n" + _branched_fn("run", 2, body_extra="acc += part(x)")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 5)},
            {"pkg/__init__.py": "", "pkg/app.py": extracted},
        )
        check, row = self._run_change(base_sha)
        self._assert_neutral(check, row, (5, 0, 0, 0))

        pair = _branched_fn("part", 4) + "\n" + _branched_fn("run", 4, body_extra="acc += part(x)")
        in_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/inl.py": pair},
            {"pkg/__init__.py": "", "pkg/inl.py": _branched_fn("run", 8)},
        )
        check_in, row_in = self._run_change(in_sha)
        self.assertTrue(_has_complexity_finding(check_in))
        one_caller = _branched_fn("h", 3) + "\ndef a(x): return h(x)\n"
        two_callers = one_caller + "def b(x): return h(x)\n"
        c_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/cal.py": one_caller},
            {"pkg/__init__.py": "", "pkg/cal.py": two_callers},
        )
        check_c, row_c = self._run_change(c_sha)
        self._assert_neutral(check_c, row_c, (3, 0, 0, 0))

        s_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/sim.py": _branched_fn("big", 9)},
            {"pkg/__init__.py": "", "pkg/sim.py": _branched_fn("big", 8)},
        )
        check_s, row_s = self._run_change(s_sha)
        self.assertEqual((row_s["decisions_before"], row_s["decisions_after"]), (9, 8))
        self.assertEqual((row_s["before"], row_s["after"], row_s["moved_by_splitting"]), (4, 3, 0))
        self.assertIn("1 rules better", str(check_s["summary"]))
        self.assertIn("shape/complexity", self._run_change_text(s_sha))

        restored = _branched_fn("keep", 0) + "\n" + _branched_fn("restored", 2)
        r_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/res.py": _branched_fn("keep", 0)},
            {"pkg/__init__.py": "", "pkg/res.py": restored},
        )
        check_r, row_r = self._run_change(r_sha)
        self.assertEqual((row_r["decisions_before"], row_r["decisions_after"]), (0, 2))
        self.assertFalse(_has_complexity_finding(check_r))

    def test_split_saving_branch_nested_python_and_other_languages(self) -> None:
        """Credit only D fall on a split, avoid double-counting nested defs, and cover Elisp/Bash."""
        split_save = _branched_fn("part", 4) + "\n" + _branched_fn("run", 4, body_extra="acc += part(x)")
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/app.py": _branched_fn("run", 9)},
            {"pkg/__init__.py": "", "pkg/app.py": split_save},
        )
        check, row = self._run_change(base_sha)
        self.assertEqual((row["decisions_before"], row["decisions_after"]), (9, 8))
        self.assertEqual((row["before"], row["after"], row["moved_by_splitting"]), (4, 0, 3))
        self.assertIn("3 excess moved by splitting", str(check["summary"]))
        self.assertIn("1 rules better", str(check["summary"]))
        self.assertIn("3 moved by splitting", self._run_change_text(base_sha))

        nested = (
            f"def outer(x):\n{_indented(_branched_fn('inner', 5))}\n    acc = inner(x)\n"
            + "\n".join(f"    if x == {i}: acc += {i}" for i in range(4))
            + "\n    return acc\n"
        )
        unnested = _branched_fn("inner", 5) + "\n" + _branched_fn("outer", 4, body_extra="acc += inner(x)")
        n_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/nes.py": nested},
            {"pkg/__init__.py": "", "pkg/nes.py": unnested},
        )
        check_n, row_n = self._run_change(n_sha)
        self._assert_neutral(check_n, row_n, (9, 4, 0, 4))

        if shutil.which("emacs") and shutil.which("shfmt"):
            l_sha = self._setup(
                {"src/app.el": _branched_elisp("run", 9), "src/app.sh": _branched_sh("run", 9)},
                {
                    "src/app.el": _branched_elisp("part", 5) + _branched_elisp("run", 4, "(part x)"),
                    "src/app.sh": _branched_sh("part", 5) + _branched_sh("run", 4, 'part "$1"'),
                },
            )
            check_l, row_l = self._run_change(l_sha)
            self._assert_neutral(check_l, row_l, (18, 8, 0, 8))

    def test_unrelated_deletion_known_price_and_refactor_decisions(self) -> None:
        """Reject offsetting regressions and verify RC counts decisions."""
        base_sha = self._setup(
            {"pkg/__init__.py": "", "pkg/a.py": _branched_fn("old", 4), "pkg/b.py": _branched_fn("big", 9)},
            {"pkg/__init__.py": "", "pkg/a.py": _branched_fn("old", 0), "pkg/b.py": _branched_fn("big", 13)},
        )
        check, row = self._run_change(base_sha)
        self.assertTrue(_has_complexity_finding(check))

        split_big = _branched_fn("part", 5) + "\n" + _branched_fn("big", 4, body_extra="acc += part(x)")
        rc_base = self._setup(
            {"pkg/__init__.py": "", "pkg/b.py": _branched_fn("big", 9)},
            {"pkg/__init__.py": "", "pkg/b.py": split_big},
        )
        self.git("commit", "--amend", "-m", "refactor (split big)")
        _, doc = self.run_json("--only", "shape", "--diff-base", rc_base)
        rc_findings = [
            item for item in report_rows(self.check_by_id(doc, "shape"), "findings")
            if item.get("rule") == "shape/RC"
        ]
        self.assertEqual(rc_findings, [])

        bad_big = _branched_fn("part", 5) + "\n" + _branched_fn("big", 5, body_extra="acc += part(x)")
        self.add_file("pkg/b.py", bad_big)
        self.commit_all("refactor (add branch)")
        _, doc_bad = self.run_json("--only", "shape", "--diff-base", rc_base)
        rc_bad = [
            item for item in report_rows(self.check_by_id(doc_bad, "shape"), "findings")
            if item.get("rule") == "shape/RC"
        ]
        self.assertEqual(len(rc_bad), 1)
