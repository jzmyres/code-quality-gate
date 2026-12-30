"""Prove that every finding a gate run reports names a rule of its check's adapter."""
from __future__ import annotations

import os
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG, PYTHON_TEST_HEADER, SECRETS_CHECK, SHARD_COMMAND, DrivenClock, FixtureCase, output,
    report_rows, stub_check_result,
)
from support_adapters import CATALOG, STUB_ADAPTER

from quality_gate import files, module_depth, shape, test_cost
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import ADAPTERS, load_config
from quality_gate.gate_result import CheckResult
from quality_gate.tools import RunTools, default_lock_path

__all__ = ()

_OTHER_ADAPTERS = ("change", "inventory", "hygiene", "profile", "module_graph", "fails_first", "test_cost")
_SOURCE_ADAPTERS = (
    "api_shape", "clones", "comments", "compat_shims", "embedded_programs", "env_surface",
    "lint", "names", "path_scope", "secrets", "source_chars", "speculative_generality",
    "surface_owner", "swallowed_errors", "types", "untyped_interior", "variant_dispatch",
)
_SUITE_ADAPTERS = ("crap", "module_depth", "shape", "unused", "tests", "verification")
TEST_CHECK = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
)


_UNCHECKED_CONFIG = BASE_CONFIG.replace("""[checks.smoke]
adapter = "source_chars"
""", "")
_SOURCE_CONFIG = _UNCHECKED_CONFIG + SECRETS_CHECK + """
[api_shape]
error_root = "app.GateError"

[checks.api]
adapter = "api_shape"

[checks.names]
adapter = "names"

[checks.general]
adapter = "speculative_generality"

[checks.types]
adapter = "types"

[checks.interior]
adapter = "untyped_interior"
sources = ["json.loads"]

[checks.chars]
adapter = "source_chars"

[checks.comments]
adapter = "comments"

[checks.embedded]
adapter = "embedded_programs"

[checks.compat]
adapter = "compat_shims"

[checks.env]
adapter = "env_surface"

[checks.lint]
adapter = "lint"

[checks.scope]
adapter = "path_scope"

[checks.surface]
adapter = "surface_owner"

[checks.swallowed]
adapter = "swallowed_errors"

[checks.dispatch]
adapter = "variant_dispatch"

[checks.clones]
adapter = "clones"
"""
_APP = '''"""Hold the fixture definitions."""
# a comment
import json
import os
import subprocess
from typing import Protocol, cast

from other import TABLE, _private, shared_first, shared_second


class GateError(Exception):
    """Name the fixture error."""


class ForeignError(ValueError):
    """Break the error tree."""


class Port(Protocol):
    """Declare one operation."""

    def send(self) -> None: ...


class Wire(Port):
    """Implement the operation once."""

    def send(self) -> None:
        os.environ["FIXTURE"] = _private(1, "same")


def unused_public(value: object) -> object:
    """Return the unused public."""
    tmp = getattr(value, "name")
    n = cast(str, tmp)
    return n


def read(key: str) -> object:
    """Read every kind of surface."""
    try:
        os.environ[key]
        os.environ["HOME"]
        subprocess.run(["shared-tool"])
        with open("state.json") as stream:
            return json.loads(stream.read())
    except Exception:
        pass
    return {"schema": "shared/1"}


type Renamed = GateError


def select(key: str) -> int:
    """Look a key up in a table of one entry."""
    return {"only": 1}[key]


EMBEDDED_PROGRAM = "def hidden_program():\\n    return 1\\n"


def first(kind: str) -> int:
    """Dispatch on the vocabulary."""
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 3


def dispatch_first(value: object) -> object:
    """Run the first variant."""
    return shared_second(shared_first(value))


def dispatch_second(value: object) -> object:
    """Run the second variant."""
    return shared_second(shared_first(value))


HANDLERS = {"first": dispatch_first, "second": dispatch_second}


def dispatch(kind: str, value: object) -> object:
    """Run a variant through the table."""
    return HANDLERS[kind](value)


def direct(value: object) -> object:
    """Run one variant directly."""
    return dispatch_first(value)
'''
_OTHER = '''"""Share every surface with the first module."""
import subprocess

TABLE = {"alpha": 1, "beta": 2}


def _private(left: int, right: str, extra: int = 3) -> int:
    """Take a constant argument and a default nobody overrides."""
    subprocess.run(["shared-tool"])
    with open("state.json") as stream:
        stream.read()
    return {"schema": "shared/1", "left": left, "right": right, "extra": extra}


def caller() -> int:
    """Repeat the constant argument."""
    return _private(2, "same") + TABLE["alpha"]


def lookup(kind: str) -> int:
    """Select an entry from the table."""
    return TABLE[kind]


def shared_first(value: object) -> object:
    """Return the first shared step value."""
    return value


def shared_second(value: object) -> object:
    """Return the second shared step value."""
    return value
'''
_FORMATS = '''"""Try each reader instead of choosing one."""
from . import readers

FORMATS = ("json", "csv")


def _read_json(value: str) -> str:
    return readers.json(value)


def _read_csv(value: str) -> str:
    return readers.csv(value)


def load(value: str) -> str:
    """Try one reader and then the other."""
    return _read_json(value) or _read_csv(value)
'''
_COPIED = """
def {name}(rows: list[int]) -> int:
    total = 0
    for row in rows:
        if row > 10:
            total += row * 2
        elif row > 5:
            total += row * 3
        else:
            total -= row
    return total
"""
_LISP = """(defun wrong-prefix ()
  (undefined-call))
(defun tool-internal-step () nil)
(defcustom tool-mode 1 "" :type 'integer)
"""
_INVENTORY_CONFIG = 'module_dirs = ["src", "missing"]\n' + BASE_CONFIG
_GRAPH_CONFIG = _UNCHECKED_CONFIG + """
[checks.module-graph]
adapter = "module_graph"
programs = ["library/cli.py"]
"""
_GRAPH_FILES = {
    "solo/__init__.py": "value = 1\n",
    "app/api.py": "import app.other\n",
    "app/other.py": "import app.api\n",
    "app/helper.py": "",
    "app/child/reach.py": "from .. import helper\n",
    "app/main.py": (
        "import importlib\nimport runpy\nimport sys\nimport library.private\nimport library.cli\n"
        "import tests.support\nrunpy.run_path('../library/api.py')\nimportlib.import_module(sys.argv[1])\n"
    ),
    "library/api.py": "import app.api\n",
    "library/cli.py": "",
    "library/private.py": "",
    "tests/support.py": "import tests.test_one\n",
    "tests/test_one.py": "import tests.test_two\n\n\ndef test_one():\n    pass\n",
    "tests/test_two.py": "def test_two():\n    pass\n",
}
_SUITE_CHECKS = _UNCHECKED_CONFIG + TEST_CHECK.replace(
    "[checks.tests.python]\n", "[checks.tests.python]\nskipped_pattern = 'skipped=([0-9]+)'\n",
) + """
[checks.crap]
adapter = "crap"
[checks.crap.python]

[checks.shape]
adapter = "shape"

[checks.unused]
adapter = "unused"

[checks.verification]
adapter = "verification"

[checks.module-graph]
adapter = "module_graph"

[checks.depth]
adapter = "module_depth"

[checks.lint]
adapter = "lint"
"""
_COST_CONFIG = _UNCHECKED_CONFIG + TEST_CHECK + """
[checks.cost]
adapter = "test_cost"
"""
_COSTLY_TESTS = PYTHON_TEST_HEADER + """
import tempfile
from unittest import mock


class Sample(unittest.TestCase):
    ready = False

    def run(self, result=None):
        seconds = 9.0 if self._testMethodName in ("test_leftover", "test_part") else 1.0
        with mock.patch("__main__.cpu_time", side_effect=(0.0, seconds)):
            return super().run(result)

    def test_first(self):
        type(self).ready = True
        self.assertEqual(1 + 1, 2)

    def test_leftover(self):
        if not self.ready:
            tempfile.mkdtemp()
        self.assertEqual(1 + 2, 3)

    def test_whole(self):
        self.assertEqual(1 + 3, 4)
        self.assertEqual(1 + 4, 5)
"""
_REPLAY_CONFIG = _UNCHECKED_CONFIG + TEST_CHECK.replace(
    '["{python}", "-m", "unittest", "discover", "-s", "tests"]', SHARD_COMMAND,
) + """
[checks.fails-first]
adapter = "fails_first"
"""
_REPLAYED_TEST = PYTHON_TEST_HEADER + """
import a


class Feature(unittest.TestCase):
    def test_old(self):
        answer = {setup}
        self.assertEqual(answer, 1)
"""
_REPLAYED_CASE = """
    def test_{name}(self):
        self.assertEqual({value}, {answer})
"""
_SHAPED = """def branchy(value):
    return forwarded(value), positive(value)


def positive(value):
    if value:
        return 1
    return 0


def forwarded(value):
    return str(value)


def reached_by_tests(value):
    return value


def skipped_lines(value):
    if value:  # pragma: no cover
        return 1  # noqa: E501
    return 2  # noqa
"""
_SUITE_FILES = {
    "pkg/dead.py": "def leave():\n    return\n    print(1)\n",
    "pkg/app.py": _SHAPED + _COPIED.format(name="left") + _COPIED.format(name="right"),
    "main.py": "# ruff: noqa\nfrom pkg import app\nprint(app.branchy(1), app.skipped_lines, app.left([]))\n",
    "ruff.toml": '[lint]\nignore = ["E501"]\n',
    "tests/unreached.py": "",
    "tests/test_app.py": PYTHON_TEST_HEADER + """
from pkg.app import reached_by_tests


class Sample(unittest.TestCase):
    def test_reached(self):
        self.assertEqual(reached_by_tests(1), 1)

    def test_negative(self):
        self.assertEqual(reached_by_tests(-1), -1)

    def test_zero(self):
        self.assertEqual(reached_by_tests(0), 0)

    @unittest.skip("never runs")
    def test_skipped(self):
        self.fail("skipped")
""",
}


class RuleCatalogTests(FixtureCase):
    """Run the gate over trees that together break every catalog rule."""

    def _prepare_repo(self) -> None:
        super()._prepare_repo()
        self.git("commit", "--allow-empty", "-q", "-m", "empty base")
        self.empty_base = self.git("rev-parse", "HEAD").stdout.strip()

    def reported_rules(self, *args: str) -> dict[str, set[object]]:
        """Require every tree finding both when introduced and when already in the base."""
        pending = self.git("ls-files", "-mo", "--exclude-standard", "-z").stdout.split("\0")
        files_to_commit = [
            path for path in pending if (self.repo / path).is_file() and os.access(self.repo / path, os.R_OK)
        ]
        if files_to_commit:
            self.git("add", "--", *files_to_commit)
            self.git("commit", "-q", "-m", "record fixture inputs")
        change = args if "--diff-base" in args else (*args, "--diff-base", self.empty_base)
        selection = change[:change.index("--diff-base")]
        if not selection:
            selection = ("--only", *load_config(self.repo).checks)
            change = (*selection, *change)
        introduced = self.measure_rules(*change)
        existing = self.measure_rules(*selection, "--diff-base", "HEAD")
        for adapter, rules in introduced.items():
            comparisons = {
                f"{adapter}/{rule.id}" for rule in CATALOG[adapter]
                if vars(rule).get("comparison_only") and vars(rule).get("compares")
            }
            with self.subTest(adapter=adapter, base="HEAD"):
                self.assertEqual(existing.get(adapter), rules - comparisons)
        return introduced

    def measure_rules(self, *args: str) -> dict[str, set[object]]:
        """Run the gate and collect the rule every finding names, by the adapter of its check."""
        with DrivenClock().driving(mutation_clock=DrivenClock(step=1.0)):
            result, document = self.run_json(*args, env=self.default_tool_env())
        reported: dict[str, set[object]] = {}
        for check in report_rows(document, "checks"):
            rules = reported.setdefault(str(check["adapter"]), set())
            rules.update(finding.get("rule") for finding in report_rows(check, "findings"))
        unprinted = [rule for rules in reported.values() for rule in rules if str(rule) not in result.stderr]
        self.assertEqual(unprinted, [], f"printed findings omit a rule:\n{result.stderr}")
        return reported

    def assert_every_rule(self, adapters: tuple[str, ...], reported: dict[str, set[object]]) -> None:
        """Require the named adapters to report each of their rules and nothing else."""
        for adapter in adapters:
            with self.subTest(adapter=adapter):
                expected = {
                    f"{adapter}/{rule.id}" for rule in CATALOG[adapter] if rule.kind == "finding"
                } - {"shape/complexity"}
                self.assertTrue(expected, "the adapter names no rules")
                self.assertEqual(reported.get(adapter), expected)

    def test_the_broken_trees_cover_every_adapter(self) -> None:
        named = {adapter for adapter, rules in CATALOG.items() if rules}
        self.assertEqual(named, {*_OTHER_ADAPTERS, *_SOURCE_ADAPTERS, *_SUITE_ADAPTERS})

    def test_source_checks_name_every_rule(self) -> None:
        self.write_config(_SOURCE_CONFIG)
        self.add_file("app.py", _APP)
        copies = [_COPIED.format(name=name) for name in ("first_copy", "second_copy")]
        self.add_file("other.py", "".join([_OTHER, *copies]))
        self.add_file("formats.py", _FORMATS)
        self.add_file("tool.el", _LISP)
        self.add_file("run.sh", "echo $1\n")
        credential = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
        self.add_file("note.md", f'See /home/alice/notes.\n\x1b\ntoken = "{credential}"\n')
        self.add_file("bytes.md", b"\xff\xfe\n")
        (self.repo / "link.md").symlink_to("note.md")
        self.commit_all("broken tree")
        self.assert_every_rule(_SOURCE_ADAPTERS, self.reported_rules())

    def test_inventory_names_every_rule(self) -> None:
        self.write_config(_INVENTORY_CONFIG)
        self.add_file("src/ok.py", "")
        self.add_file("loose.txt", "#!/usr/bin/env mystery\n")
        self.add_file("tool", "#!/usr/bin/env python3\n")
        self.add_file("pipe", "regular\n")
        self.add_file("locked", "unreadable\n")
        self.commit_all("broken tree")
        (self.repo / "pipe").unlink()
        os.mkfifo(self.repo / "pipe")
        (self.repo / "locked").chmod(0)
        self.assert_every_rule(("inventory",), self.reported_rules())

    def test_hygiene_names_every_rule(self) -> None:
        self.add_file("kept.md", "ignored\n")
        self.add_file("drop.md", "forbidden\n")
        self.add_file("pipe.md", "regular\n")
        self.commit_all("tree")
        self.add_file(".gitignore", "kept.md\n")
        reported = self.reported_rules()
        self.add_file(".gitignore", "")
        self.write_config(BASE_CONFIG + '\n[hygiene]\nforbidden_paths = ["drop.md"]\n')
        self.add_file("big.md", "x" * 2001)
        (self.repo / "pipe.md").unlink()
        os.mkfifo(self.repo / "pipe.md")
        entries = files.Repository.entries
        with (
            mock.patch.object(
                files.Repository, "entries",
                lambda repository: [*entries(repository), files._GitFile("vanished.md", None)],
            ),
            self.hygiene_limit(2000),
        ):
            reported["hygiene"] |= self.reported_rules()["hygiene"]
        self.assert_every_rule(("hygiene",), reported)

    def test_module_graph_names_every_rule(self) -> None:
        (self.repo / "a.py").unlink()
        for path, content in _GRAPH_FILES.items():
            self.add_file(path, content)
        self.write_config(_GRAPH_CONFIG)
        self.commit_all("tangled tree")
        reported = self.reported_rules("--only", "module-graph")
        self.assert_every_rule(("module_graph",), reported)

    def test_suite_checks_name_every_rule(self) -> None:
        self.write_config(_UNCHECKED_CONFIG + TEST_CHECK)
        (self.repo / "a.py").unlink()
        self.add_file("tests/test_app.py", PYTHON_TEST_HEADER + (
            "import os\n"
            "\nclass Sample(unittest.TestCase):\n    def test_failure(self):\n        self.fail('broken')\n\n"
            "    def test_unasserted(self):\n        pass\n\n"
            "    def test_leak(self):\n        os.environ['LEAKED_FIXTURE'] = '1'\n"
            "        self.assertTrue(True)\n"
        ))
        self.commit_all("record fixture inputs")
        failures = self.measure_rules("--only", "tests")["tests"]
        self.write_config(_SUITE_CHECKS)
        self.add_file("pkg/app.py", "def branchy(value):\n    if value:\n        return 1\n    return 0\n")
        base_mover = "def moved_one():\n    return 1\n\ndef moved_two():\n    return 2\n"
        base_user = (
            "from pkg.mover import moved_one, moved_two\n\nprint(moved_one(), moved_two())\n"
        )
        self.add_file("pkg/mover.py", base_mover)
        self.add_file("pkg/mover_user.py", base_user)
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        for path, content in _SUITE_FILES.items():
            self.add_file(path, content)
        self.add_file("pkg/mover.py", "def moved_two():\n    return 2\n\ndef added_three():\n    return 3\n")
        self.add_file(
            "pkg/new_mover.py",
            "def moved_one():\n    return 1\n",
        )
        self.add_file("pkg/mover_user.py", (
            "from pkg.mover import moved_two, added_three\n"
            "from pkg.new_mover import moved_one\n\n"
            "print(moved_one(), moved_two(), added_three())\n"
        ))
        self.commit_all("refactor (add the suite fixtures)")
        with (
            mock.patch.object(shape, "DEFAULT_MAX_CHAIN", 1),
            mock.patch.object(module_depth, "_STANDARD_BOUND", 2),
        ):
            reported = self.reported_rules("--diff-base", base)
        reported["tests"].update(failures)
        self.assert_every_rule(_SUITE_ADAPTERS, reported)

    def test_test_cost_names_every_rule(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(_COST_CONFIG)
        self.add_file("tests/test_app.py", _COSTLY_TESTS)
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/test_app.py", _COSTLY_TESTS.replace(
            "        self.assertEqual(1 + 4", "\n    def test_part(self):\n        self.assertEqual(1 + 4",
        ))
        self.commit_all("split the test")
        with (
            mock.patch.object(test_cost, "STANDARD_CEILING", 1.0),
            mock.patch.object(test_cost, "STANDARD_CHANGED_CEILING", 1.0),
        ):
            reported = self.reported_rules("--only", "cost", "--diff-base", base)
        self.assertIn("test_cost/split", reported["test_cost"])
        self.assert_every_rule(("test_cost",), reported)

    def test_fails_first_names_every_rule(self) -> None:
        self.write_config(_REPLAY_CONFIG)
        self.add_file("a.py", "answer = 1\n")
        self.add_file("tests/test_feature.py", _REPLAYED_TEST.format(setup="a.answer"))
        self.commit_all("base")
        self.add_file("a.py", "answer = 1\nadded = 2\n")
        strict = _REPLAYED_TEST.format(setup="int(a.answer)")
        for name in ("exempt", "passing"):
            strict += _REPLAYED_CASE.format(name=name, value="a.answer", answer=1)
        strict += "        import tempfile\n        tempfile.mkdtemp()\n"
        self.add_file("tests/test_feature.py", strict)
        self.commit_all("fix (cover the answer)\n\nCharacterization-Test: test_feature.Feature.test_exempt")
        reported = self.reported_rules("--only", "fails-first", "--diff-base", "HEAD^")
        self.add_file("a.py", "answer = 2\nadded = 2\ndef moved():\n    return 2 if answer else 1\n")
        preserving = strict + _REPLAYED_CASE.format(name="changed", value="a.answer", answer=2)
        preserving += _REPLAYED_CASE.format(name="missing", value="a.moved()", answer=2)
        self.add_file("tests/test_feature.py", preserving)
        self.commit_all("refactor (move the answer)")
        replayed = self.reported_rules("--only", "fails-first", "--diff-base", "HEAD^")
        reported["fails_first"] |= replayed["fails_first"]
        self.add_file("a.py", self.read_file("a.py") + "def helper(): return 3\n")
        flat = self.measure_rules("--only", "fails-first", "--diff-base", "HEAD")
        self.assertNotIn("fails_first/unproven_growth", flat["fails_first"])
        self.add_file("a.py", "answer = 2\nadded = 2\ndef moved():\n    return 2\ndef growth(): return 3\n")
        grown = self.reported_rules("--only", "fails-first", "--diff-base", "HEAD")
        reported["fails_first"] |= grown["fails_first"]
        self.assert_every_rule(("fails_first",), reported)

    def test_change_names_every_rule(self) -> None:
        """Compare production references and static findings across a multi-commit range."""
        self.assertIn("change", CATALOG)
        self.write_config(
            'schema = 2\n[checks.change]\nadapter = "change"\n[checks.unused]\nadapter = "unused"\n'
        )
        self.add_file("a.py", "print(1)\n")
        self.commit_all("base")
        old = self.add_file("old.txt", "old\n")
        self.commit_all("feat (record old file)")
        old.unlink()
        self.add_file("a.py", "print('old.txt')\ndef dead(): return 0\n")
        self.commit_all("fix (remove old file)")

        from quality_gate import checks

        with RunTools.pinned(default_lock_path()):
            introduced = checks._run_this_gate(self.repo, ["change"], "HEAD^^")
            existing = checks._run_this_gate(self.repo, ["change"], "HEAD")
        rules = checks._reported_rules(checks._result_row(introduced, "change"), "change")
        self.assert_every_rule(("change",), {"change": set(rules)})
        self.assertEqual(checks._reported_rules(checks._result_row(existing, "change"), "change"), set())

    def test_rule_ran_reads_only_measured_language_rows(self) -> None:
        from quality_gate import checks

        result = mock.Mock(
            ledger=[{"status": "measured", "language": "python"}],
            completed_with_verdict=mock.Mock(return_value=True),
        )
        finding = mock.Mock(kind="finding", languages=("python",))
        self.assertTrue(checks._rule_ran(finding, [result]))
        missing = mock.Mock(kind="finding", languages=("lisp",))
        self.assertFalse(checks._rule_ran(missing, [result]))
        refusal = mock.Mock(kind="refusal", languages=("python",))
        self.assertFalse(checks._rule_ran(refusal, [result]))

    def test_a_finding_outside_the_catalog_is_refused(self) -> None:
        def report_unknown(context: AdapterContext) -> CheckResult:
            result = stub_check_result(context.check, 600)
            result.findings = [{"subject": "a.py", "rule": "stub/unknown", "blocking": False}]
            return result

        stub = replace(STUB_ADAPTER, keys=("count",), run=report_unknown)
        self.write_config(
            _UNCHECKED_CONFIG
            + '\n[checks.stub]\nadapter = "stub"\ncount = 0\n'
            'reasons.count = "report no stub tests"\n'
        )
        with mock.patch.dict(ADAPTERS, {stub.name: stub}):
            result, document = self.run_json()
        self.assertEqual(document["decision"], "error", result.stderr)
        self.assertIn("stub: finding 'a.py' names rule 'stub/unknown'", result.stderr)

    def test_catalog_kinds_are_findings_and_refusals(self) -> None:
        self.assertEqual(
            {rule.kind for rules in CATALOG.values() for rule in rules}, {"finding", "refusal"},
        )

    def test_a_clean_run_lists_the_rules_that_did_not_run(self) -> None:
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.write_config(_UNCHECKED_CONFIG + '\n[checks.lint]\nadapter = "lint"\n')
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(document["decision"], "accepted", output(result))
        rules = document.get("rules", {})
        assert isinstance(rules, dict)
        ran, not_run = set(rules.get("ran", ())), set(rules.get("not_run", ()))
        self.assertFalse(any(rule.startswith("mutation/") for rule in ran | not_run))
        self.assertLessEqual({"lint/shellcheck", "lint/byte-compile", "lint/checkdoc"}, not_run)
        self.assertLessEqual(
            {"lint/ruff", "inventory/unused-module-directory", "hygiene/oversized-file"}, ran,
        )
        self.assertEqual(
            ran | not_run,
            {f"{adapter}/{rule.id}" for adapter, rules in CATALOG.items() for rule in rules},
        )
        self.assertFalse(ran & not_run)
