"""Prove that every finding a gate run reports names a rule of its check's adapter."""
from __future__ import annotations

import os
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG, PYTHON_TEST_HEADER, SECRETS_CHECK, DrivenClock, FixtureCase, output, report_rows,
    stub_check_result,
)
from support_adapters import CATALOG, STUB_ADAPTER
from support_gate_delta import SHARD_COMMAND
from support_mutation import TEST_CHECK, mutation_config

from quality_gate import files
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import ADAPTERS
from quality_gate.gate_result import CheckResult

__all__ = ()

_OTHER_ADAPTERS = ("inventory", "hygiene", "profile", "module_graph", "mutation", "fails_first")
_SOURCE_ADAPTERS = (
    "api_shape", "clones", "command", "comments", "compat_shims", "env_surface", "lint", "names",
    "path_scope", "secrets", "source_chars", "speculative_generality", "surface_owner", "swallowed_errors",
    "types", "untyped_interior", "variant_dispatch",
)
_SUITE_ADAPTERS = ("crap", "module_depth", "shape", "test_cost", "test_only", "tests", "verification")
_UNCHECKED_CONFIG = BASE_CONFIG.replace("""[checks.smoke]
adapter = "command"
classes = ["python"]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'
""", "")
_SOURCE_CONFIG = _UNCHECKED_CONFIG + SECRETS_CHECK + """
[classes.lisp]
code = true
description = "Emacs Lisp source"

[classes.shell]
code = true
description = "Shell source"

[[rule]]
pattern = "*.el"
class = "lisp"
reason = "Emacs Lisp source"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell source"

[api_shape]
error_root = "app.GateError"

[names]
banned = ["tmp"]
min_length = 2

[checks.api]
adapter = "api_shape"
classes = ["python"]

[checks.names]
adapter = "names"
classes = ["python", "lisp"]

[checks.general]
adapter = "speculative_generality"
classes = ["python", "lisp"]

[checks.types]
adapter = "types"
classes = ["python"]

[checks.interior]
adapter = "untyped_interior"
classes = ["python"]
boundary = []
sources = ["json.loads"]

[checks.chars]
adapter = "source_chars"

[checks.comments]
adapter = "comments"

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
scope = "tree"

[checks.clones]
adapter = "clones"

[checks.exit]
adapter = "command"
run = ["false"]

[checks.output]
adapter = "command"
run = ["echo", "other"]
must_match = "expected"

[checks.untested]
adapter = "command"
run = ["echo", "Ran 0 tests"]
tests_pattern = 'Ran (\\d+) tests'
"""
_APP = '''"""Hold the fixture definitions."""
# a comment
import json
import os
import subprocess
from typing import Protocol, cast

from other import _private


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


def first(kind: str) -> int:
    """Dispatch on the vocabulary."""
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 3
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
'''
_FORMATS = '''"""Try each reader instead of choosing one."""
FORMATS = ("json", "csv")


def _read_json(value: str) -> str:
    """Read one format."""
    return value


def _read_csv(value: str) -> str:
    """Read the other format."""
    return value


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
_SUITE_RULES = """
[classes.test]
code = true
test = true
description = "Python tests"

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "tests"
"""
_SUITE_CONFIG = _UNCHECKED_CONFIG.replace('pattern = "*.py"', 'pattern = "[!t]*.py"', 1) + _SUITE_RULES
_INVENTORY_CONFIG = BASE_CONFIG.replace(
    "[classes.python]", 'module_dirs = ["src", "missing"]\n\n[classes.python]', 1,
) + """
[[rule]]
pattern = ""
class = "doc"
reason = ""

[[rule]]
pattern = "*.sh"
class = "unknown"
reason = "a class nobody declares"

[[rule]]
pattern = "README.*"
class = "doc"
reason = "a second rule for the readme"

[[rule]]
pattern = "tool"
class = "doc"
reason = "code in a class that holds none"

[[rule]]
pattern = "pipe"
class = "doc"
reason = "not a regular file"

[[rule]]
pattern = "locked"
class = "doc"
reason = "a file nobody can read"
"""
_GRAPH_CONFIG = _SUITE_CONFIG + """
[checks.module-graph]
adapter = "module_graph"
classes = ["python", "test"]
programs = ["library/cli.py"]

[modules.app]
files = ["app/*"]
entry_points = ["app/api.py"]
allowed_dependencies = ["library"]

[modules.library]
files = ["library/*"]
entry_points = ["library/api.py"]
allowed_dependencies = ["app"]

[modules.tests]
files = ["tests/*"]
entry_points = []
allowed_dependencies = []

[capabilities.launch]
owner = "library"
entry_points = ["library/api.py"]
"""
_GRAPH_FILES = {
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
_OWNERSHIP_CONFIG = _GRAPH_CONFIG.replace(
    'files = ["app/*"]', 'files = ["app/*", "library/private.py", "absent/*"]',
).replace('entry_points = ["app/api.py"]', 'entry_points = ["app/missing.py"]')
_SUITE_CHECKS = _SUITE_CONFIG + TEST_CHECK.replace(
    "[checks.tests.python]\n", "[checks.tests.python]\nskipped_pattern = 'skipped=([0-9]+)'\n",
) + """
[checks.crap]
adapter = "crap"
requires = "tests"
[checks.crap.python]

[checks.shape]
adapter = "shape"
scope = "changed"
base = "HEAD"
crap_check = "crap"
max_chain = 1
reasons.max_chain = "make the shortest chain a finding"

[checks.cost]
adapter = "test_cost"
max_test_cost_medians = 1.0
reasons.max_test_cost_medians = "make every slower test a finding"

[checks.test-only]
adapter = "test_only"

[checks.verification]
adapter = "verification"

[checks.module-graph]
adapter = "module_graph"
classes = ["python", "test"]

[checks.depth]
adapter = "module_depth"
threshold = 2
reasons.threshold = "make two used names over the bound"

[checks.lint]
adapter = "lint"

[modules.pkg]
files = ["pkg/*"]
entry_points = ["pkg/app.py", "pkg/island.py"]
allowed_dependencies = []

[modules.outside]
files = ["main.py", "tests/*"]
entry_points = []
allowed_dependencies = ["pkg"]
"""
_REPLAY_CONFIG = _SUITE_CONFIG + TEST_CHECK.replace(
    '["{python}", "-m", "unittest", "discover", "-s", "tests"]', SHARD_COMMAND,
) + """
[checks.fails-first]
adapter = "fails_first"
preserving_subjects = ["refactor ("]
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
    if value == 1: return 1
    if value == 2: return 2
    if value == 3: return 3
    if value == 4: return 4
    return forwarded(value) + head() + left([value]) + right([value])


def forwarded(value):
    return str(value)


def head():
    total = middle()
    return total + 1


def middle():
    total = tail()
    return total + 2


def tail():
    total = 3
    return total


def left(rows):
    total = 1
    for row in rows:
        total += row * 2
        if total > 10:
            total -= row + 3
    return total, rows, total + 1


def right(items):
    result = 2
    for item in items:
        result += item * 4
        if result > 20:
            result -= item + 5
    return result, items, result + 1


def forgotten():
    total = 1
    return total + 1


def remote(value):
    total = value + 1
    return total * 2


def reached_by_tests(value):
    return value


def skipped_lines(value):
    if value:  # pragma: no cover
        return 1  # noqa: E501
    return 2
"""
_SUITE_FILES = {
    "pkg/app.py": _SHAPED,
    "pkg/caller.py": "# ruff: noqa\nfrom pkg import app\n\nVALUE = [app.skipped_lines, app.remote(1)]\n",
    "pkg/island.py": "ALONE = 1\n",
    "main.py": "import pkg.app\nimport pkg.island\n\nprint(pkg.app.branchy(1), pkg.island.ALONE)\n",
    "ruff.toml": '[lint]\nignore = ["E501"]\n',
    "tests/unreached.py": "",
    "tests/test_app.py": PYTHON_TEST_HEADER + """
from pkg.app import reached_by_tests


class Sample(unittest.TestCase):
    def test_reached(self):
        self.assertEqual(reached_by_tests(1), 1)

    def test_slow(self):
        self.assertEqual(sum(range(3000000)) % 2, 0)

    @unittest.skip("never runs")
    def test_skipped(self):
        self.fail("skipped")
""",
}


class RuleCatalogTests(FixtureCase):
    """Run the gate over trees that together break every catalog rule."""

    def reported_rules(self, *args: str) -> dict[str, set[object]]:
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
                }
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
        self.add_file("loose.txt", "unclassified\n")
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
        self.write_config(BASE_CONFIG + '\n[hygiene]\nmax_bytes = 2000\nforbidden_paths = ["drop.md"]\n')
        self.add_file("big.md", "x" * 2001)
        (self.repo / "pipe.md").unlink()
        os.mkfifo(self.repo / "pipe.md")
        entries = files.Repository.entries
        with mock.patch.object(
            files.Repository, "entries",
            lambda repository: [*entries(repository), files._GitFile("vanished.md", None)],
        ):
            reported["hygiene"] |= self.reported_rules()["hygiene"]
        self.assert_every_rule(("hygiene",), reported)

    def test_mutation_names_every_rule(self) -> None:
        late = mutation_config(run_seconds=1).partition("[checks.mutation]")[2]
        self.write_config(mutation_config() + "\n[checks.late]" + late)
        self.commit_all("base")
        self.add_file("pkg/app.py", "def survivor():\n    return True\n")
        self.add_file("pkg/untested.py", "def untested():\n    return True\n")
        self.add_file("tests/test_app.py", PYTHON_TEST_HEADER + (
            "from pkg.app import survivor\n\n\nclass Sample(unittest.TestCase):\n"
            "    def test_survivor(self):\n"
            "        self.assertIsNot(survivor, None)\n"
        ))
        self.commit_all("change")
        self.assert_every_rule(("mutation",), self.reported_rules())

    def test_module_graph_names_every_rule(self) -> None:
        (self.repo / "a.py").unlink()
        for path, content in _GRAPH_FILES.items():
            self.add_file(path, content)
        self.write_config(_GRAPH_CONFIG)
        self.commit_all("tangled tree")
        reported = self.reported_rules("--only", "module-graph")
        self.write_config(_OWNERSHIP_CONFIG)
        self.add_file("orphan.py", "")
        reported["module_graph"] |= self.reported_rules("--only", "module-graph")["module_graph"]
        self.assert_every_rule(("module_graph",), reported)

    def test_suite_checks_name_every_rule(self) -> None:
        self.write_config(_SUITE_CHECKS)
        (self.repo / "a.py").unlink()
        self.add_file("pkg/app.py", "")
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
        reported = self.reported_rules()
        reported["module_depth"] |= self.reported_rules(
            "--only", "depth", "--diff-base", base,
        )["module_depth"]
        self.add_file("tests/test_app.py", PYTHON_TEST_HEADER + (
            "import os\n"
            "\nclass Sample(unittest.TestCase):\n    def test_failure(self):\n        self.fail('broken')\n\n"
            "    def test_unasserted(self):\n        pass\n\n"
            "    def test_leak(self):\n        os.environ['LEAKED_FIXTURE'] = '1'\n"
            "        self.assertTrue(True)\n"
        ))
        reported["tests"] |= self.reported_rules("--only", "tests")["tests"]
        self.assert_every_rule(_SUITE_ADAPTERS, reported)

    def test_fails_first_names_every_rule(self) -> None:
        self.write_config(_REPLAY_CONFIG)
        self.add_file("a.py", "answer = 1\n")
        self.add_file("tests/test_feature.py", _REPLAYED_TEST.format(setup="a.answer"))
        self.commit_all("base")
        self.add_file("a.py", "answer = 1\nadded = 2\n")
        strict = _REPLAYED_TEST.format(setup="int(a.answer)")
        for name in ("passing", "exempt"):
            strict += _REPLAYED_CASE.format(name=name, value="a.answer", answer=1)
        self.add_file("tests/test_feature.py", strict)
        self.commit_all("fix (cover the answer)\n\nCharacterization-Test: test_feature.Feature.test_exempt")
        reported = self.reported_rules("--only", "fails-first", "--diff-base", "HEAD^")
        self.add_file("a.py", "answer = 2\nadded = 2\ndef moved():\n    return 2\n")
        preserving = strict + _REPLAYED_CASE.format(name="changed", value="a.answer", answer=2)
        preserving += _REPLAYED_CASE.format(name="missing", value="a.moved()", answer=2)
        self.add_file("tests/test_feature.py", preserving)
        self.commit_all("refactor (move the answer)")
        replayed = self.reported_rules("--only", "fails-first", "--diff-base", "HEAD^")
        reported["fails_first"] |= replayed["fails_first"]
        self.assert_every_rule(("fails_first",), reported)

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
        self.write_config(_UNCHECKED_CONFIG + '\n[checks.stub]\nadapter = "stub"\ncount = 0\n')
        with mock.patch.dict(ADAPTERS, {stub.name: stub}):
            result, document = self.run_json()
        self.assertEqual(document["decision"], "error", result.stderr)
        self.assertIn("stub: finding 'a.py' names rule 'stub/unknown'", result.stderr)

    def test_a_clean_run_lists_the_rules_that_did_not_run(self) -> None:
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.write_config(_UNCHECKED_CONFIG + '\n[checks.lint]\nadapter = "lint"\n')
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(document["decision"], "accepted", output(result))
        rules = document.get("rules", {})
        assert isinstance(rules, dict)
        ran, not_run = set(rules.get("ran", ())), set(rules.get("not_run", ()))
        self.assertLessEqual({"mutation/SURVIVED", "mutation/NO-TEST", "mutation/OVER-BUDGET"}, not_run)
        self.assertLessEqual({"lint/shellcheck", "lint/byte-compile", "lint/checkdoc"}, not_run)
        self.assertLessEqual({"lint/ruff", "inventory/unused-rule", "hygiene/oversized-file"}, ran)
        self.assertEqual(
            ran | not_run, {f"{adapter}/{rule.id}" for adapter, rules in CATALOG.items() for rule in rules},
        )
        self.assertFalse(ran & not_run)
