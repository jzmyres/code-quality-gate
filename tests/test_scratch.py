"""Exercise scratch ownership through the gate's command line."""
from __future__ import annotations

import ast
import errno
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import time
import unittest
from pathlib import Path
from typing import override

from support import (
    GATE, PARTIAL_EXIT, FixtureCase, caller_environment, output, report_rows, wait_until, written,
)

__all__ = ()


class ScratchTests(FixtureCase):
    """Check where a gate leaves scratch after each kind of exit."""

    @override
    def setUp(self) -> None:
        super().setUp()
        self.scratch = self.base / "caller-tmp"
        self.scratch.mkdir()
        self.scratch_env = {"TMPDIR": str(self.scratch)}

    def configure_command(self, body: str) -> None:
        """Commit a fixture whose unit suite runs BODY as its test action."""
        (self.repo / "a.py").unlink(missing_ok=True)
        indented = "\n".join(f"        {line}" for line in body.strip("\n").splitlines())
        self.add_file(
            "tests/test_smoke.py",
            "import os\nimport pathlib\nimport shutil\nimport tempfile\nimport time\n"
            "import unittest\n\nclass Smoke(unittest.TestCase):\n"
            "    def test_action(self):\n" + indented + "\n        self.assertTrue(True)\n",
        )
        self.write_config(
            "schema = 2\n\n[checks.smoke]\nadapter = \"tests\"\n"
            "[checks.smoke.python]\n"
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "test_smoke.py"]\n'
        )
        self.commit_all()

    def test_passing_and_failing_runs_remove_scratch(self) -> None:
        """Clear child scratch after a clean pass, a leftover pass, and a failed run."""
        for code, clean in ((0, True), (0, False), (3, False)):
            with self.subTest(code=code, clean=clean):
                cleanup = "shutil.rmtree(path)" if clean else "pass"
                crash = "os._exit(3)" if code else ""
                self.configure_command(
                    "path = tempfile.mkdtemp()\n"
                    f"{cleanup}\n"
                    f"{crash or 'pass'}\n"
                )
                result = self.run_qg_process(
                    "check", "--only", "smoke", "--json", env=self.scratch_env,
                )
                self.assertEqual(result.returncode, PARTIAL_EXIT if clean else 1, output(result))
                self.assertEqual(list(self.scratch.iterdir()), [])
                check = self.check_by_id(self.parse_json(result), "smoke")
                rules = [row["rule"] for row in report_rows(check, "findings")]
                if code == 0 and not clean:
                    self.assertIn("tests/leak", rules)
                    self.assertIn("left in the suite's TMPDIR", result.stderr)
                else:
                    self.assertNotIn("tests/leak", rules)

    def test_sigterm_removes_scratch(self) -> None:
        """Wait for child scratch before terminating the parent gate."""
        ready = self.base / "child-ready"
        self.configure_command(
            "tempfile.mkdtemp()\n"
            f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(30)\n"
        )
        fixture_runner = self.fixture_runner()
        source = fixture_runner.read_text(encoding="utf-8")
        setup = (
            "import os, signal\n"
            "killpg = os.killpg\n"
            "def signal_group(pid, sig):\n"
            "    killpg(pid, sig)\n"
            "    if sig == signal.SIGKILL:\n"
            "        raise PermissionError('injected signal diagnostic')\n"
            "os.killpg = signal_group\n"
        )
        fixture_runner.write_text(setup + source, encoding="utf-8")
        command = [*self.python_prefix(), str(fixture_runner),
                   *self.gate_arguments(("check", "--only", "smoke"), None, include_repo=True)]
        with subprocess.Popen(command, cwd=self.repo, env=self.env(self.scratch_env),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as gate:
            try:
                wait_until(lambda: written(ready) or gate.poll() is not None)
                self.assertTrue(ready.is_file())
                active_entries = list(self.scratch.iterdir())
                gate.terminate()
                _, stderr = gate.communicate()
                self.assertIn(gate.returncode, (-signal.SIGTERM, 128 + signal.SIGTERM))
                self.assertIn(b"injected signal diagnostic", stderr)
                self.assertEqual(list(self.scratch.iterdir()), [])
                root, = active_entries
                self.assertTrue(root.name.startswith("qg-run-"))
            finally:
                if gate.poll() is None:
                    gate.kill()
                if ready.is_file():
                    try:
                        os.kill(int(ready.read_text()), signal.SIGKILL)
                    except ProcessLookupError as error:
                        self.assertEqual(error.errno, errno.ESRCH)

    def test_next_run_collects_only_unheld_stale_roots(self) -> None:
        """Keep fresh and locked roots and collect old roots with no lock."""
        stale, fresh, held = (self.scratch / f"qg-run-{name}" for name in ("stale", "fresh", "held"))
        for directory in (stale, fresh, held):
            directory.mkdir()
        (stale / "payload").write_bytes(b"x" * 4096)
        old = time.time() - 7 * 3600
        for directory in (stale, held):
            os.utime(directory, (old, old))
        self.configure_command("pass")
        fd = os.open(held, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with (stale / "payload").open("rb") as payload:
                result = self.run_qg_process("check", "--only", "smoke", env=self.scratch_env)
                self.assertEqual(payload.read(), b"x" * 4096)
        finally:
            os.close(fd)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(set(self.scratch.iterdir()), {fresh, held})
        self.assertIn("removed 1 stale scratch root", result.stderr)
        self.assertRegex(result.stderr, r"\b[1-9][0-9]* bytes\b")

    def test_keyboard_interrupt_restores_temporary_directory(self) -> None:
        """Remove Python scratch and restore its settings when the run is interrupted."""
        import tempfile
        from unittest import mock

        from quality_gate.runner import Scratch

        with caller_environment(self.env(self.scratch_env)), mock.patch.object(os, "putenv") as putenv:
            previous = tempfile.tempdir
            with self.assertRaises(KeyboardInterrupt), Scratch.run():
                root = Path(tempfile.gettempdir())
                self.assertEqual(root.parent, self.scratch)
                self.assertEqual(Path(tempfile.gettempdir()), root)
                self.assertEqual(Scratch.test_directory().parent, root)
                raise KeyboardInterrupt
            self.assertEqual(list(self.scratch.iterdir()), [])
            self.assertFalse(putenv.called)
            self.assertEqual(tempfile.tempdir, previous)

    def test_emacs_native_compilation_writes_inside_run_root(self) -> None:
        """Check scratch setup without native support and verify native output when enabled."""
        from quality_gate.runner import Scratch

        emacs = shutil.which("emacs")
        assert emacs is not None, "the gate requires Emacs"
        command = Scratch.emacs_command(
            (emacs, "-Q", "--batch", "--eval", "(princ qg-native-enabled)"), self.scratch,
        )
        simulate_non_native = (
            "(progn (defvar qg-native-enabled (featurep 'native-compile)) "
            "(setq features (delq 'native-compile features)) "
            "(makunbound 'native-comp-eln-load-path))"
        )
        result = subprocess.run(
            (*command[:3], "--eval", simulate_non_native, *command[3:]),
            cwd=self.scratch, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn(result.stdout, ("t", "nil"))
        if result.stdout == "t":
            self.assert_native_compilation_writes_inside_run_root(emacs)

    def assert_native_compilation_writes_inside_run_root(self, emacs: str) -> None:
        """Compile a real source file and verify its output path."""
        source = self.base / "native-fixture.el"
        source.write_text(";; -*- lexical-binding: t; -*-\n(defun qg-native-fixture () 42)\n")
        evidence = self.base / "native-path"
        (self.repo / "a.py").unlink()
        self.add_file(
            "tests/smoke.el",
            "(require 'comp)\n"
            "(ert-deftest compile-fixture ()\n"
            f"  (let ((eln (native-compile {json.dumps(str(source))})))\n"
            "    (should (file-exists-p eln))\n"
            f"    (with-temp-file {json.dumps(str(evidence))} (insert eln))))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.write_config(
            'schema = 2\n[checks.smoke]\nadapter = "tests"\n'
            '[checks.smoke.lisp]\nsuite = "tests/smoke.el"\n'
        )
        self.commit_all()
        result = self.run_qg_process("check", "--only", "smoke", env=self.scratch_env)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        path = Path(evidence.read_text())
        self.assertTrue(path.is_relative_to(self.scratch), str(path))
        self.assertTrue(path.relative_to(self.scratch).parts[0].startswith("qg-run-"))
        self.assertEqual(path.suffix, ".eln")
        self.assertEqual(list(self.scratch.iterdir()), [])


_TEMPFILE_CONSTRUCTORS = {
    "TemporaryDirectory", "TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile",
    "mkdtemp", "mkstemp", "mktemp",
}
_TMP_PATH = re.compile(r"(?<![\w./-])/tmp(?=/|[^\w.-]|$)")
_LISP_TEMP_CONSTRUCTOR = re.compile(r"(?:\(\s*|')make-(?:nearby-)?temp-file\b")
_SHELL_TEMP_CONSTRUCTOR = re.compile(r"\bmktemp\b")
_PYTHON_OWNER = GATE / "quality_gate" / "runner.py"


def _python_violations(path: Path, source: str) -> list[str]:
    tree = ast.parse(source, filename=str(path))
    direct = set(_TEMPFILE_CONSTRUCTORS)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "tempfile":
            direct.update(alias.asname or alias.name for alias in node.names
                          if alias.name in _TEMPFILE_CONSTRUCTORS)
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and _TMP_PATH.search(node.value):
            violations.append(f"{node.lineno}: literal temporary path")
        if not isinstance(node, ast.Call) or path == _PYTHON_OWNER:
            continue
        match node.func:
            case ast.Name(id=name) | ast.Attribute(attr=name):
                if name in direct:
                    violations.append(f"{node.lineno}: {name} outside the scratch owner")
    return violations


class ScratchSourceTests(unittest.TestCase):
    """Guard the production scratch boundary."""

    def test_sources_use_the_scratch_owner_and_no_literal_tmp_paths(self) -> None:
        """Require all scratch placement to pass through the owner."""
        violations: list[str] = []
        for path in sorted((GATE / "quality_gate").rglob("*")):
            if path.suffix not in {".py", ".el", ".sh"} or not path.is_file():
                continue
            source = path.read_text(encoding="utf-8")
            if path.suffix == ".py":
                findings = _python_violations(path, source)
            else:
                constructor = _SHELL_TEMP_CONSTRUCTOR if path.suffix == ".sh" else _LISP_TEMP_CONSTRUCTOR
                patterns = (_TMP_PATH,) if path.name == "qg-elisp-child.el" else (_TMP_PATH, constructor)
                findings = []
                for pattern in patterns:
                    for match in pattern.finditer(source):
                        line = source.count("\n", 0, match.start()) + 1
                        findings.append(f"{line}: temporary path or constructor")
            violations.extend(f"{path.relative_to(GATE)}:{finding}" for finding in findings)
        self.assertEqual(violations, [])
