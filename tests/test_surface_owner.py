"""Exercise the external surface check through the gate."""
from __future__ import annotations

import unittest

from support import BASE_CONFIG, FixtureCase, baseline_text, output, report_array, report_rows

__all__ = ()


_PYTHON = {
    "command": 'import subprocess\nsubprocess.run(["shared", "--flag"])\n',
    "state path": 'from pathlib import Path\npath = Path(root) / "cache" / "shared"\npath.read_text()\n',
    "data format": 'record = {"schema": "shared"}\n',
}
_ELISP = {
    "command": '(call-process "shared" nil nil nil "--flag")\n',
    "state path": '(insert-file-contents (expand-file-name "shared" root))\n',
    "data format": '(setq record \'((version . "shared")))\n',
}
_POLICY = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "surface-owner"]') + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Selected Emacs Lisp source"

[[rule]]
pattern = "*.sh"
class = "python"
reason = "Selected shell source"

[checks.surface-owner]
adapter = "surface_owner"
tier = 1
enforcement = "enforced"
"""


class SurfaceOwnerTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file("empty.el", "\n")
        self.add_file("example.sh", "#!/bin/sh\nprintf '%s\\n' shared\n")

    def _check_surfaces(self, expected: int) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner")
        self.assertEqual(result.returncode, expected, output(result))
        return self.check_by_id(report, "surface-owner")

    def _duplicate(self, suffix: str, forms: dict[str, str]) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"first.{suffix}", source)
                self.add_file(f"second.{suffix}", "\n" + source)
                check = self._check_surfaces(1)
                finding, = report_rows(check, "findings")
                line = next(
                    number for number, text in enumerate(source.splitlines(), 1) if '"shared"' in text
                )
                self.assertIn(role, str(finding["subject"]))
                self.assertIn("shared", str(finding["subject"]))
                self.assertEqual(report_rows(finding, "locations"), [
                    {"path": f"first.{suffix}", "start_line": line, "end_line": line},
                    {"path": f"second.{suffix}", "start_line": line + 1, "end_line": line + 1},
                ])

    def _single(self, suffix: str, forms: dict[str, str]) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"owner.{suffix}", source + source)
                self.assertEqual(report_rows(self._check_surfaces(0), "findings"), [])

    def _test_file(self, suffix: str, forms: dict[str, str], test_path: str) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"owner.{suffix}", source)
                self.add_file(test_path, source)
                self.assertEqual(report_rows(self._check_surfaces(0), "findings"), [])

    def _message(self, suffix: str, forms: dict[str, str], message: str) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"owner.{suffix}", source)
                self.add_file(f"message.{suffix}", message)
                self.assertEqual(report_rows(self._check_surfaces(0), "findings"), [])

    def test_python_duplicate(self) -> None:
        self._duplicate("py", _PYTHON)

    def test_python_single_module(self) -> None:
        self._single("py", _PYTHON)

    def test_python_test_file(self) -> None:
        self._test_file("py", _PYTHON, "test_example.py")

    def test_python_message(self) -> None:
        self._message("py", _PYTHON, 'print("shared")\n')

    def test_elisp_duplicate(self) -> None:
        self._duplicate("el", _ELISP)

    def test_elisp_single_module(self) -> None:
        self._single("el", _ELISP)

    def test_elisp_test_file(self) -> None:
        self._test_file("el", _ELISP, "example-tests.el")

    def test_elisp_message(self) -> None:
        self._message("el", _ELISP, '(message "shared")\n')

    def test_shared_surface_includes_all_locations_across_languages(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "first.py",
            'from subprocess import run as launch\nfrom os import execv\n'
            'launch(args=["shared"])\nexecv("/launcher", ["shared"])\nopen("shared")\n',
        )
        self.add_file("second.el", "(make-process :name \"worker\" :command '(\n  \"shared\"))\n")
        check = self._check_surfaces(1)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["subject"], "command 'shared'")
        self.assertEqual(finding["location"], "first.py:3, first.py:4, second.el:2")
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertEqual(report_array(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "surfaces", "paths": ["example.sh"]},
        ])

    def test_python_reads_definition_headers_and_respects_parameter_shadowing(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "first.py",
            'from pathlib import Path\n'
            'from os import open as open_file\n'
            'from subprocess import run\n'
            'class Reader:\n'
            '    async def read(self, /, first=Path("parent", "shared").read_text(), *run, **Path):\n'
            '        run(["ignored"])\n'
            '        Path("ignored").read_text()\n'
            'open_file(path="shared", flags=0)\n'
            'run(*dynamic_arguments)\n',
        )
        self.add_file(
            "second.py",
            'from os import open as open_file\n'
            'open("shared")\n'
            'open("ignored")\n'
            'open_file("ignored", 0)\n'
            'from subprocess import run\n'
            'run(["ignored"])\n',
        )
        finding, = report_rows(self._check_surfaces(1), "findings")
        self.assertEqual(finding["subject"], "state path 'shared'")
        self.assertEqual(finding["location"], "first.py:5, first.py:8, second.py:2")

    def test_baseline_accepts_existing_owners_and_blocks_another_module(self) -> None:
        self.write_config(_POLICY + 'baseline = "surface-baseline.toml"\n')
        self.add_file("surface-baseline.toml", baseline_text([
            {"subject": "command 'shared'", "bound": 1, "reason": "An existing shared command"},
        ], check="surface-owner", metric_version="surface-owner/1"))
        for name in ("first.py", "second.py"):
            self.add_file(name, _PYTHON["command"])
        accepted, = report_rows(self._check_surfaces(0), "findings")
        self.assertTrue(accepted["covered_by_baseline"])
        self.add_file("third.el", _ELISP["command"])
        blocked, = report_rows(self._check_surfaces(1), "findings")
        self.assertEqual(blocked["value"], 2)
        self.assertTrue(blocked["blocking"])


if __name__ == "__main__":
    unittest.main()
