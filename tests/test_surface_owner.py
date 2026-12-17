"""Exercise the external surface check through the gate."""
from __future__ import annotations

import unittest

from support import BASE_CONFIG, FixtureCase, output, report_array, report_rows

from quality_gate import python_lang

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
_RECEIVERS = {
    ("python", "request"): (
        "receiver.py",
        "#!/usr/bin/python3\nimport sys\nrole = sys.stdin.readline().rstrip('\\n')\n"
        'request = {"model": "fixed-model", "role": role}\nprint(request)\n',
    ),
    ("python", "dispatch"): (
        "receiver.py",
        "#!/usr/bin/python3\nimport sys\nrole = sys.stdin.readline().rstrip('\\n')\n"
        'if role == "build":\n    print("build-operation")\nelse:\n    print("review-operation")\n',
    ),
    ("elisp", "request"): (
        "receiver.el",
        "#!/usr/bin/emacs --script\n"
        "(let ((role (read-string \"\")))\n"
        "  (prin1 (list (cons 'model \"fixed-model\") (cons 'role role))))\n",
    ),
    ("elisp", "dispatch"): (
        "receiver.el",
        "#!/usr/bin/emacs --script\n"
        "(let ((role (read-string \"\")))\n"
        "  (if (equal role \"build\") (princ \"build-operation\") (princ \"review-operation\")))\n",
    ),
}
_MODE_RECEIVER = (
    "#!/usr/bin/python3\nimport sys\nmode = sys.argv[2].removeprefix('--mode=')\n"
    'request = {"model": "fixed-model", "role": mode}\nprint(request)\n'
)
_JAILED_MODEL = (
    "bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind", ".", "/workspace",
    "--chdir", "/workspace", "--", "/usr/bin/model",
)
_POLICY = BASE_CONFIG + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Selected Emacs Lisp source"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell source the check has no reader for"

[classes.shell]
code = true
description = "Shell source"

[checks.surface-owner]
adapter = "surface_owner"
classes = ["python"]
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

    def _subjects(self, check: dict[str, object]) -> list[object]:
        return [row["subject"] for row in report_rows(check, "findings")]

    def _by_subject(self, check: dict[str, object], subject: str) -> dict[str, object]:
        finding, = [
            row for row in report_rows(check, "findings") if row["subject"] == subject
        ]
        return finding

    def _duplicate(self, suffix: str, forms: dict[str, str]) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"first.{suffix}", source)
                self.add_file(f"second.{suffix}", "\n" + source)
                check = self._check_surfaces(1)
                ownership = f"{role} 'shared'"
                duplicate = "duplicate launch ('shared', '--flag')"
                expected = [ownership, duplicate] if role == "command" else [ownership]
                self.assertEqual(self._subjects(check), expected)
                finding = self._by_subject(check, ownership)
                line = next(
                    number for number, text in enumerate(source.splitlines(), 1) if '"shared"' in text
                )
                locations = [
                    {"path": f"first.{suffix}", "start_line": line, "end_line": line},
                    {"path": f"second.{suffix}", "start_line": line + 1, "end_line": line + 1},
                ]
                self.assertEqual(report_rows(finding, "locations"), locations)
                if role == "command":
                    launched = self._by_subject(check, duplicate)
                    self.assertEqual(report_rows(launched, "locations"), locations)
                    self.assertIn("use one launcher for 'shared'", str(launched["location"]))

    def _single(self, suffix: str, forms: dict[str, str]) -> None:
        self.write_config(_POLICY)
        for role, source in forms.items():
            with self.subTest(role=role):
                self.add_file(f"owner.{suffix}", source + source)
                if role != "command":
                    self.assertEqual(report_rows(self._check_surfaces(0), "findings"), [])
                    continue
                duplicate = "duplicate launch ('shared', '--flag')"
                check = self._check_surfaces(1)
                self.assertEqual(self._subjects(check), [duplicate])
                line = next(
                    number for number, text in enumerate(source.splitlines(), 1) if '"shared"' in text
                )
                second = line + len(source.splitlines())
                finding = self._by_subject(check, duplicate)
                self.assertEqual(report_rows(finding, "locations"), [
                    {"path": f"owner.{suffix}", "start_line": line, "end_line": line},
                    {"path": f"owner.{suffix}", "start_line": second, "end_line": second},
                ])

    def _test_file(self, suffix: str, forms: dict[str, str], test_path: str) -> None:
        policy = _POLICY.replace(
            'pattern = "*.py"', 'pattern = "[!t]*.py"', 1,
        ).replace(
            'pattern = "*.el"', 'pattern = "[!t]*.el"', 1,
        ).replace(
            "[classes.doc]",
            '[classes.suite]\ncode = true\ntest = true\ndescription = "Suite fixture"\n\n[classes.doc]', 1,
        ) + f'\n[[rule]]\npattern = "tests/*.{suffix}"\nclass = "suite"\nreason = "Suite fixture"\n'
        self.write_config(policy)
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
        self._test_file("py", _PYTHON, "tests/test_example.py")

    def test_python_message(self) -> None:
        self._message("py", _PYTHON, 'print("shared")\n')

    def test_elisp_duplicate(self) -> None:
        self._duplicate("el", _ELISP)

    def test_elisp_single_module(self) -> None:
        self._single("el", _ELISP)

    def test_elisp_test_file(self) -> None:
        self._test_file("el", _ELISP, "tests/example-tests.el")

    def test_elisp_message(self) -> None:
        self._message("el", _ELISP, '(message "shared")\n')

    def test_shared_surface_includes_all_locations_across_languages(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "first.py",
            'from subprocess import run as launch\nfrom os import execv\n'
            'launch(args=["shared"])\nexecv("shared", ["shared"])\nopen("shared")\n',
        )
        self.add_file("second.el", "(make-process :name \"worker\" :command '(\n  \"shared\"))\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        duplicate = "duplicate launch ('shared',)"
        self.assertEqual(self._subjects(check), ["command 'shared'", duplicate])
        finding = self._by_subject(check, "command 'shared'")
        self.assertEqual(finding["location"], "first.py:3, first.py:4, second.el:2")
        launched = self._by_subject(check, duplicate)
        self.assertEqual(report_rows(launched, "locations"), [
            {"path": "first.py", "start_line": 3, "end_line": 3},
            {"path": "first.py", "start_line": 4, "end_line": 4},
            {"path": "second.el", "start_line": 2, "end_line": 2},
        ])
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertIn("ledger", report)
        self.assertIn({
            "check": "surface-owner", "rule": "surface_owner", "language": "bash", "status": "excluded",
            "reason": "the policy of checks.surface-owner leaves out class shell", "paths": ["example.sh"],
        }, report_rows(report, "ledger"))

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

    def _python_run(self, program: str, text: str | None, indent: str = "") -> str:
        suffix = f', input="{text}\\n", text=True' if text is not None else ""
        return f'{indent}subprocess.run(["{program}"]{suffix})\n'

    def _elisp_body(self, name: str, program: str, text: str | None) -> str:
        if text is None:
            return f'(call-process "{program}" nil nil nil)'
        return (
            f'(let ((process (start-process "{name}" nil "{program}")))'
            f' (process-send-string process "{text}\\n"))'
        )

    def _matrix_row(
        self, setting: str, program: str, build_text: str | None, review_text: str | None,
        kind: str,
    ) -> tuple[str, dict[str, str], list[str], list[dict[str, object]]]:
        files: dict[str, str] = {}
        if setting == "python":
            files["roles.py"] = (
                "import subprocess\ndef build():\n"
                + self._python_run(program, build_text, "    ")
                + "def review():\n"
                + self._python_run(program, review_text, "    ")
            )
            sites = [("roles.py", 3), ("roles.py", 5)]
        elif setting == "elisp":
            files["roles.el"] = (
                f"(defun build () {self._elisp_body('build', program, build_text)})\n"
                f"(defun review () {self._elisp_body('review', program, review_text)})\n"
            )
            sites = [("roles.el", 1), ("roles.el", 2)]
        else:
            files["builder.py"] = "import subprocess\n" + self._python_run(program, build_text)
            files["reviewer.el"] = self._elisp_body("review", program, review_text) + "\n"
            sites = [("builder.py", 2), ("reviewer.el", 1)]
        if kind != "absent":
            language = "elisp" if setting == "elisp" else "python"
            receiver_path, receiver_source = _RECEIVERS[(language, kind)]
            files[receiver_path] = receiver_source
        duplicate = f"duplicate launch ('{program}',)"
        expected = [duplicate] if setting != "cross" else [f"command '{program}'", duplicate]
        locations = [
            {"path": path, "start_line": line, "end_line": line} for path, line in sites
        ]
        return f"{setting}:{kind}:{build_text}", files, expected, locations

    def test_duplicate_launch_matrix(self) -> None:
        self.write_config(_POLICY)
        rows = []
        for setting in ("python", "elisp", "cross"):
            rows.append(self._matrix_row(setting, "model", None, None, "absent"))
            language = "elisp" if setting == "elisp" else "python"
            receiver_program = "./receiver.el" if language == "elisp" else "./receiver.py"
            for kind in ("absent", "request", "dispatch"):
                rows.append(self._matrix_row(setting, receiver_program, "build", "review", kind))
        launcher = (
            "import json\nimport subprocess\n"
            "def launch(role, model, workspace_mode):\n"
            '    request = json.dumps({"role": role, "model": model})\n'
            f'    subprocess.run({_JAILED_MODEL!r}, input=request, '
            'cwd="workspaces/" + workspace_mode, text=True)\n'
        )
        callers = {
            "builder.py": 'from launcher import launch\nlaunch("builder", "build-model", "build")\n',
            "reviewer.py": 'from launcher import launch\nlaunch("reviewer", "review-model", "review")\n',
        }
        rows += [
            (
                "fail:independent jailed model launches",
                {
                    "roles.py": "import subprocess\n"
                    'def build():\n'
                    f'    subprocess.run({_JAILED_MODEL!r}, '
                    'input=\'{"role":"builder","model":"build-model"}\', '
                    'cwd="workspaces/build", text=True)\n'
                    'def review():\n'
                    f'    subprocess.run({_JAILED_MODEL!r}, '
                    'input=\'{"role":"reviewer","model":"review-model"}\', '
                    'cwd="workspaces/review", text=True)\n',
                },
                [f"duplicate launch {_JAILED_MODEL!r}"],
                [
                    {"path": "roles.py", "start_line": 3, "end_line": 3},
                    {"path": "roles.py", "start_line": 5, "end_line": 5},
                ],
            ),
            (
                "pass:git pair",
                {
                    "tools.py": "import subprocess\n"
                    'subprocess.run(["git", "status"])\nsubprocess.run(["git", "diff"])\n',
                },
                [],
                [],
            ),
            (
                "fail:git pair with two owners",
                {
                    "status.py": 'import subprocess\nsubprocess.run(["git", "status"])\n',
                    "diff.el": '(call-process "git" nil nil nil "diff")\n',
                },
                ["command 'git'"],
                [
                    {"path": "diff.el", "start_line": 1, "end_line": 1},
                    {"path": "status.py", "start_line": 2, "end_line": 2},
                ],
            ),
            (
                "pass:mode pair without receiver",
                {
                    "modes.py": "import subprocess\n"
                    'subprocess.run(["tool", "run", "--mode=build"])\n'
                    'subprocess.run(["tool", "run", "--mode=review"])\n',
                },
                [],
                [],
            ),
            (
                "pass:mode pair with receiver",
                {
                    "modes.py": "import subprocess\n"
                    'subprocess.run(["./receiver.py", "run", "--mode=build"])\n'
                    'subprocess.run(["./receiver.py", "run", "--mode=review"])\n',
                    "receiver.py": _MODE_RECEIVER,
                },
                [],
                [],
            ),
            (
                "pass:bare make-process string",
                {
                    "solo.el": '(make-process :name "worker" :command "solo")\n',
                    "solo.py": 'import subprocess\nsubprocess.run(["solo"])\n',
                },
                [],
                [],
            ),
            (
                "pass:one launcher",
                {"launcher.py": launcher, **callers},
                [],
                [],
            ),
            (
                "pass:many callers",
                {
                    "launcher.py": launcher,
                    **callers,
                    "first.py": 'from launcher import launch\nlaunch("builder", "first-model", "build")\n',
                    "second.py": 'from launcher import launch\n'
                    'launch("reviewer", "second-model", "review")\n',
                },
                [],
                [],
            ),
            (
                "pass:elisp one launcher",
                {
                    "launcher.el": "(defun launcher-run (request)\n"
                    "  (let ((process (start-process \"model\" nil \"model\")))\n"
                    "    (process-send-string process request)))\n",
                    "roles.el": "(defun build () (launcher-run \"build-request\"))\n"
                    "(defun review () (launcher-run \"review-request\"))\n",
                },
                [],
                [],
            ),
        ]
        placed: list[str] = []
        for name, files, expected, locations in rows:
            with self.subTest(case=name):
                for path in placed:
                    (self.repo / path).unlink(missing_ok=True)
                placed = []
                for path, source in files.items():
                    file = self.add_file(path, source)
                    if source.startswith("#!"):
                        file.chmod(0o755)
                    placed.append(path)
                check = self._check_surfaces(1 if expected else 0)
                self.assertEqual(self._subjects(check), expected)
                if expected:
                    finding = self._by_subject(check, expected[-1])
                    self.assertEqual(report_rows(finding, "locations"), locations)
                    if expected[-1].startswith("duplicate launch"):
                        self.assertIn("use one launcher", str(finding["location"]))

    def test_literal_elisp_list_launches_on_the_same_line(self) -> None:
        self.write_config(_POLICY)
        self.add_file("launcher.el", (
            '(make-process :name "worker" :command (list "model" "run")) '
            '(call-process "model" nil nil nil "run")\n'
        ))
        check = self._check_surfaces(1)
        duplicate = "duplicate launch ('model', 'run')"
        self.assertEqual(self._subjects(check), [duplicate])
        finding = self._by_subject(check, duplicate)
        self.assertEqual(report_rows(finding, "locations"), [
            {"path": "launcher.el", "start_line": 1, "end_line": 1},
            {"path": "launcher.el", "start_line": 1, "end_line": 1},
        ])

    def test_python_launch_spellings(self) -> None:
        self.write_config(_POLICY)
        accepted = []
        for primitive in ("Popen", "run", "call", "check_call", "check_output"):
            accepted.append((
                f"subprocess.{primitive} positional",
                f'import subprocess\nsubprocess.{primitive}(["shared", "--flag"])\n',
            ))
            accepted.append((
                f"subprocess.{primitive} keyword",
                f'import subprocess\nsubprocess.{primitive}(args=["shared", "--flag"])\n',
            ))
        accepted += [
            (
                "subprocess.run default executable",
                'import subprocess\nsubprocess.run(["shared", "--flag"], executable=None)\n',
            ),
            ("os.execv positional", 'import os\nos.execv("shared", ["shared", "--flag"])\n'),
            ("os.execve positional", 'import os\nos.execve("shared", ["shared", "--flag"], {})\n'),
            ("os.execve argv", 'import os\nos.execve("shared", argv=["shared", "--flag"], env={})\n'),
            ("os.execvp positional", 'import os\nos.execvp("shared", ["shared", "--flag"])\n'),
            ("os.execvp args", 'import os\nos.execvp("shared", args=["shared", "--flag"])\n'),
            ("os.execvpe positional", 'import os\nos.execvpe("shared", ["shared", "--flag"], {})\n'),
            ("os.execvpe args", 'import os\nos.execvpe("shared", args=["shared", "--flag"], env={})\n'),
        ]
        rejected = [
            ("os.execv argv", 'import os\nos.execv("/launcher", argv=["shared", "--flag"])\n'),
            ("os.execv args", 'import os\nos.execv("/launcher", args=["shared", "--flag"])\n'),
            ("os.execve args", 'import os\nos.execve("/launcher", args=["shared", "--flag"], env={})\n'),
            ("os.execvp argv", 'import os\nos.execvp("shared", argv=["shared", "--flag"])\n'),
            ("os.execvpe argv", 'import os\nos.execvpe("shared", argv=["shared", "--flag"], env={})\n'),
            (
                "os.execv keyword path",
                'import os\nos.execv("shared", ["shared", "--flag"], path="shared")\n',
            ),
            ("os.execve missing path", 'import os\nos.execve(argv=["shared", "--flag"], env={})\n'),
            ("os.execve missing env", 'import os\nos.execve("shared", argv=["shared", "--flag"])\n'),
        ]
        lines = ["import os", "import subprocess"]
        expected = {}
        for index, (name, source) in enumerate(accepted + rejected):
            program = f"model-{name.replace(' ', '-')}"
            lines.append(source.splitlines()[-1].replace('"shared"', f'"{program}"'))
            if index < len(accepted):
                for subject in (f"command {program!r}", f"duplicate launch {(program, '--flag')!r}"):
                    line = len(lines)
                    expected[subject] = [
                        {"path": "first.py", "start_line": line, "end_line": line},
                        {"path": "second.py", "start_line": line + 1, "end_line": line + 1},
                    ]
        source = "\n".join(lines) + "\n"
        self.add_file("first.py", source)
        self.add_file("second.py", "\n" + source)
        check = self._check_surfaces(1)
        self.assertEqual(self._subjects(check), sorted(expected))
        for subject, locations in expected.items():
            finding = self._by_subject(check, subject)
            self.assertEqual(report_rows(finding, "locations"), locations)


    def _shell_policy(self) -> str:
        return _POLICY.replace('classes = ["python"]', 'classes = ["python", "shell"]')

    def test_shell_launches_are_commands_except_language_utilities(self) -> None:
        self.write_config(self._shell_policy())
        shared = (
            "#!/bin/bash\n"
            "shared_helper() { :; }\n"
            "claude \"$@\"\n"
            "printf '%s\\n' shared\n"
            "cat shared\n"
            "shared_helper\n"
        )
        self.add_file("first.sh", shared)
        self.add_file("second.sh", "#!/bin/bash\nclaude \"$@\"\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        finding = self._by_subject(check, "command 'claude'")
        self.assertEqual(report_rows(finding, "locations"), [
            {"path": "first.sh", "start_line": 3, "end_line": 3},
            {"path": "second.sh", "start_line": 2, "end_line": 2},
        ])

    def test_shell_wrappers_resolve_and_expansions_are_not_measured(self) -> None:
        self.write_config(self._shell_policy())
        self.add_file(
            "wrapped.sh",
            "#!/bin/bash\n"
            "exec claude --flag\n"
            "env -u X VAR=1 codex\n"
            "env -- claude\n"
            "command -v claude\n"
            "command -p tool\n"
            "exec\n",
        )
        self.add_file("expanded.sh", "#!/bin/bash\n\"$program\" --flag\nexec \"$other\"\n")
        self.add_file(
            "literal.py",
            "import subprocess\n"
            "for program in ('claude', 'codex', 'tool'):\n"
            "    subprocess.run([program])\n",
        )
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        self.assertFalse(check["satisfied"])
        rows = [
            row for row in report_rows(report, "ledger")
            if row.get("check") == "surface-owner" and row.get("kind") == "dynamic-evaluation"
        ]
        self.assertEqual([row["subject"] for row in rows], ["expanded.sh:2", "expanded.sh:3"])
        self.assertTrue(all(row["status"] == "not measured" for row in rows))
        self.assertIn("expanded.sh:3", rows[1]["reason"])
        self.assertIn("expanded.sh:2", result.stderr)
        self.assertEqual(self._subjects(check), ["command 'claude'", "command 'codex'", "command 'tool'"])

    def test_launch_table_resolves_to_every_program(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "launches.py",
            "import os\n"
            "TABLE = {'build': ['claude', '--flag'], 'review': ['codex', '-x']}\n"
            "for command in TABLE.values():\n"
            "    os.execvp(command[0], command)\n",
        )
        self.add_file("literal.py", 'import subprocess\nsubprocess.run(["claude", "--flag"])\n')
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        self.assertEqual(self._subjects(check), ["command 'claude'"])
        finding = self._by_subject(check, "command 'claude'")
        self.assertEqual(report_rows(finding, "locations"), [
            {"path": "launches.py", "start_line": 4, "end_line": 4},
            {"path": "literal.py", "start_line": 2, "end_line": 2},
        ])

    def test_python_literal_launch_data_forms(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "forms.py",
            "import os\n"
            "import subprocess\n"
            "PAIR = ('gamma', '--pair')\n"
            "LAUNCHES = {'one': ['delta', '--dict'], 'two': ['epsilon']}\n"
            "def launch():\n"
            "    program = 'alpha'\n"
            "    subprocess.run([program, '--local'])\n"
            "    subprocess.run(PAIR)\n"
            "    subprocess.run(LAUNCHES['one'])\n"
            "    for name in LAUNCHES:\n"
            "        subprocess.run(['beta', name])\n"
            "    for program in ('zeta', 'eta'):\n"
            "        subprocess.run([program, '--loop'])\n"
            "    os.execv(LAUNCHES['two'][0], LAUNCHES['two'])\n"
            "    os.spawnv(0, 'theta', ['theta'])\n"
            "    os.posix_spawnp('iota', ['iota'], {})\n"
            "    os.execl('kappa', 'kappa')\n"
            "    [subprocess.run([item, '--comp']) for item in ('lambda',)]\n"
            "    subprocess.run(('mu', '--empty')[0:1])\n"
            "    subprocess.run({'key': 'nu'}['unknown'])\n"
            "    subprocess.run(LAUNCHES['missing'])\n"
            "    subprocess.run(LAUNCHES.keys())\n"
            "    subprocess.run(LAUNCHES.items())\n",
        )
        rows = python_lang.measure_surfaces(self.repo, ["forms.py"])
        commands = {row.literal for row in rows if row.role.value == "command" and not row.unresolved}
        self.assertTrue({
            "alpha", "beta", "delta", "epsilon", "eta", "gamma", "zeta",
            "theta", "iota", "kappa", "lambda",
        } <= commands, commands)
        self.assertEqual(
            [row.line for row in rows if row.role.value == "command" and row.unresolved],
            [20, 21, 23],
        )

    def test_python_literal_launch_edge_forms(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "edges.py",
            "import subprocess\n"
            "import sys\n"
            "TABLE = {'one': ['delta', '--dict'], 'two': ['epsilon']}\n"
            "BAD = ['claude', sys.argv[1]]\n"
            "class Holder:\n"
            "    pass\n"
            "holder = Holder()\n"
            "annotated: str = 'annotated'\n"
            "bare: int\n"
            "holder.value = 'attribute'\n"
            "subprocess.run([])\n"
            "subprocess.run([b'bytes'])\n"
            "subprocess.run(BAD)\n"
            "subprocess.run([*['starred']])\n"
            "subprocess.run({**TABLE, 'x': ['extra']}['x'])\n"
            "subprocess.run(('one', 'two')[True])\n"
            "subprocess.run(('one', 'two')[dynamic_index])\n"
            "subprocess.run(('one', 'two')[9])\n"
            "subprocess.run(('one', 'two')['bad'])\n"
            "subprocess.run({'x': 'y'}[[1]])\n"
            "subprocess.run({'x': 'y'}['missing'])\n"
            "subprocess.run(TABLE[dynamic_key])\n"
            "subprocess.run('abc'[dynamic_index])\n"
            "subprocess.run((sys.argv + ['x'])[0])\n"
            "subprocess.run([['nested']])\n"
            "for letter in 'xy':\n"
            "    subprocess.run([letter])\n"
            "for thing in (1,):\n"
            "    subprocess.run([thing])\n"
            "for key, command in TABLE.items():\n"
            "    subprocess.run(command)\n"
            "for left, right in (('only',), ('a', 'b', 'c'), 'not-tuple'):\n"
            "    subprocess.run([left])\n"
            "[subprocess.run([item, '--comp']) for item in ('lambda',) if item]\n"
            "{subprocess.run([item, '--set']) for item in ('setitem',)}\n"
            "(subprocess.run([item, '--gen']) for item in ('genitem',))\n"
            "{item: subprocess.run([item, '--dictcomp']) for item in ('dictitem',)}\n",
        )
        rows = [
            row for row in python_lang.measure_surfaces(self.repo, ["edges.py"])
            if row.role.value == "command"
        ]
        commands = {row.literal for row in rows if not row.unresolved}
        self.assertTrue({
            "delta", "epsilon", "one", "two", "starred", "x", "lambda",
            "genitem", "setitem", "dictitem", "nested",
        } <= commands, commands)
        unresolved = [row.line for row in rows if row.unresolved]
        self.assertGreaterEqual(len(unresolved), 10)

    def test_elisp_launch_table_resolves_and_dynamic_program_is_not_measured(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "launch.el",
            "(defvar TABLE '((\"build\" . (\"claude\" \"--flag\"))))\n"
            "(defun launch (key)\n"
            "  (let ((command (cdr (assoc key TABLE))))\n"
            "    (call-process (car command) nil nil nil)))\n"
            "(defun direct (program)\n"
            "  (call-process program nil nil nil))\n",
        )
        self.add_file("literal.py", 'import subprocess\nsubprocess.run(["claude"])\n')
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        self.assertFalse(check["satisfied"])
        self.assertIn("command 'claude'", self._subjects(check))
        rows = [
            row for row in report_rows(report, "ledger")
            if row.get("check") == "surface-owner" and row.get("kind") == "dynamic-evaluation"
        ]
        self.assertEqual([row["subject"] for row in rows], ["launch.el:6"])
        self.assertTrue(all(row["status"] == "not measured" for row in rows))

    def test_unresolvable_python_launch_is_not_measured(self) -> None:
        self.write_config(_POLICY)
        self.add_file(
            "unresolved.py",
            "import subprocess\nimport sys\nsubprocess.run([sys.argv[1]])\n",
        )
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "surface-owner")
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        row = next(
            row for row in report_rows(report, "ledger")
            if row.get("check") == "surface-owner" and row.get("kind") == "dynamic-evaluation"
        )
        self.assertEqual(row["status"], "not measured")
        self.assertEqual(row["subject"], "unresolved.py:3")
        self.assertEqual(row["paths"], ["unresolved.py"])
        self.assertIn("unresolved.py:3", row["reason"])
        self.assertIn("unresolved.py:3", result.stderr)

    def test_fixed_executable_and_explicit_argv_zero_both_identify_a_command(self) -> None:
        self.write_config(_POLICY)
        self.add_file("launcher.py", (
            'import os\nimport subprocess\n'
            'os.execv("first", ["shared", "--flag"])\n'
            'subprocess.run(["shared", "--flag"], executable="first")\n'
            'os.execv("second", ["shared", "--flag"])\n'
            'os.execv("first", ["distinct", "--flag"])\n'
            'subprocess.Popen(["shared", "--flag"], -1, "first")\n'
            'subprocess.run(["shared", "--flag"], -1, "second")\n'
        ))
        check = self._check_surfaces(1)
        first = "duplicate launch ('first', ('shared', '--flag'))"
        second = "duplicate launch ('second', ('shared', '--flag'))"
        self.assertEqual(self._subjects(check), [first, second])
        for subject, lines in ((first, (3, 4, 7)), (second, (5, 8))):
            finding = self._by_subject(check, subject)
            self.assertEqual(report_rows(finding, "locations"), [
                {"path": "launcher.py", "start_line": line, "end_line": line} for line in lines
            ])



if __name__ == "__main__":
    unittest.main()
