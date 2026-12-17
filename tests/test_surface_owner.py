"""Exercise the external surface check through the gate."""
from __future__ import annotations

import unittest

from support import BASE_CONFIG, FixtureCase, output, report_array, report_rows, report_text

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
reason = "Shell source a test may select"

[classes.shell]
code = true
description = "Shell source"

[checks.surface-owner]
adapter = "surface_owner"
classes = ["python"]
"""


_SHELL_POLICY = _POLICY.replace('classes = ["python"]', 'classes = ["python", "shell"]')
_PYTHON_LAUNCHES: tuple[tuple[str, list[str | None]], ...] = (
    ("for command in TABLE.values(): os.execvp(command[0], command)", ["claude", "codex"]),
    ("for name in TABLE: subprocess.run(TABLE[name])", ["claude", "codex"]),
    ("for _, (program, *_) in TABLE.items(): subprocess.run([program])", [None]),
    ("for _, (program, flag) in TABLE.items(): subprocess.run([program, flag])", ["claude", "codex"]),
    ("subprocess.run(TABLE.get(role, ['other']))", ["claude", "codex", "other"]),
    ("subprocess.run(TABLE['build'])", ["claude"]),
    ("subprocess.run(TABLE['missing'])", [None]),
    ("subprocess.run({**TABLE, role: ['third']}[role])", ["claude", "codex", "third"]),
    ("subprocess.run({**extra}['build'])", [None]),
    ("subprocess.run(LATER)", ["later"]),
    ("[subprocess.run([item]) for item in ('first', 'second')]", ["first", "second"]),
    ("name: str = 'typed'; subprocess.run([name])", ["typed"]),
    ("name: str\nif role: name = 'one'\nelse: name = 'two'\nsubprocess.run([name])", ["one", "two"]),
    ("name = role\nif role: name = 'one'\nsubprocess.run([name])", [None, "one"]),
    ("name = None\nif role: name = 'one'\nsubprocess.run([name])", ["one"]),
    ("argv = ['git']; argv += [role]; argv.append(role); argv.extend(role); subprocess.run(argv)", ["git"]),
    ("argv = ['git']; argv = ['env', *argv, role]; subprocess.run([*argv])", ["env", "git"]),
    ("rows = [['one']]; rows.append(['two']); [subprocess.run(row) for row in rows]", ["one", "two"]),
    ("argv = ['git']; argv.insert(0, role); subprocess.run(argv)", [None, "git"]),
    ("argv = ['git']; argv[0] = role; subprocess.run(argv)", [None, "git"]),
    ("table = {'a': ['git']}; table['a'].clear(); subprocess.run(table['a'])", [None, "git"]),
    ("subprocess.run(('one', 'two')[-1])", ["one", "two"]),
    ("subprocess.run(('one', *role)[-1])", [None, "one"]),
    ("subprocess.run(['one', 'two'][1:])", [None]),
    ("subprocess.run([b'raw'])", [None]),
    ("subprocess.run([])", [None]),
    ("subprocess.run(role + ['git'])", [None]),
    ("subprocess.run(role.keys())", [None]),
    ("subprocess.run(role.split())", [None]),
    ("subprocess.run(*role)", [None]),
    ("subprocess.run(['shown'], executable=role)", [None]),
    ("subprocess.run('git status', shell=True)", [None]),
    ("subprocess.run(['git'], shell=False)", ["git"]),
    ("subprocess.getoutput('git status')", [None]),
    ("os.execvp(*role)", [None]),
    ("os.execl('listed', 'listed')", ["listed"]),
    ("os.spawnv(os.P_WAIT, 'spawned', ['spawned'])", ["spawned"]),
    ("os.posix_spawn('posix', ['posix'], {}, file_actions=())", ["posix"]),
    ("os.posix_spawnp(role, ['posix'], {})", [None]),
    ("(lambda LATER: subprocess.run(LATER))(role)", [None]),
    ("import LATER\nsubprocess.run(LATER)", [None]),
)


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

    def _launch_report(self, files: dict[str, str]) -> tuple[dict[str, object], list[object]]:
        """Judge FILES under every class and return the check with its unmeasured launches."""
        self.write_config(_SHELL_POLICY)
        for path, source in files.items():
            self.add_file(path, source)
        self.git("add", "-A")
        result, report = self.run_json("--only", "surface-owner", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        rows = [row for row in report_rows(report, "ledger") if row.get("kind") == "dynamic-evaluation"]
        for row in rows:
            self.assertEqual(row["status"], "not measured")
            self.assertIn(report_text(row, "subject"), result.stderr)
        return self.check_by_id(report, "surface-owner"), [row["subject"] for row in rows]

    def test_shell_launches_have_one_owner(self) -> None:
        check, unmeasured = self._launch_report({
            "first.sh": '#!/bin/bash\nhelper() { :; }\nclaude "$@"\n',
            "second.sh": '#!/bin/bash\nhelper\nexport A=1\nexec env -u X A=1 claude "$@"\n',
        })
        self.assertEqual(self._subjects(check), ["command 'claude'"])
        self.assertEqual(
            self._by_subject(check, "command 'claude'")["location"], "first.sh:3, second.sh:4",
        )
        self.assertEqual(unmeasured, [])

    def test_only_the_shell_language_and_measured_functions_are_exempt_from_ownership(self) -> None:
        source = (
            "#!/bin/bash\nhelper\ntouch a\nreadlink a\ntimeout 5 a\n[ a ]\ncommand -v absent\nexec\n"
            "mktemp\ngetent a\n"
        )
        check, unmeasured = self._launch_report({
            "first.sh": source + "helper() { :; }\n", "second.sh": source,
        })
        self.assertEqual(self._subjects(check), ["command 'getent'", "command 'mktemp'"])
        self.assertEqual(unmeasured, [])

    def test_a_launch_table_shares_its_programs_with_a_literal_launch(self) -> None:
        check, unmeasured = self._launch_report({
            "launch.py": (
                "import os\nWORKERS = {'build': ['claude', '-p'], 'review': ['codex', 'exec']}\n"
                "def launch(role):\n    command = WORKERS[role]\n    os.execvp(command[0], command)\n"
            ),
            "launch.el": (
                "(defconst workers '((build . (\"claude\" \"-p\")) (review . (\"agy\" \"-r\"))))\n"
                "(defun launch (role)\n  (let ((command (cdr (assq role workers))))\n"
                "    (apply #'call-process (car command) nil nil nil (cdr command))))\n"
            ),
            "other.py": 'import subprocess\nsubprocess.run(["claude", "--flag"])\n',
        })
        self.assertEqual(self._subjects(check), ["command 'claude'"])
        self.assertEqual(
            self._by_subject(check, "command 'claude'")["location"], "launch.el:4, launch.py:5, other.py:2",
        )
        self.assertEqual(unmeasured, [])

    def test_a_launch_without_a_known_program_is_not_measured(self) -> None:
        check, unmeasured = self._launch_report({
            "a.py": "import subprocess\nimport sys\nsubprocess.run([sys.argv[1]])\n",
            "b.py": "import os\nos.execvp(os.environ['TOOL'], ['tool'])\n",
            "c.el": "(defun launch (program)\n  (call-process program))\n",
            "d.sh": '#!/bin/bash\n"$1" --flag\nexec "$TOOL"\n',
        })
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False))
        self.assertIn("a.py:3", report_text(check, "reason"))
        self.assertEqual(sorted(map(str, unmeasured)), ["a.py:3", "b.py:2", "c.el:2", "d.sh:2", "d.sh:3"])

    def test_python_launches_resolve_to_the_data_they_may_hold(self) -> None:
        header = (
            "import os, subprocess\n"
            "TABLE = {'build': ('claude', '-p'), 'review': ('codex', 'exec')}\n"
            "def launch(role, extra):\n"
        )
        for source, expected in _PYTHON_LAUNCHES:
            with self.subTest(source=source):
                body = "".join(f"    {line}\n" for line in source.splitlines())
                self.add_file("a.py", f"{header}{body}LATER = ['later']\n")
                rows = python_lang.measure_surfaces(self.repo, ["a.py"])
                self.assertEqual({row.literal for row in rows}, set(expected))
                self.assertEqual(len(rows), len(expected))

    def test_python_names_rebound_outside_a_function_are_followed(self) -> None:
        self.add_file("a.py", (
            "import subprocess\nTOOL = 'git'\nclass Holder:\n    TOOL = 'hidden'\n"
            "    def launch(self):\n        subprocess.run([TOOL])\n"
            "def change(name):\n    global TOOL\n    TOOL = name\n"
        ))
        rows = python_lang.measure_surfaces(self.repo, ["a.py"])
        self.assertEqual({(row.line, row.literal) for row in rows}, {(6, "git"), (6, None)})


if __name__ == "__main__":
    unittest.main()
