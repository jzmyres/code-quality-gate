"""Verify which operands a command's interpreter contract names as entries."""
from __future__ import annotations

from unittest import TestCase, main

from quality_gate import adapters
from quality_gate.languages import Languages
from quality_gate.launches import command_launches

__all__ = ()


class CommandLaunchTests(TestCase):
    def assert_entries(
        self, commands: dict[str, tuple[list[str | None], list[tuple[str, str | None]]]],
    ) -> None:
        for name, (command, expected) in commands.items():
            with self.subTest(command=name):
                contracts = Languages(adapters.language_drivers()).reader("launch_contract")
                try:
                    launches = list(command_launches("launch", 3, command, contracts))
                except NotImplementedError as error:
                    self.fail(f"the command is not read: {error}")
                self.assertEqual(
                    [(launch.path, launch.line, launch.entry, launch.value) for launch in launches],
                    [("launch", 3, entry, value) for entry, value in expected],
                )

    def test_emacs_options_name_the_operands_they_run(self) -> None:
        self.assert_entries({
            "script, function and form": (
                ["emacs", "-Q", "-L", "lisp", "-l", "a.el", "-f", "a-run", "--eval", "(a-run)"],
                [("script", "a.el"), ("function", "a-run"), ("form", "(a-run)")],
            ),
            "inline operand": (["emacs-30.1", "--funcall=a-run"], [("function", "a-run")]),
            "computed operand": (["emacs", "-f", None], [("function", None)]),
            "missing operand": (["emacs", "-f"], []),
            "directory operand": (["emacs", "-L", "-f", "a-run"], []),
            "unread option": (["emacs", None], []),
            "after the option end": (["emacs", "--", "-f", "a-run"], []),
        })

    def test_python_options_name_the_module_or_script_they_run(self) -> None:
        self.assert_entries({
            "script": (["python3", "-I", "-W", "error", "tool.py", "-m", "no"], [("script", "tool.py")]),
            "module": (["python", "-m", "pkg.tool"], [("module", "pkg.tool")]),
            "joined module": (["python3.12", "-Impkg.tool"], [("module", "pkg.tool")]),
            "missing module": (["python3", "-m"], []),
            "computed operand": (["python3", None], [("script", None)]),
            "option end": (["python3", "--", "-tool.py"], [("script", "-tool.py")]),
            "code": (["python3", "-c", "run()"], []),
            "standard input": (["python3", "-"], []),
            "options only": (["python3", "-I"], []),
        })

    def test_shells_and_programs_name_scripts(self) -> None:
        self.assert_entries({
            "shell": (["bash", "-eu", "tool.sh", "argument"], [("script", "tool.sh")]),
            "shell code": (["sh", "-c", "run"], []),
            "program by path": (["./tool", "-f", "no"], [("script", "./tool")]),
            "program on the search path": (["grep", "-f", "patterns"], []),
            "computed program": ([None, "-f", "a-run"], [("script", None)]),
            "no command": ([], []),
        })


if __name__ == "__main__":
    main()
