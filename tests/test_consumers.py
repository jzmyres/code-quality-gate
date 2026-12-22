"""Verify through the check command what consumes a public definition besides a reference."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, output, report_object, report_rows

from quality_gate import elisp_lang
from quality_gate.comments import CommentSource

__all__ = ()

_CONFIG = BASE_CONFIG + """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
classes = ["python", "native"]

[checks.test-only]
adapter = "test_only"
classes = ["python", "native"]

[classes.native]
code = true
description = "Lisp fixture sources"

[classes.suite]
code = true
test = true
description = "Lisp fixture suite"

[classes.shell]
code = true
description = "Shell fixture"

[[rule]]
pattern = "[!t]*.el"
class = "native"
reason = "Lisp fixture"

[[rule]]
pattern = "test-*.el"
class = "suite"
reason = "Lisp suite"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell fixture"

[[rule]]
pattern = "Makefile"
class = "config"
reason = "Fixture make commands"
"""

_PYTHON_SUITE_CONFIG = _CONFIG.replace('pattern = "*.py"', 'pattern = "[!c]*.py"') + """
[[rule]]
pattern = "check_*.py"
class = "suite"
reason = "Python suite"
"""

_PACKAGE = """\
(defun pkg-prepare () 4)
(defun pkg-idle () 4)
(provide 'pkg)
"""

_SUITE = "(ert-deftest pkg-prepare-test () (should (pkg-prepare)))\n"

_IDLE_FILES = {
    "Makefile": "run:\n\ttrue\n",
    "start.sh": "#!/bin/sh\nexit 0\n",
    "seed.el": "(provide 'seed)\n",
    "test-seed.el": "(provide 'test-seed)\n",
}

_PREPARE = ("pkg.el", "pkg-prepare", "unused-public")
_IDLE = ("pkg.el", "pkg-idle", "unused-public")


class _ConsumerCase(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()
        self.add_file("errors.py", "class PackageError(Exception):\n    pass\n")
        self.write_config(_CONFIG)
        for path, content in _IDLE_FILES.items():
            self.add_file(path, content)

    def remove_launch(self, path: str) -> None:
        if path in _IDLE_FILES:
            self.add_file(path, _IDLE_FILES[path])
        else:
            (self.repo / path).unlink()

    def api_shape(self) -> tuple[set[tuple[object, object, object]], set[tuple[object, object, object]]]:
        result, document = self.run_json("--only", "api-shape")
        check = self.check_by_id(document, "api-shape")
        self.assertIn("measurement", check, output(result))
        self.assertIn("unresolved_launches", report_object(check, "measurement"), output(result))
        found = {
            (row["path"], row["name"], row["rule"])
            for row in report_rows(check, "measurement", "findings")
        }
        unresolved = {
            (row["path"], row["line"], row["entry"])
            for row in report_rows(check, "measurement", "unresolved_launches")
        }
        return found, unresolved

    def measured_test_only(self) -> list[str]:
        result, document = self.run_json("--only", "test-only")
        check = self.check_by_id(document, "test-only")
        self.assertIn("findings", check, output(result))
        return sorted(str(row["location"]) for row in report_rows(check, "findings"))


class LaunchConsumerTests(_ConsumerCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file("pkg.el", _PACKAGE)
        self.add_file("test-pkg.el", _SUITE)

    def test_a_makefile_launch_consumes_the_function_it_names_and_only_with_the_launch(self) -> None:
        self.add_file("Makefile", "EMACS ?= emacs\nBATCH = $(EMACS) -Q --batch\n"
                      "run:\n\t@$(BATCH) -L . -l pkg.el --eval '(pkg-prepare)'\n")
        self.assertEqual(self.api_shape(), ({_IDLE}, set()))
        self.assertEqual(self.measured_test_only(), [])
        self.remove_launch("Makefile")
        self.assertEqual(self.api_shape(), ({_PREPARE, _IDLE}, set()))
        self.assertEqual(self.measured_test_only(), ["pkg.el:1"])

    def test_each_kind_of_production_launch_names_its_function(self) -> None:
        kinds = ("funcall", "inline", "shell", "python", "lisp", "process", "applied")
        self.add_file("kinds.el", "".join(f"(defun kinds-{kind} () 4)\n" for kind in (*kinds, "idle")))
        self.add_file("Makefile", "run:\n\temacs --batch -f kinds-funcall\n"
                      "other: ; emacs --batch --funcall=kinds-inline\n")
        self.add_file("start.sh", "#!/bin/sh\nexec emacs --batch --eval '(progn (kinds-shell))'\n")
        self.add_file("launch.py", 'import subprocess\n'
                      'subprocess.run(["emacs", "--batch", "-f", "kinds-python"])\n')
        self.add_file("launch.el", '''(call-process "emacs" nil nil nil "--batch" "-f" "kinds-lisp")
(make-process :name "a" :command '("emacs" "-f" "kinds-process"))
(funcall #'process-lines "emacs" "-f" "kinds-applied")
''')
        self.assertEqual(self.api_shape(), (
            {_PREPARE, _IDLE, ("kinds.el", "kinds-idle", "unused-public")}, set(),
        ))

    def test_a_policy_command_launch_names_its_function(self) -> None:
        self.write_config(_CONFIG + '\n[checks.prepare]\nadapter = "command"\nclasses = ["python"]\n'
                          'run = ["emacs", "--batch", "-f", "pkg-prepare"]\ntests_pattern = "(\\\\d+)"\n')
        self.assertEqual(self.api_shape(), ({_IDLE}, set()))

    def test_a_computed_launch_is_unresolved_and_counts_nothing(self) -> None:
        self.add_file("Makefile", "run:\n\temacs --batch -f $(shell cat entry)\n"
                      "\temacs --batch --eval \"($(ENTRY))\"\n"
                      "\temacs --batch --eval '(pkg-prepare'\n"
                      "\t$(RUNNER) -f pkg-prepare\n")
        self.add_file("start.sh", '#!/bin/sh\nemacs --batch -f "$1"\n')
        self.add_file("launch.py", 'import subprocess\nimport sys\n'
                      'subprocess.run(["emacs", "-f", sys.argv[1]])\n')
        self.add_file("launch.el", '''(call-process "emacs" nil nil nil "-f" entry)
(apply #'call-process "emacs" nil nil nil args)
(shell-command "emacs -f pkg-prepare")
''')
        self.assertEqual(self.api_shape(), ({_PREPARE, _IDLE}, {
            ("Makefile", 2, "function"), ("Makefile", 3, "form"), ("Makefile", 4, "form"),
            ("Makefile", 5, "script"), ("start.sh", 2, "function"), ("launch.py", 3, "function"),
            ("launch.el", 1, "function"), ("launch.el", 2, "script"), ("launch.el", 3, "script"),
        }))

    def test_what_make_computes_is_unresolved_even_where_the_shell_quotes_it(self) -> None:
        self.add_file("Makefile", "run:\n\temacs -f '$(ENTRY)'\n"
                      "\temacs --eval '($(ENTRY))'\n"
                      "\t$(RUNNER) -f pkg-idle\n"
                      "\temacs --eval '(progn $(SETUP) (pkg-prepare \"$(CURDIR)\"))'\n"
                      "\tpython3 -m '$(MODULE)'\n")
        self.assertEqual(self.api_shape(), ({_IDLE}, {
            ("Makefile", 2, "function"), ("Makefile", 3, "form"), ("Makefile", 4, "script"),
            ("Makefile", 5, "form"), ("Makefile", 6, "module"),
        }))

    def test_a_conditional_make_assignment_is_unresolved(self) -> None:
        self.add_file("Makefile", "ENTRY = pkg-prepare\nifdef ALT\nENTRY = pkg-idle\nendif\n"
                      "ifeq ($(MODE),a)\nOTHER = pkg-prepare\nelse\nOTHER = pkg-idle\nendif\n"
                      "run:\n\temacs --batch -f $(ENTRY)\n\temacs --batch -f $(OTHER)\n")
        self.assertEqual(self.api_shape(), (
            {_PREPARE, _IDLE}, {("Makefile", 11, "function"), ("Makefile", 12, "function")},
        ))

    def test_make_syntax_around_a_recipe_does_not_hide_its_launch(self) -> None:
        self.add_file("Makefile", "Q := @\nrun: seed.el\nifdef DEBUG\n\techo $@ $< $^\n"
                      "else\n\t$(Q)emacs --batch -f pkg-prepare $<\nendif\n"
                      "\techo 'unclosed\n\temacs --batch -f pkg-idle\n")
        self.assertEqual(self.api_shape(), (set(), {("Makefile", 8, "script")}))

    def test_a_launch_consumes_only_definitions_of_the_language_it_runs(self) -> None:
        self.add_file("tool.py", "def pkg_entry():\n    return 1\n")
        self.add_file("pkg.el", _PACKAGE + "(defun pkg_entry () 4)\n")
        self.write_config(_PYTHON_SUITE_CONFIG)
        self.add_file("check_tool.py", "from tool import pkg_entry\npkg_entry()\n")
        self.add_file("test-pkg.el", _SUITE + "(ert-deftest pkg-entry-test () (should (pkg_entry)))\n")
        self.add_file("Makefile", "run:\n\temacs --batch -f pkg-prepare -f pkg_entry\n")
        self.assertEqual(self.measured_test_only(), ["tool.py:1"])

    def test_a_command_the_shell_reader_refuses_is_unresolved(self) -> None:
        self.add_file("start.sh", "#!/bin/sh\nemacs -f 'pkg-prepare\n")
        self.add_file("Makefile", "run:\n\temacs -f 'pkg-idle\n")
        found, unresolved = self.api_shape()
        self.assertEqual(found, {_PREPARE, _IDLE})
        self.assertEqual({(path, entry) for path, _, entry in unresolved},
                         {("start.sh", "script"), ("Makefile", "script")})

    def test_a_launch_from_a_test_file_counts_nothing(self) -> None:
        self.write_config(_PYTHON_SUITE_CONFIG)
        self.add_file("check_launch.py", 'import subprocess\n'
                      'subprocess.run(["emacs", "-l", "pkg.el", "-f", "pkg-prepare"])\n')
        self.add_file("Makefile", "run:\n\temacs --batch -f pkg-idle\n")
        self.assertEqual(self.api_shape(), ({_PREPARE}, set()))

    def test_a_script_launch_consumes_no_definition_it_does_not_name(self) -> None:
        self.add_file("tool.py", "def run():\n    return 1\n")
        self.add_file("Makefile", "run:\n\temacs --script pkg.el\n\tpython3 tool.py\n\tpython3 -m tool\n")
        self.assertEqual(self.api_shape(), ({_PREPARE, _IDLE, ("tool.py", "run", "unused-public")}, set()))

    def test_a_packaging_entry_consumes_only_the_object_it_names(self) -> None:
        self.add_file("tool.py", "def main():\n    return 1\n\ndef spare():\n    return 1\n")
        self.add_file("pyproject.toml", '[project]\nname = "fixture"\n[project.scripts]\ntool = "tool:main"\n'
                      '[project.entry-points."fixture.plugins"]\nbare = "tool"\n')
        found, _ = self.api_shape()
        self.assertEqual(found, {_PREPARE, _IDLE, ("tool.py", "spare", "unused-public")})


class DeclaredInterfaceTests(_ConsumerCase):
    def test_lisp_definition_forms_declare_interfaces_and_names_do_not(self) -> None:
        self.add_file("sample.el", '''
(defun sample-command () (interactive) 4)
;;;###autoload
(defun sample-loaded () 4)
(defcustom sample-option 4 "Choose it.")
(defface sample-face '((t)) "Show it.")
(defgroup sample-group nil "Hold them.")
(define-minor-mode sample-minor-mode "Toggle it.")
(define-globalized-minor-mode sample-global-mode sample-minor-mode ignore)
(define-derived-mode sample-view-mode special-mode "View")
(defvar-keymap sample-keys)
(defvar sample-mode-map nil)
(defvar sample-idle-hook nil)
(defconst sample-idle-functions nil)
(defun sample-plain () (autoload 'other "other") 4)
(defvar sample-declared-elsewhere)
(provide 'sample)
''')
        self.add_file("test-sample.el", "(ert-deftest sample-command-test () (sample-command))\n")
        found, _ = self.api_shape()
        self.assertEqual(found, {
            ("sample.el", name, "unused-public")
            for name in ("sample-mode-map", "sample-idle-hook", "sample-idle-functions", "sample-plain")
        })
        self.assertEqual(self.measured_test_only(), [])

    def test_globalized_minor_mode_is_a_mode_definition(self) -> None:
        self.add_file("sample.el", "(define-globalized-minor-mode sample--global-mode "
                      "sample-minor-mode ignore)\n"
                      "(define-minor-mode sample-minor-mode \"Toggle.\")\n(provide 'sample)\n")
        self.add_file("caller.el", "(require 'sample)\n(sample--global-mode 1)\n")
        self.assertEqual(self.api_shape(), ({
            ("caller.el", "sample--global-mode", "cross-file-private"),
        }, set()))

    def test_a_hook_the_repository_runs_is_an_interface(self) -> None:
        self.add_file("sample.el", '''
(defvar sample-ran-hook nil)
(defvar sample-also-ran nil)
(defvar sample-mode-ran nil)
(defvar sample-abnormal nil)
(defvar sample-argument nil)
(defvar sample-unrun-hook nil)
(defun sample--run ()
  (run-hooks 'sample-ran-hook 'sample-also-ran)
  (run-mode-hooks 'sample-mode-ran)
  (run-hook-with-args 'sample-abnormal 'sample-argument))
(provide 'sample)
''')
        found, _ = self.api_shape()
        self.assertEqual(found, {
            ("sample.el", "sample-argument", "unused-public"),
            ("sample.el", "sample-unrun-hook", "unused-public"),
        })

    def test_python_exports_and_main_guard_declare_interfaces_in_a_launched_script(self) -> None:
        self.add_file("tool.py", '''
__all__ = ["exported"]

def exported():
    return 1

def guarded():
    return 2

def undeclared():
    return 3

if __name__ == "__main__":
    guarded()
else:
    undeclared()
''')
        self.add_file("Makefile", "run:\n\tpython3 tool.py\n")
        self.write_config(_PYTHON_SUITE_CONFIG)
        self.add_file("check_tool.py", "from tool import exported, guarded\nexported()\nguarded()\n")
        found, _ = self.api_shape()
        self.assertEqual(found, {("tool.py", "undeclared", "unused-public")})

    def test_every_elisp_reader_takes_a_bare_defvar_for_a_declaration(self) -> None:
        self.add_file("sample.el", "(defvar sample-elsewhere)\n(defvar sample-mine 1)\n(provide 'sample)\n")
        bindings, errors = elisp_lang.measure_names(
            CommentSource(self.repo, float, 30), ["sample.el"],
        )
        self.assertEqual(errors, [])
        self.assertEqual({binding.name for binding in bindings}, {"sample-mine"})
        suite = {name for _, name, _ in elisp_lang.definitions(self.repo, ["sample.el"], 30)}
        self.assertEqual(suite, {"sample-mine"})
        self.assertEqual(self.api_shape()[0], {("sample.el", "sample-mine", "unused-public")})
