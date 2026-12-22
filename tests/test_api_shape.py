"""Verify source interface findings through the check command."""
from __future__ import annotations

import unittest

from support import BASE_CONFIG, FixtureCase, output, report_rows, report_value

from quality_gate import elisp_lang

__all__ = ()

_CONFIG = BASE_CONFIG + """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"

[classes.native]
code = true
description = "Native fixture sources"

[[rule]]
pattern = "*.el"
class = "native"
reason = "Lisp fixture"

[[rule]]
pattern = "*.sh"
class = "native"
reason = "Shell fixture"
"""


class _ApiShapeTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()
        self.add_file("errors.py", "class PackageError(Exception):\n    pass\n")
        self.add_file("fixture.sh", "#!/bin/sh\nexit 0\n")
        self.add_file("seed.el", "(provide 'seed)\n")
        self.write_config(_CONFIG)

    def _findings(self, status: int) -> set[tuple[object, object, object]]:
        result, document = self.run_json("--only", "api-shape")
        self.assertEqual(result.returncode, status, output(result))
        check = self.check_by_id(document, "api-shape")
        self.assertIn("measurement", check, output(result))
        return {
            (row["path"], row["name"], row["rule"])
            for row in report_rows(check, "measurement", "findings")
        }

    def test_python_private_import_and_module_access(self) -> None:
        self.add_file("helpers.py", "def _secret():\n    return 4\n")
        self.add_file(
            "caller.py", "import helpers as local\nfrom helpers import _secret as read\nlocal._secret()\n"
        )
        rows = self._findings(1)
        self.assertEqual(rows, {("caller.py", "_secret", "cross-file-private")})

    def test_lisp_private_function_reference(self) -> None:
        self.add_file("sample.el", "(defun sample--secret () 4)\n(provide 'sample)\n")
        self.add_file("caller.el", "(require 'sample)\n(mapcar #'sample--secret nil)\n")
        self.assertEqual(self._findings(1), {("caller.el", "sample--secret", "cross-file-private")})

    def test_lisp_unused_public_accepts_declared_interfaces_and_outside_references(self) -> None:
        self.add_file("sample.el", '''
(defun sample-fetch () 4)
(defun sample-used () 4)
(defun sample-command () (interactive) 4)
(defun sample-hooked () 4)
(defun sample-keyed () 4)
(defun sample--secret () 4)
(defvar sample-mode-hook nil)
(defvar sample-filter-functions nil)
(defvar-keymap sample-mode-map)
;;;###autoload
(defun sample-autoloaded () 4)
;; Not an autoload cookie.
(defun sample-commented () 4)
(defun sample-declared () "Run it." (declare (obsolete nil "1")) (interactive) 4)
(define-minor-mode sample-minor-mode "Toggle it.")
(define-derived-mode sample-view-mode special-mode "View")
(provide 'sample)
''')
        self.add_file("caller.el", '''
(require 'sample)
(sample-used)
(add-hook 'sample-mode-hook #'sample-hooked)
(global-set-key (kbd "C-c x") #'sample-keyed)
''')
        self.assertEqual(self._findings(1), {
            ("sample.el", "sample-fetch", "unused-public"),
            ("sample.el", "sample-commented", "unused-public"),
            ("sample.el", "sample-filter-functions", "unused-public"),
        })

    def test_lisp_unused_public_ignores_declarations(self) -> None:
        self.write_config(_CONFIG.replace(
            'pattern = "*.sh"\nclass = "native"', 'pattern = "*.sh"\nclass = "shell"',
        ).replace(
            'adapter = "api_shape"\n', 'adapter = "api_shape"\nclasses = ["native", "python"]\n',
        ) + '\n[classes.shell]\ncode = true\ndescription = "Shell fixture"\n')
        self.add_file("sample.el", '''
(defvar sample-declared)
(defun sample-helper () 4)
(defun sample--call () (sample-helper))
(defconst sample-constant 4)
(defvar sample-state nil)
(provide 'sample)
''')
        self.assertEqual(self._findings(1), {
            ("sample.el", "sample-helper", "unused-public"),
            ("sample.el", "sample-constant", "unused-public"),
            ("sample.el", "sample-state", "unused-public"),
        })

    def test_lisp_unused_public_exempts_customization_entry_points(self) -> None:
        self.write_config(_CONFIG.replace(
            'pattern = "*.sh"\nclass = "native"', 'pattern = "*.sh"\nclass = "shell"',
        ).replace(
            'adapter = "api_shape"\n', 'adapter = "api_shape"\nclasses = ["native", "python"]\n',
        ) + '\n[classes.shell]\ncode = true\ndescription = "Shell fixture"\n')
        self.add_file("sample.el", '''
(defcustom sample-option 4 "Choose the sample option.")
(defface sample-face ((t (:weight bold))) "Highlight the sample face.")
(provide 'sample)
''')
        self.assertEqual(self._findings(0), set())

    def flag_test_files(self, *, elisp: bool = False) -> None:
        config = _CONFIG.replace('pattern = "*.py"', 'pattern = "[!t]*.py"', 1)
        extra = """
[classes.suite]
code = true
test = true
description = "Suite fixture"

[[rule]]
pattern = "test_*.py"
class = "suite"
reason = "Suite files"
"""
        if elisp:
            config = config.replace('pattern = "*.el"', 'pattern = "[!t]*.el"', 1)
            extra += """
[[rule]]
pattern = "test-*.el"
class = "suite"
reason = "Suite files"
"""
        self.write_config(config + extra)

    def test_unused_python_exports_include_test_only_imports(self) -> None:
        self.flag_test_files()
        self.add_file("helpers.py", "def fetch():\n    return 4\n\nclass Store:\n    pass\nfetch()\n")
        self.add_file("test_helpers.py", "from helpers import Store, fetch\n")
        self.assertEqual(self._findings(1), {
            ("helpers.py", "fetch", "unused-public"), ("helpers.py", "Store", "unused-public"),
        })

    def test_python_declared_exports_are_not_unused_public(self) -> None:
        self.add_file("annotated.py", '''
__all__: list[str] = ["annotated"]

def annotated():
    return 1
''')
        self.add_file("helpers.py", '''
__all__ = ["assigned"]
__all__ += ["augmented"]
__all__.append("appended")
__all__.extend(["extended"])

def assigned():
    return 2

def augmented():
    return 3

def appended():
    return 4

def extended():
    return 5

def orphan():
    return 6
''')
        self.assertEqual(self._findings(1), {("helpers.py", "orphan", "unused-public")})

    def test_placeholder_docstrings_use_split_symbol_words(self) -> None:
        self.add_file("helpers.py", '''
def _is_allowed():
    """Returns the is, and allowed."""
    return True

class _Finding:
    """Finding."""
''')
        self.add_file("sample.el", '(defun sample--pop-entry () "Return the pop entry." 4)\n')
        self.assertEqual(self._findings(1), {
            ("helpers.py", "_is_allowed", "placeholder-docstring"),
            ("helpers.py", "_Finding", "placeholder-docstring"),
            ("sample.el", "sample--pop-entry", "placeholder-docstring"),
        })

    def test_exception_must_descend_from_configured_root(self) -> None:
        self.add_file("wrong.py", "class _Wrong(ValueError):\n    pass\n")
        self.add_file("errors.py", '''
class PackageError(Exception):
    pass

class RequestError(PackageError):
    pass
''')
        self.add_file("consumer.py", '''
from errors import RequestError as Problem

class _RequestRejected(Problem):
    pass
''')
        self.assertEqual(self._findings(1), {("wrong.py", "_Wrong", "foreign-exception")})

    def test_clean_imports_tests_and_script_entry(self) -> None:
        self.add_file("helpers.py", '''
def _detail():
    """Read the fixture threshold from its in-memory default."""
    return 4

def value():
    """Supply the threshold used by the caller when no value is configured."""
    return _detail()
''')
        self.add_file("main.py", '''
import helpers as local

def main():
    return local.value()

if __name__ == "__main__":
    main()
''')
        self.flag_test_files(elisp=True)
        self.add_file("test_helpers.py", "from helpers import _detail\n")
        self.add_file("sample.el", "(defun sample--detail () 4)\n(sample--detail)\n")
        self.add_file("test-sample.el", "(sample--detail)\n")
        selecting_shell = self.config_path.read_text(encoding="utf-8")
        without_shell = selecting_shell.replace(
            'pattern = "*.sh"\nclass = "native"', 'pattern = "*.sh"\nclass = "shell"',
        ).replace('adapter = "api_shape"\n', 'adapter = "api_shape"\nclasses = ["native", "python"]\n')
        self.write_config(without_shell + '\n[classes.shell]\ncode = true\ndescription = "Shell fixture"\n')
        self.assertEqual(self._findings(0), set())
        self.write_config(selecting_shell)
        result, document = self.run_json("--only", "api-shape")
        self.assertIn("bash: not measured (no api_shape reader)", result.stderr)
        check = self.check_by_id(document, "api-shape")
        self.assertEqual((check["outcome"], check["reason"]), ("unsupported", "bash: no api_shape reader"))
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertEqual(report_value(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "api_shape", "paths": ["fixture.sh"]},
        ])


class _ElispApiRowTests(unittest.TestCase):
    def read_row(self, row: list[object]) -> object:
        try:
            return elisp_lang._api_row("sample.el", row)
        except ValueError as error:
            self.fail(f"the report row is not read: {error}")

    def test_api_row_accepts_definitions_and_references(self) -> None:
        self.assertEqual(
            self.read_row(["definition", 3, "sample-fetch", "Fetch it.", ["defun", "interactive"]]),
            ("sample.el", "definition", 3, "sample-fetch", "Fetch it.", ("defun", "interactive")),
        )
        self.assertEqual(
            self.read_row(["reference", 4, "sample-fetch", None, []]),
            ("sample.el", "reference", 4, "sample-fetch", None, ()),
        )

    def test_api_row_reads_launch_words_and_refuses_nested_ones(self) -> None:
        self.assertEqual(
            self.read_row(["launch", 1, "", None, ["emacs", None]]),
            ("sample.el", "launch", 1, "", None, ("emacs", None)),
        )
        with self.assertRaisesRegex(ValueError, "invalid Emacs interface report row"):
            elisp_lang._api_row("sample.el", ["launch", 1, "", None, [["emacs"]]])

    def test_api_row_rejects_malformed_rows(self) -> None:
        for row in (
            ["definition", 3, "sample-fetch", 4, True],
            ["definition", 3, "sample-fetch", None, 1],
            ["definition", 3, "sample-fetch"],
        ):
            with self.subTest(row=row):
                with self.assertRaisesRegex(ValueError, "invalid Emacs interface report row"):
                    elisp_lang._api_row("sample.el", row)

    def test_api_indexes_group_owners_and_references(self) -> None:
        rows: list[elisp_lang._ApiRow] = [
            ("sample.el", "definition", 1, "sample--secret", None, ("defun",)),
            ("sample.el", "definition", 2, "sample-fetch", None, ("defun",)),
            ("caller.el", "definition", 3, "other--thing", None, ("defun",)),
            ("caller.el", "reference", 4, "sample--secret", None, ()),
        ]
        self.assertEqual(elisp_lang._elisp_api_indexes(rows), (
            {"sample--secret": {"sample.el"}}, {"sample--secret": {"caller.el"}},
        ))
