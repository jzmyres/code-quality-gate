"""Verify source interface findings through the check command."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, output, report_rows, report_value

__all__ = ()

_CONFIG = BASE_CONFIG.replace(
    'checks = ["smoke"]', 'checks = ["smoke", "api-shape"]',
) + """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
tier = 1
enforcement = "enforced"

[classes.native]
code = true
description = "Native fixture sources"
checks = ["smoke", "api-shape"]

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

    def test_unused_python_exports_include_test_only_imports(self) -> None:
        self.add_file("helpers.py", "def fetch():\n    return 4\n\nclass Store:\n    pass\nfetch()\n")
        self.add_file("test_helpers.py", "from helpers import Store, fetch\n")
        self.assertEqual(self._findings(1), {
            ("helpers.py", "fetch", "unused-public"), ("helpers.py", "Store", "unused-public"),
        })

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
        self.add_file("test_helpers.py", "from helpers import _detail\n")
        self.add_file("sample.el", "(defun sample--detail () 4)\n(sample--detail)\n")
        self.add_file("test-sample.el", "(sample--detail)\n")
        self.add_file("fixture.sh", "#!/bin/sh\nexit 0\n")
        self.assertEqual(self._findings(0), set())
        result, document = self.run_json("--only", "api-shape")
        self.assertIn("bash: not measured (no api_shape reader)", result.stderr)
        check = self.check_by_id(document, "api-shape")
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertEqual(report_value(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "api_shape", "paths": ["fixture.sh"]},
        ])
