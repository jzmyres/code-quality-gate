"""Exercise numeric-literal policy and findings through the gate command."""
from support import BASE_CONFIG, FixtureCase, output, report_rows, report_value

__all__ = ()


CHECK = "numeric-literals"
CONFIG = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["{CHECK}"]').replace(
    'pattern = "*.py"', 'pattern = "[as]*"',
) + f"""
[checks.{CHECK}]
adapter = "numeric_literals"
tier = 1
enforcement = "advisory"
"""

PYTHON = (
    "LIMIT = 7\nclass Sample:\n    _STEP: int = -7\n"
    'def sample():\n    """7"""\n    return 0, 1, -1, "7", 7  # 7\n'
)
ELISP = (
    "(defconst sample-limit 7)\n(defcustom sample-step (- 7) \"7\")\n"
    "(list '(0 . 1) -1 \"7\" ?7\n      7) ; 7\n"
)
SHELL = (
    "LIMIT=7\nreadonly STEP=-7\ndeclare -r CEILING=7\nlocal -r FLOOR=7\n"
    "sample 0 1 -1 '7' \"7\" 7 # 7\n"
    "cat 0<<7\n77\n7\n"
)


class NumericLiteralTests(FixtureCase):
    def check_rows(self, config: str = CONFIG) -> dict[str, object]:
        self.write_config(config)
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        return self.check_by_id(report, CHECK)

    def assert_inline_literal(self, path: str, source: str, language: str, line: int) -> None:
        self.add_file(path, source)
        check = self.check_rows()
        self.assertEqual(check["outcome"], "fail")
        self.assertTrue(check["satisfied"])
        rows = [{
            "path": path, "line": line, "language": language, "literal": "7",
            "subject": f"{path}:{line}:7",
            "message": "7 is neither a named constant's value nor an identity or allowed value",
        }]
        self.assertEqual(report_value(check, "measurement", "findings"), rows)
        self.assertEqual(check["findings"], [
            {**row, "locations": [{"path": path, "start_line": line, "end_line": line}]}
            for row in rows
        ])

    def test_python_reports_only_inline_literal(self) -> None:
        self.assert_inline_literal("sample.py", PYTHON, "python", 6)

    def test_elisp_reports_only_inline_literal(self) -> None:
        self.assert_inline_literal("sample.el", ELISP, "lisp", 4)

    def test_shell_reports_only_inline_literal(self) -> None:
        self.assert_inline_literal("sample.sh", SHELL, "bash", 5)

    def test_python_exempts_fixed_indices_and_constant_values(self) -> None:
        self.add_file("sample.py", "item = x[2]\nLIMITS = (10, 20)\nfetch(timeout=60)\n")
        self.add_file(
            "additional.py",
            "item = x[-2]\nclass Bounds:\n    _STEP: int = 12 * 13\n"
            "item = x[3:], x[4 + 1], x[5, 6]\n"
            "def local():\n    LIMITS = (7, 8)\n",
        )
        check = self.check_rows()
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "measurement", "findings")],
            ["additional.py:4:3", "additional.py:4:4", "additional.py:4:5", "additional.py:4:6",
             "additional.py:6:7", "additional.py:6:8", "sample.py:3:60"],
        )

    def test_elisp_exempts_fixed_indices_and_constant_values(self) -> None:
        self.add_file("sample.el", "(nth 2 x)\n(defconst my-pair '(3 4))\n(sleep-for 5)\n")
        self.add_file(
            "additional.el",
            "(list (nthcdr 3 x) (aref x 4) (elt x -2))\n"
            "(defcustom limits [6 (+ 7 8)] \"Limits.\" :tag (format \"%s\" 9))\n"
            "(list (nth (+ 10 1) x) (aref 11 2) '(nth 12 x) (nth ?7 13))\n",
        )
        check = self.check_rows()
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "measurement", "findings")],
            ["additional.el:2:9", "additional.el:3:10", "additional.el:3:11",
             "additional.el:3:12", "additional.el:3:13", "sample.el:3:5"],
        )

    def test_shell_exempts_redirection_descriptors(self) -> None:
        self.add_file("sample.sh", "echo x >&2\nsleep 7\n")
        self.add_file(
            "additional.sh",
            "echo x 2>&1 2>/dev/null 3<&4\necho x >8 <9 &>10 >&11\n"
            "readonly LIMITS=(12 13)\nTOTAL=$((14 * -15))\nlimits=(16 17)\n",
        )
        check = self.check_rows()
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "measurement", "findings")],
            ["additional.sh:2:8", "additional.sh:2:9", "additional.sh:2:10",
             "additional.sh:5:16", "additional.sh:5:17", "sample.sh:2:7"],
        )

    def test_shell_exempts_only_plain_constant_assignments(self) -> None:
        self.add_file(
            "sample.sh",
            "readonly LIMIT\nLIMIT+=7\nLIMIT[0]=7\nlimit=7\n",
        )
        check = self.check_rows()
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "measurement", "findings")],
            ["sample.sh:2:7", "sample.sh:3:7", "sample.sh:4:7"],
        )

    def test_allowed_value_with_reason_passes(self) -> None:
        self.add_file("sample.py", "print(7, 0x7, 7.0)\n")
        self.add_file("sample.el", "(list 7 #x7 7.0)\n")
        self.add_file("sample.sh", "sample 7 0x7 07 7e0 1#1 2#2\n(( 2#111 - -1 ))\n")
        check = self.check_rows(CONFIG + 'allowed_values = [7]\nreasons.allowed_values = "fixture value"\n')
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "findings"), [])

    def test_allowed_values_without_reason_are_refused(self) -> None:
        self.write_config(CONFIG + "allowed_values = [7]\n")
        self.add_file("sample.py", "print(7)\n")
        self.git("add", "-A")
        result = self.run_json("--only", CHECK)[0]
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("checks.numeric-literals.allowed_values: expected a non-empty reason", output(result))
