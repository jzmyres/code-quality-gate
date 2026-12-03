"""Exercise parallel function families through the gate."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, output, report_object, report_rows, report_text

__all__ = ()


_POLICY = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "parallel-variants"]') + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Selected Emacs Lisp source"

[[rule]]
pattern = "*.sh"
class = "python"
reason = "Selected shell source"

[checks.parallel-variants]
adapter = "parallel_variants"
tier = 1
enforcement = "enforced"
min_family = 3
reasons.min_family = "require three variants in a family"
min_nodes = 20
reasons.min_nodes = "filter out the small fixture functions"
"""

_PYTHON = """\
def launch_{name}(runner, options):
    request = build_request(options, retries=2)
    result = runner.{call}("{name}", request)
    return finish(result, options)
"""

_ELISP = """\
(defun launch-{name} (runner options)
  (let* ((request (build-request options :retries 2))
         (result (funcall runner "{name}" request)))
    (finish result options)))
"""

_STAGES = ("check", "build", "ship")


class ParallelVariantsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file("empty.el", "\n")
        self.add_file("example.sh", "#!/bin/sh\nexit 0\n")

    def _add_python(self, names: tuple[str, ...], *, called_names: bool = False) -> None:
        for name in names:
            self.add_file(f"{name}.py", _PYTHON.format(name=name, call=name if called_names else "run"))

    def _findings(self, expected: int) -> list[dict[str, object]]:
        self.write_config(_POLICY)
        self.git("add", "-A")
        result, report = self.run_json("--only", "parallel-variants")
        self.assertEqual(result.returncode, expected, output(result))
        checked = self.check_by_id(report, "parallel-variants")
        self.assertEqual(checked["adapter"], "parallel_variants")
        self.assertEqual(checked["outcome"], "fail" if expected else "pass")
        self.assertEqual(report_rows(checked, "measurement", "not_measured"), [
            {"path": "example.sh", "reason": "bash: parallel variants not measured"},
        ])
        return report_rows(checked, "findings")

    def _assert_family(self, suffix: str) -> None:
        finding, = self._findings(1)
        locations = report_rows(finding, "locations")
        self.assertEqual(
            [(row["path"], row["start_line"]) for row in locations],
            [(f"{name}.{suffix}", 1) for name in sorted(_STAGES)],
        )
        measurement = report_object(finding, "measurement")
        self.assertEqual(measurement["literal_positions"], [2])
        message = report_text(measurement, "message")
        for name in _STAGES:
            self.assertIn(f"{name}.{suffix}:1", message)
        self.assertIn("one function", message)
        self.assertIn("table", message)

    def test_three_python_functions_form_one_family(self) -> None:
        self._add_python(_STAGES)
        self._assert_family("py")

    def test_two_python_functions_do_not_form_a_family(self) -> None:
        self._add_python(_STAGES[:2])
        self.assertEqual(self._findings(0), [])

    def test_different_called_names_do_not_form_a_family(self) -> None:
        self._add_python(_STAGES, called_names=True)
        self.assertEqual(self._findings(0), [])

    def test_family_below_min_nodes_is_excluded(self) -> None:
        for name in _STAGES:
            self.add_file(f"{name}.py", f"def launch_{name}():\n    return {name!r}\n")
        self.assertEqual(self._findings(0), [])

    def test_functions_in_test_files_are_excluded(self) -> None:
        for name in _STAGES:
            self.add_file(f"test_{name}.py", _PYTHON.format(name=name, call="run"))
        self.assertEqual(self._findings(0), [])

    def test_three_elisp_defuns_form_one_family(self) -> None:
        for name in _STAGES:
            self.add_file(f"{name}.el", _ELISP.format(name=name))
        self._assert_family("el")

    def test_missing_keys_are_configuration_errors(self) -> None:
        for declaration in ("min_family = 3", "min_nodes = 20"):
            with self.subTest(declaration=declaration):
                self.write_config(_POLICY.replace(declaration, ""))
                self.git("add", "-A")
                result = self.run_qg("check", "--only", "parallel-variants")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"checks.parallel-variants.{declaration.split()[0]}", output(result))
                self.assertIn("missing", output(result))
