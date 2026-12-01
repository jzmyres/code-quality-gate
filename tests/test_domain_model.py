"""Exercise domain-model findings through the gate command and language readers."""

from unittest import mock

from support import report_text
from support import BASE_CONFIG, FixtureCase, output, report_rows, report_value

from quality_gate import comments, domain_model, elisp_lang, python_lang

__all__ = ()

CHECK = "domain_model"
CONFIG = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["{CHECK}"]').replace(
    'pattern = "*.py"', 'pattern = "[as]*"',
) + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
tier = 1
enforcement = "advisory"
"""


class DomainModelTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)

    def measure(self, outcome: str) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["execution"], "completed")
        self.assertEqual(check["outcome"], outcome)
        self.assertTrue(check["satisfied"])
        self.assertEqual(check["enforcement"], "advisory")
        return check

    def test_data_clump_names_all_functions_across_files(self) -> None:
        self.add_file("sample.py", """\
def build(city, state, postcode): pass
async def load(postcode, city, state): pass
""")
        self.add_file("sample_other.py", """\
def store(state, postcode, city): pass
def validate(city, *, postcode, state): pass
""")
        self.add_file("sample.el", "(defun sample-show (postcode state city) city)\n")
        check = self.measure("fail")
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["kind"], "data_clump")
        self.assertEqual(finding["parameters"], ["city", "postcode", "state"])
        self.assertEqual(finding["functions"], [
            {"path": "sample.el", "line": 1, "name": "sample-show"},
            {"path": "sample.py", "line": 1, "name": "build"},
            {"path": "sample.py", "line": 2, "name": "load"},
            {"path": "sample_other.py", "line": 1, "name": "store"},
            {"path": "sample_other.py", "line": 2, "name": "validate"},
        ])
        self.assertEqual(len(report_rows(finding, "locations")), 5)
        self.assertEqual(report_value(check, "measurement", "counts", "data_clump"), 1)

    def test_data_clump_near_misses(self) -> None:
        self.add_file("sample.py", """\
def first(city, state, postcode): pass
def second(postcode, city, state): pass
def different(city, region, postcode): pass
def one(start, end): pass
def two(end, start): pass
def three(start, end): pass
""")
        self.assertEqual(self.measure("pass")["findings"], [])

    def test_elisp_data_clump_counts_names_only(self) -> None:
        self.add_file("sample.el", """\
(defun sample-first (city &optional state postcode country) city)
(cl-defun sample-second (state &key ((:zip postcode) nil) city country) state)
(defun sample-third (postcode country city &rest state) country)
""")
        finding, = report_rows(self.measure("fail"), "findings")
        self.assertEqual(finding["kind"], "data_clump")
        self.assertEqual(finding["parameters"], ["city", "country", "postcode", "state"])
        self.assertEqual([function["name"] for function in report_rows(finding, "functions")],
                         ["sample-first", "sample-second", "sample-third"])

    def test_primitive_heavy_signature(self) -> None:
        self.add_file("sample.py", """\
class Renderer:
    async def render(text: str, /, size: int, *, zoom: float, visible: bool, label): pass
def boundary(text: "str", count: builtins.int, *enabled: bool, **label): pass
""")
        check = self.measure("fail")
        first, second = report_rows(check, "findings")
        self.assertEqual(first["kind"], "primitive_heavy_signature")
        self.assertEqual(first["functions"], [
            {"path": "sample.py", "line": 2, "name": "Renderer.render"},
        ])
        self.assertEqual(first["parameters"], ["text", "size", "zoom", "visible", "label"])
        self.assertEqual(second["parameters"], ["text", "count", "enabled", "label"])
        self.assertEqual(report_value(check, "measurement", "counts", "primitive_heavy_signature"), 2)

    def test_primitive_heavy_near_misses(self) -> None:
        self.add_file("sample.py", """\
from dataclasses import dataclass
@dataclass
class Address:
    city: str
def render(home: Address, work: Address, billing: Address, label: str): pass
def store(home: Address, work: Address, billing: Address): pass
def batches(items: list[Address], city: str, state: str, postcode: int): pass
def short(city: str, state: str, postcode: int): pass
""")
        self.assertEqual(self.measure("pass")["findings"], [])

    def test_shell_reports_not_measured(self) -> None:
        self.add_file("sample.sh", "sample() { printf '%s' 1; }\n")
        self.add_file("sample.el", "(defun sample-wide (a b c d) a)\n")
        check = self.measure("pass")
        self.assertEqual(check["findings"], [])
        self.assertEqual(report_rows(check, "measurement", "not_measured"), [
            {"path": "sample.sh", "reason": "bash: domain model not measured"},
        ])

    def test_reader_failure_names_each_file(self) -> None:
        self.add_file("sample.py", "def incomplete(")
        self.add_file("sample.el", "(defun incomplete (")
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertIn("checks", report, output(result))
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["execution"], "error")
        self.assertIn("cannot read sample.py", report_text(check, "reason"))
        self.assertIn("cannot read sample.el", report_text(check, "reason"))


class DomainModelReaderTests(FixtureCase):
    def test_python_file_honors_encoding_cookie(self) -> None:
        path = "sample.py"
        content = "# coding: latin-1\ndef caf\u00e9(city, state, postcode): pass\n"
        source = self.add_file(path, content.encode("latin-1"))
        function = domain_model.Function(path, 2, "caf\u00e9")
        self.assertEqual(python_lang._python_domain_file(source, path), [
            domain_model.Signature(function, ("city", "state", "postcode")),
        ])

    def test_python_driver_reads_only_requested_files_and_keeps_signatures_after_error(self) -> None:
        self.add_file("broken.py", "def incomplete(")
        self.add_file("sample.py", "def render(text, size, zoom, visible): pass\n")
        source = comments.CommentSource(self.repo, mock.Mock(), lambda budget: budget, "emacs", 30)
        signatures, errors = python_lang.measure_domain_model(source, ["sample.py"])
        self.assertEqual(signatures, [
            domain_model.Signature(
                domain_model.Function("sample.py", 1, "render"), ("text", "size", "zoom", "visible"),
                primitive_heavy=True,
            ),
        ])
        self.assertEqual(errors, [])

        mixed_signatures, errors = python_lang.measure_domain_model(source, ["broken.py", "sample.py"])
        self.assertEqual(mixed_signatures, signatures)
        error, = errors
        self.assertEqual(error.path, "broken.py")
        self.assertIn("cannot read broken.py", error.text)

    def test_elisp_driver_excludes_aux_bindings_and_preserves_rest(self) -> None:
        path = "sample.el"
        parameters = [("city", "required"), ("places", "&rest"), ("local", "&aux")]
        reports = {path: ([(3, "function", "sample-show", parameters)], None)}
        source = comments.CommentSource(self.repo, mock.Mock(), lambda budget: budget, "emacs", 30)
        with mock.patch.object(elisp_lang, "_generality_elisp_reports", return_value=reports):
            signatures, errors = elisp_lang.measure_domain_model(source, [path])
        self.assertEqual(signatures, [
            domain_model.Signature(domain_model.Function(path, 3, "sample-show"), ("city", "places")),
        ])
        self.assertEqual(errors, [])
