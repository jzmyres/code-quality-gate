"""Exercise the shared shape rules through both additional language drivers."""
from __future__ import annotations

import json
import os
from dataclasses import replace
from unittest import mock

from support import (
    PYTHON_TEST_HEADER,
    FixtureCase,
    _FixtureSources,
    fixture_check,
    fixture_config,
    fixture_context,
    output,
    report_field,
    report_rows,
    report_text,
    shape_function,
)

from quality_gate import adapters, elisp_lang, languages, runner, shape, shell_lang
from quality_gate.files import SourceLanguage
from quality_gate.json_input import JsonObject
from quality_gate.languages import CallSite, FileIndex, FunctionShape
from quality_gate.policy import _ClassDef
from quality_gate.ratchet import FindingResult

__all__ = ()


ELISP_CASES = {
    "CPF": (
        """(defun measure (value)
  (when value 1) (when value 2) (when value 3)
  (when value 4) (when value 5) (when value 6))
(measure t)
""",
        """(defun measure (value) (step value) (when value 6))
(defun step (value)
  (when value 1) (when value 2) (when value 3)
  (when value 4) (when value 5))
(measure t)
""",
    ),
    "PTW-SU": ("", """(cl-defun shape--render (item) "Render ITEM." (format "%s" item))
(shape--render 1)
"""),
    "SCC": ("", """(defun scc-first () (scc--second))
(defun scc--second ()
  (when t 1) (when t 2) (when t 3) (when t 4) (when t 5) (when t 6)
  (scc--third))
(defmacro scc--third () 3)
(scc-first)
"""),
    "LTC": ("", """(defun ltc-first (item)
  (when item (+ item 1) (- item 2) (* item 3) (message "%s" item) (list item 5) (max item 6)))
(defun ltc-second (value)
  (when value (+ value 6) (- value 7) (* value 8) (message "%d" value) (list value 9) (max value 8)))
(ltc-first 1)
(ltc-second 2)
"""),
    "UNCALLED": ("", "(defmacro shape--forgotten () (list #'shape--forgotten))\n"),
    "clean": ("", "(defun export-value (item) (format \"%s\" item))\n"),
}

SHELL_CASES = {
    "CPF": (
        """measure() {
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
}
measure
""",
        """measure() {
    step
    if probe; then :; fi
}
step() {
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
}
measure
""",
    ),
    "PTW-SU": ("", 'render() { printf "%s" "$@"; }\nrender one\n'),
    "SCC": ("", """scc_first() { scc_second; }
scc_second() {
    if probe; then echo item; fi
    if probe; then echo item; fi
    if probe; then echo item; fi
    if probe; then echo item; fi
    if probe; then echo item; fi
    if probe; then echo item; fi
    scc_third
}
scc_third() { :; }
scc_first
"""),
    "LTC": ("", """ltc_first() {
    printf '%s' "$1"
    if test -n "$1"; then
        printf '%s' "$2"
    else
        printf '%s' "$3"
    fi
    printf '%s' "$1"
}
ltc_second() {
    printf '%d' "$2"
    if test -n "$2"; then
        printf '%d' "$3"
    else
        printf '%d' "$4"
    fi
    printf '%d' "$2"
}
ltc_first 1 2 3
ltc_second 1 2 3
"""),
    "UNCALLED": ("", "forgotten() { :; }\n"),
    "clean": ("", """export_value() { printf "%s" "$1"; }
export_value one
export_value two
render_dynamic() { printf "%s" "$@" "$suffix"; }
render_dynamic one
"""),
}


PYTHON_PROTOCOL_BASE = """\
from dataclasses import dataclass


@dataclass
class Names:
    value: str

    def label(self):
        return self.value


class Resource:
    def close(self):
        return None

    def release(self):
        return None


Names("a").label()
Resource().close()
"""

PYTHON_PROTOCOL_CASES = {
    "dataclass __post_init__": ("clean", PYTHON_PROTOCOL_BASE.replace(
        "    def label(self):\n",
        "    def __post_init__(self):\n        self.value.strip()\n\n    def label(self):\n",
    )),
    "class __enter__": ("clean", PYTHON_PROTOCOL_BASE.replace(
        "    def close(self):\n",
        "    def __enter__(self):\n        return self\n\n    def close(self):\n",
    )),
    "unused method": ("UNCALLED", PYTHON_PROTOCOL_BASE.replace(
        "    def close(self):\n",
        "    def _helper(self):\n        return self\n\n    def close(self):\n",
    )),
    "external base": ("clean", PYTHON_PROTOCOL_BASE + """
from ast import NodeVisitor

class Visitor(NodeVisitor):
    def visit_Constant(self, node):
        return node.value
"""),
    "repository base override": ("UNCALLED", PYTHON_PROTOCOL_BASE + """
class SpecialResource(Resource):
    def release(self):
        return 1
"""),
    "module-level __x__": ("UNCALLED", PYTHON_PROTOCOL_BASE + "\n\ndef __x__():\n    return 1\n"),
}


def shape_checks(adapter: str) -> str:
    return f"""
[checks.fixture-tests]
adapter = "tests"
[checks.fixture-tests.python]
run = ["{{python}}", "-m", "unittest"]
tests_pattern = '^Ran ([0-9]+) tests? in'

[checks.fixture-crap]
adapter = "crap"
requires = "fixture-tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"

[checks.fixture-crap.python]

[checks.shape]
adapter = "{adapter}"
scope = "changed"
base = "HEAD"
crap_check = "fixture-crap"
max_chain = 2
reasons.max_chain = "make the fixture chain exceed the cutoff"
"""


def word_functions(sources: languages.ShapeSources) -> dict[str, FileIndex[FunctionShape]]:
    """A test-only shape reader: each word in a file defines one function."""
    indexes: dict[str, FileIndex[FunctionShape]] = {}
    for path, content in sources.contents.items():
        text = (content if content is not None else (sources.root / path).read_bytes()).decode()
        source = "def {}():\n    return 1\n"
        functions = tuple(shape_function(source.format(word), path=path) for word in text.split())
        indexes[path] = FileIndex(functions, (), frozenset())
    return indexes


class SharedShapeTests(FixtureCase):
    def test_test_only_definitions_filter_by_subject_and_outside_uses(self) -> None:
        source = "sample.py"
        suite = "suite.py"
        helper = shape_function("def helper():\n    helper()\n", path=source)
        used = shape_function("def used():\n    pass\n", path=source)
        unused = shape_function("def unused():\n    pass\n", path=source)
        indexes: shape._ShapeIndexes[FunctionShape] = shape._ShapeIndexes({
            source: FileIndex((helper, used, unused), (
                CallSite("helper", "helper", source, 2, helper.identity),
            ), frozenset()),
            suite: FileIndex((), (), frozenset({"helper", "used"}), is_test=True),
            "consumer.py": FileIndex((), (), frozenset()),
        }, (CallSite("used", "used", "consumer.py", 1, None, definition=used.identity),))

        self.assertEqual(list(shape._test_only({source, suite}, indexes)), [(helper, suite)])
        self.assertEqual(list(shape._test_only({suite}, indexes)), [])

    def test_test_only_definitions_read_the_selected_files_and_their_suite(self) -> None:
        self.add_file("sample.py", "def helper():\n    return 1\n\n\ndef used():\n    return 2\n\n\nused()\n")
        self.add_file("suite.py", PYTHON_TEST_HEADER + (
            "from sample import helper\n\n\nclass Sample(unittest.TestCase):\n"
            "    def test_helper(self):\n        self.assertEqual(helper(), 1)\n"
        ))
        classes = {
            "source": _ClassDef("source", "Source", code=True),
            "suite": _ClassDef("suite", "Suite", code=True, test=True),
        }
        context = fixture_context(
            root=self.repo,
            check=fixture_check("test-only", "test_only"),
            config=replace(fixture_config(self.repo), classes=classes),
            sources=_FixtureSources(
                files=["sample.py", "suite.py"], classes={"sample.py": "source", "suite.py": "suite"},
            ),
        )
        reached = [(function.identity, test) for function, test in shape.test_only_definitions(context)]
        self.assertEqual(reached, [("sample.py:helper", "suite.py")])

    def test_current_indexes_include_references_from_other_classes(self) -> None:
        self.add_file("sample.py", "def helper():\n    return 1\n")
        self.add_file("consumer.py", "from sample import helper\ncallbacks = [helper]\n")
        check = fixture_check("shape", "shape")
        classes = {
            "selected": _ClassDef("selected", "Selected", code=True),
            "consumer": _ClassDef("consumer", "Consumer", code=True),
        }
        context = fixture_context(
            root=self.repo,
            check=check,
            config=replace(fixture_config(self.repo), classes=classes),
            sources=_FixtureSources(
                files=["sample.py"],
                inventory_files=["sample.py", "consumer.py"],
                classes={"sample.py": "selected", "consumer.py": "consumer"},
            ),
        )

        (subjects, indexes), = shape._current_shape_indexes(context)
        self.assertEqual(subjects, {"sample.py"})
        self.assertEqual(set(indexes), {"sample.py", "consumer.py"})
        self.assertEqual([function.name for function in indexes["sample.py"].functions], ["helper"])
        self.assertIn(("consumer.py", "helper"), {(site.path, site.name) for site in indexes.references})

    def test_shape_reads_a_language_registered_only_by_its_driver(self) -> None:
        path = "src/sample.lua"
        self.configure_shape("lua")
        self.commit_all("fixture base")
        self.add_file(path, "tick\n")
        config = adapters.load_config(self.repo)
        context = replace(
            fixture_context(
                root=self.repo,
                check=config.checks["shape"],
                config=config,
                sources=_FixtureSources(files=[path], inventory_files=[path], classes={path: "native"}),
            ),
            language_drivers={
                **adapters.language_drivers(),
                "lua": languages.Language(None, None, None, None, None, shape_facts=word_functions),
            },
        )

        result = shape._run_shape(context)

        self.assertEqual(report_field(result.measurement, int, "functions"), 1, result.measurement)
        subjects = [finding.subject for finding in result.findings if isinstance(finding, FindingResult)]
        self.assertEqual([subject.split(" ", 2)[:2] for subject in subjects], [["UNCALLED", f"{path}:tick"]])
        self.assertEqual(len(result.findings), 1)

    def test_a_file_without_a_language_is_not_read_as_python(self) -> None:
        path = "src/tool"
        code = self.read_file("quality-gate.toml")
        python_shape = code
        self.write_config(python_shape + shape_checks("shape") + f"""
[[rule]]
pattern = "{path}"
class = "python"
reason = "Suffixless source"
""")
        self.commit_all("fixture base")
        self.add_file(path, "def helper():\n    return 1\n")

        result, document = self.run_json("--only", "shape", env=self.default_tool_env())

        check = self.check_by_id(document, "shape")
        self.assertEqual(report_field(check, int, "measurement", "functions"), 0, output(result))
        self.assertEqual(report_rows(check, "findings"), [], output(result))
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": None, "driver": "shape_facts", "paths": [path]},
        ], output(result))

    def test_diff_lines_handles_unquoted_path_with_spaces(self) -> None:
        path = "src/local settings.py"
        self.add_file(path, "keep\nold\n")
        self.commit_all()
        self.add_file(path, "keep\nnew\n")

        diff = shape.diff_lines(self.repo, "HEAD")

        self.assertEqual(diff.added, {path: frozenset({2})})

    def configure_shape(self, suffix: str, *, adapter: str = "shape") -> None:
        code = self.read_file("quality-gate.toml")
        self.write_config(code + f"""
[classes.native]
code = true
description = "Native shape fixtures"

[[rule]]
pattern = "src/*.{suffix}"
class = "native"
reason = "Native source"

[[rule]]
pattern = "tests/*.{suffix}"
class = "native-suite"
reason = "Native suite"

[classes.native-suite]
code = true
test = true
description = "Native suite"
""" + shape_checks(adapter))

    def assert_rules(self, cases: dict[str, tuple[str, str]]) -> None:
        self.configure_shape("el")
        self.commit_all("base")
        self.assert_cases(
            "src/sample.el",
            {rule: (rule, before, after) for rule, (before, after) in cases.items()},
        )

    def assert_cases(self, path: str, cases: dict[str, tuple[str, str, str]]) -> None:
        for case, (rule, before, after) in cases.items():
            with self.subTest(case=case):
                self.add_file(path, before)
                self.git("add", "-A")
                self.git("commit", "-q", "--allow-empty", "-m", "fixture base")
                self.add_file(path, after)
                try:
                    result, document = self.run_json("--only", "shape", env=self.default_tool_env())
                    check = self.check_by_id(document, "shape")
                    expected = set() if rule == "clean" else {rule}
                    self.assertEqual(
                        {report_text(item, "measurement", "rule") for item in report_rows(check, "findings")},
                        expected, output(result),
                    )
                    self.assertEqual(check["outcome"], "pass" if rule == "clean" else "fail", output(result))
                    measured = report_field(check, int, "measurement", "functions")
                    self.assertGreater(measured, 0, output(result))
                finally:
                    self.git("checkout", "--", path)

    def assert_single_shape_run(self, expected: dict[str, str], functions: int) -> None:
        result, document = self.run_json("--only", "shape", env=self.default_tool_env())
        check = self.check_by_id(document, "shape")
        findings = report_rows(check, "findings")
        self.assertEqual({
            report_text(report_rows(item, "locations")[0], "path"): report_text(item, "measurement", "rule")
            for item in findings
        }, expected, output(result))
        self.assertEqual(len(findings), len(expected), output(result))
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertEqual(report_field(check, int, "measurement", "functions"), functions, output(result))

    def test_elisp_rules(self) -> None:
        self.configure_shape("el")
        self.add_file("tests/shape-suite.el", """\
(ert-deftest shape-exports ()
  (should (measure t))
  (should (scc-first))
  (should (ltc-first 1))
  (should (ltc-second 2))
  (should (export-value 1)))
""")
        self.add_file("src/cpf.el", ELISP_CASES["CPF"][0])
        self.commit_all("fixture base")
        for rule, (_, after) in ELISP_CASES.items():
            self.add_file(f"src/{rule.lower()}.el", after)

        self.assert_single_shape_run({
            "src/cpf.el": "CPF",
            "src/ptw-su.el": "PTW-SU",
            "src/scc.el": "SCC",
            "src/ltc.el": "LTC",
            "src/uncalled.el": "UNCALLED",
        }, 10)

    def test_lisp_suite_files_are_test_flagged_lisp_files(self) -> None:
        self.write_config(self.read_file("quality-gate.toml") + """
[classes.native]
code = true
description = "Native shape fixtures"

[[rule]]
pattern = "src/*.el"
class = "native"
reason = "Native source"

[[rule]]
pattern = "tests/*.el"
class = "native-suite"
reason = "Native suite"

[classes.native-suite]
code = true
test = true
description = "Native suite flagged as tests, naming no tests check"
""" + shape_checks("shape"))
        self.commit_all("fixture base")
        self.add_file("src/wrap.el", '(defun wrap-value (item) (format "%s" item))\n')
        self.add_file("tests/one.el", "(wrap-value 1)\n")
        self.add_file("tests/two.el", "(ert-deftest two-suite () (should t))\n")

        config = adapters.load_config(self.repo)
        context = fixture_context(
            root=self.repo,
            check=config.checks["shape"],
            config=config,
            sources=_FixtureSources(
                files=["src/wrap.el"],
                inventory_files=["src/wrap.el", "tests/one.el", "tests/two.el"],
                classes={
                    "src/wrap.el": "native",
                    "tests/one.el": "native-suite",
                    "tests/two.el": "native-suite",
                },
            ),
        )
        self.assertEqual(context.test_paths, frozenset({"tests/one.el", "tests/two.el"}))

        result, document = self.run_json("--only", "shape", env=self.default_tool_env())

        check = self.check_by_id(document, "shape")
        self.assertEqual(check["execution"], "completed", output(result))
        self.assertEqual(report_field(check, int, "measurement", "functions"), 1, output(result))
        rules = {report_text(item, "measurement", "rule") for item in report_rows(check, "findings")}
        self.assertEqual(rules, set(), output(result))

    def test_elisp_cpf_counts_value_references(self) -> None:
        self.assert_elisp_cpf_reference("#'my-tabs-update-tab-line")

    def test_elisp_cpf_counts_quoted_symbols(self) -> None:
        self.assert_elisp_cpf_reference("'my-tabs-update-tab-line")

    def test_elisp_cpf_ignores_bare_symbols(self) -> None:
        before, after = ELISP_CASES["CPF"]
        self.add_file("tests/shape-suite.el", "")
        hook = "(add-hook 'after-change-major-mode-hook my-tabs-update-tab-line)"
        source = after.replace("(step value)", f"(my-tabs-update-tab-line value) {hook}")
        source = source.replace("(defun step ", "(defun my-tabs-update-tab-line ")
        self.assert_rules({"CPF": (before, source)})

    def assert_elisp_cpf_reference(self, reference: str) -> None:
        before, after = ELISP_CASES["CPF"]
        self.add_file("tests/shape-suite.el", "")
        hook = f"(add-hook 'after-change-major-mode-hook {reference})"
        source = after.replace("(step value)", f"(my-tabs-update-tab-line value) {hook}")
        source = source.replace("(defun step ", "(defun my-tabs-update-tab-line ")
        self.assert_rules({"clean": (before, source)})

    def test_elisp_function_references_in_hooks(self) -> None:
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules({"clean": ("", """\
(defun refresh () (message "refresh")) (add-hook 'after-save-hook #'refresh)
(defun finish () (message "finish"))
(add-hook 'after-save-hook 'finish)
""")})

    def assert_elisp_references(self, source: str) -> None:
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules({"clean": ("", source)})

    def test_elisp_pcase_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-identity-p (value) (stringp value))
(pcase record (`(:identity ,(pred sample-identity-p)) t))
""")

    def test_elisp_quoted_table_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-port-p (value) (integerp value))
(defconst sample-fields '(("Port" (sample-port-p "an optional integer"))))
(funcall (caadr (assoc "Port" sample-fields)) port)
""")

    def test_elisp_quoted_project_hook_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-project (directory) (cons 'transient directory))
(let ((project-find-functions '(sample-project)))
  (project-current))
""")

    def test_elisp_menu_visibility_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-server-project-p () (file-remote-p default-directory))
(define-key map [server] '(menu-item "Server Terminal" sample-server
                                     :visible (sample-server-project-p)))
""")

    def test_elisp_string_reference_reaches_function_outside_its_body(self) -> None:
        source = """\
(defun sample-forgotten ()
  "Return sample-forgotten as a symbol."
  'sample-forgotten)
;; sample-forgotten
"""
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules({
            "UNCALLED": ("", source),
            "clean": ("", source + '(message "Run sample-forgotten now")\n'),
        })

    def test_removing_a_python_string_reference_orphans_an_elisp_definition(self) -> None:
        self.configure_shape("el")
        self.add_file("src/sample.el", "(defun sample-helper () 1)\n")
        self.add_file("tests/shape-suite.el", "")
        self.add_file("consumer.py", 'command = "(sample-helper)"\n')
        self.commit_all("fixture base")
        self.add_file("consumer.py", 'command = ""\n')

        self.assert_single_shape_run({"src/sample.el": "UNCALLED"}, 1)

    def test_python_protocol_method_is_not_uncalled(self) -> None:
        code = self.read_file("quality-gate.toml")
        python_shape = code
        self.write_config(python_shape + shape_checks("shape"))
        self.assert_cases("src/sample.py", {
            case: (rule, PYTHON_PROTOCOL_BASE, after) for case, (rule, after) in PYTHON_PROTOCOL_CASES.items()
        })

    def test_shell_rules(self) -> None:
        self.add_file("tests/shape-suite.sh", "#!/bin/bash\nsuite_setup\n")
        self.configure_shape("sh")
        for rule, (before, _) in SHELL_CASES.items():
            self.add_file(f"src/{rule.lower()}.sh", before)
        self.commit_all("fixture base")
        for rule, (_, after) in SHELL_CASES.items():
            self.add_file(f"src/{rule.lower()}.sh", after)

        self.assert_single_shape_run({
            "src/cpf.sh": "CPF",
            "src/ptw-su.sh": "PTW-SU",
            "src/scc.sh": "SCC",
            "src/ltc.sh": "LTC",
            "src/uncalled.sh": "UNCALLED",
        }, 11)

    def test_bash_expansion_does_not_use_a_function(self) -> None:
        self.add_file("tests/shape-suite.sh", "#!/bin/bash\nsuite_setup\n")
        self.configure_shape("sh")
        self.add_file("src/uncalled.sh", "")
        self.add_file("src/other.sh", "")
        self.commit_all("fixture base")
        self.add_file("src/uncalled.sh", "forgotten() { :; }\n")
        self.add_file("src/other.sh", 'echo "$forgotten"\n')
        self.assert_single_shape_run({"src/uncalled.sh": "UNCALLED"}, 1)

    def test_elisp_bare_symbol_does_not_use_a_function(self) -> None:
        self.add_file("tests/shape-suite.el", "")
        self.configure_shape("el")
        self.add_file("src/uncalled.el", "")
        self.add_file("src/other.el", "")
        self.commit_all("fixture base")
        self.add_file("src/uncalled.el", "(defun forgotten () nil)\n")
        self.add_file("src/other.el", "forgotten\n")
        self.assert_single_shape_run({"src/uncalled.el": "UNCALLED"}, 1)

    def test_shell_shape_records_top_level_values_and_expansions(self) -> None:
        fields = shell_lang._ShellFields("src/sample.sh", b"")
        reader = shell_lang._ShellShape(fields, {})
        call: JsonObject = {
            "Assigns": [{"Naked": False, "Name": {"Value": "sample"}, "Pos": {"Line": 2}}],
            "Args": [],
        }
        reader.record_values(call, shell_lang._SHELL_CALL, top=True)
        reader.record_values(call, shell_lang._SHELL_CALL, top=False)
        word_iter: JsonObject = {"Name": {"Value": "looped"}, "Pos": {"Line": 4}}
        reader.record_values(word_iter, "WordIter", top=True)
        expansion: JsonObject = {"Param": {"Value": "sample"}, "Pos": {"Line": 3}}
        reader.record_expansion(expansion, "ParamExp", ("src/sample.sh:run",))
        reader.record_expansion(expansion, "Literal", ())
        self.assertEqual(reader.values, [("", "sample"), ("", "looped")])
        self.assertEqual(
            [(site.name, site.namespace, site.enclosing) for site in reader.references],
            [("sample", "variable", ("src/sample.sh:run",))],
        )

    def test_shell_reader_uses_only_declared_suite_references(self) -> None:
        path = "suite.sh"
        content = {path: b"check_sample() { run sample; }\n"}
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.BASH)
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            unregistered = driver(languages.ShapeSources(self.repo, content))
            registered = driver(languages.ShapeSources(self.repo, content, suites=frozenset({path})))
        self.assertEqual(unregistered[path].tests, frozenset())
        self.assertIn("sample", registered[path].tests)
        self.assertTrue(registered[path].is_test)
        function: languages.FunctionShape = registered[path].functions[0]
        self.assertFalse(function.is_method)

    def test_shell_complexity_excludes_a_nonfinal_catch_all(self) -> None:
        path = "sample.sh"
        source = b"""sample() {
    if first; then :; elif second; then :; else :; fi
    first && second || third
    case $1 in *) :;; active|ready) :;; esac
}
"""
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.BASH)
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            index = driver(languages.ShapeSources(self.repo, {path: source}))[path]
        function, = index.functions
        self.assertEqual(function.cc, 6)

    def test_elisp_shape_reader_rejects_failed_and_malformed_reports(self) -> None:
        cases: tuple[tuple[list[object], str], ...] = (
            (["sample.el", None, None, None, "cannot read file", [], []], "sample.el: cannot read file"),
            (["sample.el", [], [], []], "invalid Emacs function shape file report"),
        )
        for report, message in cases:
            with self.subTest(report=report), self.assertRaisesRegex(ValueError, message):
                elisp_lang._elisp_shape_index(report, frozenset())

    def test_elisp_shape_reader_requires_one_report_per_source(self) -> None:
        path = "sample.el"
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.LISP)
        row: list[object] = [path, [], [], [], None, [], []]
        reports: tuple[list[list[object]], ...] = ([], [row, row], [["unrequested.el", *row[1:]]])
        for rows in reports:
            child = runner.RunResult(
                argv=(), execution="completed", returncode=0, stdout=json.dumps(rows).encode(),
            )
            with (
                self.subTest(rows=rows),
                mock.patch.object(elisp_lang, "run", return_value=child),
                self.assertRaisesRegex(ValueError, path),
            ):
                driver(languages.ShapeSources(self.repo, {path: b""}))

    def test_native_calls_can_follow_a_definition_on_the_same_line(self) -> None:
        cases = (
            (SourceLanguage.LISP, "sample.el", b"(defun sample () 1) (sample)\n"),
            (SourceLanguage.BASH, "sample.sh", b"sample() { :; }; sample\n"),
        )
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            for language, path, source in cases:
                with self.subTest(language=language):
                    driver = shape._shape_driver(adapters.language_drivers())(language)
                    index = driver(languages.ShapeSources(self.repo, {path: source}))[path]
                    function, = index.functions
                    calls = (site for site in index.calls if site.name == function.final_name)
                    self.assertTrue(any(shape._outside_sites(calls, function)))

    def test_old_adapter_name_is_unknown(self) -> None:
        self.configure_shape("sh", adapter="python_shape")
        result = self.run_qg("check", "--only", "shape")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("checks.shape.adapter: expected one of", output(result))
        self.assertIn("got str 'python_shape'", output(result))
