"""Exercise the shared shape rules through both additional language drivers."""
from __future__ import annotations

import json
from unittest import mock
from typing import override

from support import (
    FixtureCase,
    _FixtureSources,
    caller_environment,
    fixture_check,
    fixture_config,
    fixture_context,
    output,
    report_field,
    report_object,
    report_rows,
    report_text,
    shape_function,
)

from quality_gate import adapters, elisp_lang, files, languages, runner, shape, shell_lang
from quality_gate.files import SourceLanguage
from quality_gate.json_input import JsonObject
from quality_gate.languages import FileIndex, FunctionShape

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
    "RFB": ("", """(defun rfb-first (item)
  (when item (+ item 1) (- item 2) (* item 3) (message "%s" item) (list item 5) (max item 6)))
(defun rfb-second (value)
  (when value (+ value 6) (- value 7) (* value 8) (message "%d" value) (list value 9) (max value 8)))
(rfb-first 1)
(rfb-second 2)
"""),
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
    "RFB": ("", """rfb_first() {
    printf '%s' "$1"
    if test -n "$1"; then
        printf '%s' "$2"
    else
        printf '%s' "$3"
    fi
    printf '%s' "$1"
}
rfb_second() {
    printf '%d' "$2"
    if test -n "$2"; then
        printf '%d' "$3"
    else
        printf '%d' "$4"
    fi
    printf '%d' "$2"
}
rfb_first 1 2 3
rfb_second 1 2 3
"""),
    "clean": ("", """export_value() { printf "%s" "$1"; }
export_value one
export_value two
render_dynamic() { printf "%s" "$@" "$suffix"; }
render_dynamic one
"""),
}


def shape_checks(adapter: str) -> str:
    return f"""
[checks.fixture-tests]
adapter = "tests"
[checks.fixture-tests.python]
run = ["{{python}}", "-m", "unittest"]

[checks.fixture-crap]
adapter = "crap"

[checks.fixture-crap.python]

[checks.shape]
adapter = "{adapter}"
"""


def word_functions(sources: languages.ShapeSources) -> dict[str, FileIndex[FunctionShape]]:
    """A fixture shape reader: each word in a file defines one function."""
    indexes: dict[str, FileIndex[FunctionShape]] = {}
    for path, content in sources.contents.items():
        text = (content if content is not None else (sources.root / path).read_bytes()).decode()
        source = "def {}():\n    return 1\n"
        functions = tuple(shape_function(source.format(word), path=path) for word in text.split())
        indexes[path] = FileIndex(functions, (), frozenset())
    return indexes


class SharedShapeTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(mock.patch.object(shape, "DEFAULT_MAX_CHAIN", 2))

    def test_unused_definitions_read_the_selected_files_and_their_suite(self) -> None:
        self.add_file("sample.py", "def helper():\n    return 1\n\n\ndef used():\n    return 2\n\n\nused()\n")
        self.add_file("tests/test_sample.py", "from sample import helper\nhelper()\n")
        check = fixture_check("unused", "unused")
        context = fixture_context(
            root=self.repo,
            check=check,
            config=fixture_config(self.repo, checks={"unused": check}),
            sources=_FixtureSources(
                files=["sample.py"],
                inventory_files=["sample.py", "tests/test_sample.py"],
                classes={"sample.py": "python", "tests/test_sample.py": "python-test"},
            ),
        )
        try:
            found = [(function.name, test) for function, test in shape.unused_definitions(context)]
        except NotImplementedError as error:
            self.fail(f"shape does not implement unused_definitions: {error}")
        self.assertEqual(found, [("helper", "tests/test_sample.py")])

    def test_current_indexes_include_references_from_other_classes(self) -> None:
        self.add_file("sample.py", "def helper():\n    return 1\n")
        self.add_file("consumer.py", "from sample import helper\ncallbacks = [helper]\n")
        check = fixture_check("shape", "shape")
        context = fixture_context(
            root=self.repo,
            check=check,
            config=fixture_config(self.repo),
            sources=_FixtureSources(
                files=["sample.py"],
                inventory_files=["sample.py", "consumer.py"],
                classes={"sample.py": "python", "consumer.py": "bash"},
            ),
        )

        (subjects, indexes), = shape._current_shape_indexes(context)
        self.assertEqual(subjects, {"sample.py"})
        self.assertEqual(set(indexes), {"sample.py", "consumer.py"})
        self.assertEqual([function.name for function in indexes["sample.py"].functions], ["helper"])
        self.assertIn(("consumer.py", "helper"), {(site.path, site.name) for site in indexes.references})

    def test_a_file_without_a_language_is_not_read_as_python(self) -> None:
        path = "src/tool.lua"
        code = self.read_file("quality-gate.toml")
        python_shape = code
        self.write_config(python_shape + shape_checks("shape") + """
""")
        self.commit_all("fixture base")
        self.add_file(path, "def helper():\n    return 1\n")

        result, document = self.run_json("--only", "shape", env=self.default_tool_env())

        self.assertEqual(result.returncode, 1, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn(
            "inventory/unclassified-file: src/tool.lua: unclassified "
            "(programming language suffix .lua has no reader; move or rename it)",
            result.stderr,
        )
        check = self.check_by_id(document, "shape")
        self.assertEqual(report_field(check, int, "measurement", "functions"), 0, output(result))
        self.assertEqual(report_rows(check, "findings"), [], output(result))
        self.assertNotIn("missing_readers", report_object(check["measurement"]))

    def test_diff_lines_handles_unquoted_path_with_spaces(self) -> None:
        path = "src/local settings.py"
        self.add_file(path, "keep\nold\n")
        self.commit_all()
        self.add_file(path, "keep\nnew\n")

        diff = shape._diff_lines(self.repo, "HEAD")

        self.assertEqual(diff.added, {path: frozenset({2})})

    def configure_shape(self, suffix: str, *, adapter: str = "shape") -> None:
        code = self.read_file("quality-gate.toml")
        self.write_config(code + """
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
  (should (rfb-first 1))
  (should (rfb-second 2))
  (should (export-value 1)))
""")
        self.add_file("src/cpf.el", ELISP_CASES["CPF"][0])
        self.commit_all("fixture base")
        for rule, (_, after) in ELISP_CASES.items():
            self.add_file(f"src/{rule.lower()}.el", after)
        self.add_file("src/uncalled.el", "(defmacro shape--forgotten () (list #'shape--forgotten))\n")

        self.assert_single_shape_run({
            "src/cpf.el": "CPF",
            "src/ptw-su.el": "PTW-SU",
            "src/scc.el": "SCC",
            "src/rfb.el": "RFB",
        }, 10)

    def test_lisp_suite_files_are_test_flagged_lisp_files(self) -> None:
        self.write_config(self.read_file("quality-gate.toml") + """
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
                    "src/wrap.el": "lisp",
                    "tests/one.el": "lisp-test",
                    "tests/two.el": "lisp-test",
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

    def test_shell_rules(self) -> None:
        self.add_file("tests/shape-suite.sh", "#!/bin/bash\nsuite_setup\n")
        self.configure_shape("sh")
        for rule, (before, _) in SHELL_CASES.items():
            self.add_file(f"src/{rule.lower()}.sh", before)
        self.commit_all("fixture base")
        for rule, (_, after) in SHELL_CASES.items():
            self.add_file(f"src/{rule.lower()}.sh", after)
        self.add_file("src/uncalled.sh", "forgotten() { :; }\n")

        self.assert_single_shape_run({
            "src/cpf.sh": "CPF",
            "src/ptw-su.sh": "PTW-SU",
            "src/scc.sh": "SCC",
            "src/rfb.sh": "RFB",
        }, 11)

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
        with caller_environment(self.default_tool_env()):
            unregistered = driver(languages.ShapeSources(self.repo, content, python_import_roots=()))
            registered = driver(languages.ShapeSources(
                self.repo, content, python_import_roots=(), suites=frozenset({path}),
            ))
        self.assertEqual(unregistered[path].tests, frozenset())
        self.assertIn("sample", registered[path].tests)
        self.assertTrue(registered[path].is_test)
        function: languages.FunctionShape = registered[path].functions[0]
        self.assertFalse(function.is_method)

    def test_shell_literal_use_preserves_single_call_findings(self) -> None:
        self.configure_shape("sh")
        self.write_config(self.read_file("quality-gate.toml") + '\n[checks.unused]\nadapter = "unused"\n')
        self.commit_all("fixture base")
        self.add_file("src/sample.sh", """\
step() { :; }
cleanup() { :; }
install() { step; trap cleanup EXIT; }
run_step step
steps=(cleanup)
""")
        self.add_file("tests/shape-suite.sh", 'echo step "cleanup"\n')
        result, document = self.run_json("--only", "shape", "unused", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertCountEqual(
            [(row["rule"], report_text(row, "measurement", "name"))
             for check in ("shape", "unused")
             for row in report_rows(self.check_by_id(document, check), "findings")],
            [("shape/CPF", "step"), ("shape/CPF", "cleanup"), ("unused/definition", "install")],
        )

    def test_duplicate_definitions_keep_each_finding_with_its_line(self) -> None:
        self.configure_shape("shape")
        self.commit_all("fixture base")
        self.add_file(
            "src/dupes.py",
            "def same():\n    return 1\n\n\ndef same():\n    return 2\n\n\n"
            "def caller():\n    return same()\n",
        )
        self.add_file(
            "src/dupes.el",
            "(defun same () 1)\n(defun same () 2)\n(defun caller () (same))\n(caller)\n",
        )
        self.add_file(
            "src/dupes.sh", "same() { :; }\nsame() { :; }\ncaller() { same; }\ncaller\n",
        )
        result, document = self.run_json("--only", "shape", env=self.default_tool_env())
        check = self.check_by_id(document, "shape")
        self.assertEqual(check["outcome"], "fail", output(result))
        expected = {
            "src/dupes.py": {"src/dupes.py:same@1": 1, "src/dupes.py:same@5": 5},
            "src/dupes.el": {"src/dupes.el:same@1": 1, "src/dupes.el:same@2": 2},
            "src/dupes.sh": {"src/dupes.sh:same@1": 1, "src/dupes.sh:same@2": 2},
        }
        reported: dict[str, dict[str, int]] = {path: {} for path in expected}
        for row in report_rows(check, "findings"):
            helper = report_text(row, "measurement", "helper")
            location = report_rows(row, "locations")[-1]
            path = report_text(location, "path")
            self.assertTrue(report_text(row, "subject").startswith(f"CPF {helper} ->"))
            reported[path][helper] = report_field(location, int, "start_line")
        self.assertEqual(reported, expected, output(result))
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.BASH)
        with caller_environment(self.default_tool_env()):
            index = driver(languages.ShapeSources(
                self.repo, {"src/same-line.sh": b"same() { :; }; same() { :; }\n"},
                python_import_roots=(),
            ))["src/same-line.sh"]
        self.assertEqual(
            [function.identity for function in index.functions],
            ["src/same-line.sh:same@1#1", "src/same-line.sh:same@1#2"],
        )

    def test_same_line_lisp_definitions_keep_their_calls_and_references(self) -> None:
        path = "sample.el"
        source = b"(defun same () (first) #'alpha) (defun same () (second) #'beta)\n"
        index = elisp_lang.measure_shape_facts(languages.ShapeSources(
            self.repo, {path: source}, python_import_roots=(),
        ))[path]
        self.assertEqual(
            [(site.name, site.caller, site.enclosing) for site in (*index.calls, *index.references)],
            [
                (name, owner, (owner,)) for name, owner in (
                    ("first", "sample.el:same@1#1"), ("second", "sample.el:same@1#2"),
                    ("alpha", "sample.el:same@1#1"), ("beta", "sample.el:same@1#2"),
                )
            ],
        )

    def test_shell_complexity_excludes_a_nonfinal_catch_all(self) -> None:
        path = "sample.sh"
        source = b"""sample() {
    if first; then :; elif second; then :; else :; fi
    first && second || third
    case $1 in *) :;; active|ready) :;; esac
}
"""
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.BASH)
        with caller_environment(self.default_tool_env()):
            index = driver(languages.ShapeSources(self.repo, {path: source}, python_import_roots=()))[path]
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
                driver(languages.ShapeSources(self.repo, {path: b""}, python_import_roots=()))

    def test_native_calls_can_follow_a_definition_on_the_same_line(self) -> None:
        cases = (
            (SourceLanguage.LISP, "sample.el", b"(defun sample () 1) (sample)\n"),
            (SourceLanguage.BASH, "sample.sh", b"sample() { :; }; sample\n"),
        )
        with caller_environment(self.default_tool_env()):
            for language, path, source in cases:
                with self.subTest(language=language):
                    driver = shape._shape_driver(adapters.language_drivers())(language)
                    index = driver(languages.ShapeSources(
                        self.repo, {path: source}, python_import_roots=(),
                    ))[path]
                    function, = index.functions
                    calls = (site for site in index.calls if site.name == function.final_name)
                    self.assertTrue(any(shape._outside_sites(calls, function)))

    def test_old_adapter_name_is_unknown(self) -> None:
        self.configure_shape("sh", adapter="python_shape")
        result = self.run_qg("check", "--only", "shape")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("checks.shape.adapter: expected one of", output(result))
        self.assertIn("got str 'python_shape'", output(result))

    def test_shape_uses_indexed_lookup_matches_resolved_and_bare_keys(self) -> None:
        first = shape_function("def run():\n    return 1\n", path="a.py")
        second = shape_function("def run():\n    return 2\n", path="b.py")
        call_first = languages.CallSite(
            "run", "run", "caller.py", 10, "caller.py:main", definition=first.identity, namespace="module",
        )
        call_second = languages.CallSite(
            "run", "run", "caller.py", 11, "caller.py:main", definition=second.identity, namespace="module",
        )
        call_bare_name = languages.CallSite(
            "run", "run", "caller.py", 12, "caller.py:main", namespace="module",
        )
        ref_first = languages.CallSite(
            "run", "run", "caller.py", 14, "caller.py:main", definition=first.identity, namespace="module",
        )
        uses = shape._ShapeUses(
            calls={"run": (call_first, call_second, call_bare_name)},
            references={"run": (ref_first,)},
        )
        self.assertEqual(set(uses.calls_for(first)), {call_first, call_bare_name})
        self.assertEqual(set(uses.calls_for(second)), {call_second, call_bare_name})
        self.assertEqual(list(uses.references_for(first)), [ref_first])
        self.assertEqual(list(uses.references_for(second)), [])

    def test_longest_common_run_matches_exact_overlap_without_autojunk(self) -> None:
        repeated = ("x",) * 250 + ("a", "b", "c") + ("y",) * 10
        second = ("z",) * 5 + ("x",) * 250 + ("q",)
        self.assertEqual(shape._longest_common_run(repeated, second), 250)
        self.assertEqual(shape._longest_common_run((), repeated), 0)
        self.assertEqual(shape._longest_common_run(("a", "b"), ("a", "b")), 2)
        self.assertEqual(shape._longest_common_run(("a", "b", "c", "d"), ("x", "b", "c", "y")), 2)

    def test_split_reader_prefetch_chunk_batches_reads_and_falls_back_on_oversized(self) -> None:
        repository = files.Repository(self.repo)
        self.add_file("a.py", "def helper(x):\n    return x + 1\n")
        self.add_file("caller.py", "from a import helper\ndef main(x):\n    return helper(x)\n")
        self.commit_all()
        first, _ = repository.commit("HEAD")
        assert first is not None
        self.add_file("a.py", "def helper(x):\n    return x + 2\n")
        self.add_file("caller.py", "from a import helper\ndef main(x):\n    return helper(x) + 1\n")
        self.commit_all()
        second, _ = repository.commit("HEAD")
        assert second is not None
        self.add_file("b.py", "def other(x):\n    return x * 2\n")
        self.commit_all()
        third, _ = repository.commit("HEAD")
        assert third is not None
        config = adapters.load_config(self.repo)
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.PYTHON)
        context = adapters.AdapterContext(
            self.repo, config, next(iter(config.checks.values())), ["a.py", "b.py", "caller.py"],
            {"a.py": "python", "b.py": "python", "caller.py": "python"}, "check: shape", {},
            self.repo, files.DiffBaseOverride(), inventory_files=["a.py", "b.py", "caller.py"],
            language_drivers=adapters.language_drivers(),
        )
        reader = shape._SplitReader(repository, context, driver, "python", {first, second, third})
        traced = reader.trace_files((third, [shape._Trace("a.py", 1, "a.py:helper", "helper")]))
        self.assertIn(first, traced.origins)
        chunk = [
            (second, [shape._Trace("a.py", 1, "a.py:helper", "helper")]),
            (third, [shape._Trace("b.py", 1, "b.py:other", "other")]),
        ]
        prefetch = reader.prefetch_chunk(chunk)
        self.assertIn(second, prefetch.headers)
        self.assertIn(third, prefetch.headers)
        self.assertIn((second, "caller.py"), prefetch.blobs)
        self.assertEqual(
            reader.comparison(second, first, chunk[0][1], prefetch=prefetch),
            reader.comparison(second, first, chunk[0][1]),
        )
        with mock.patch.object(shape, "_MAX_BATCH_BLOB_BYTES", 4):
            oversized = reader.prefetch_chunk(chunk)
        self.assertIn("caller.py", oversized.oversized[second])
        self.assertEqual(
            reader.comparison(second, first, chunk[0][1], prefetch=oversized),
            reader.comparison(second, first, chunk[0][1]),
        )
        shape_reader = shape._ShapeReader(driver, frozenset(), ())
        with files.ReadRecord().complete(), files.ReadRecord.current().enable_read_only_caches():
            first_idx = shape_reader.read(self.repo, {"a.py": None})
            second_idx = shape_reader.read(self.repo, {"a.py": None})
            self.assertIs(first_idx, second_idx)
            historical_idx = shape_reader.read(self.repo, {"a.py": b"def helper(x):\n    return x\n"})
            self.assertIsNot(historical_idx, first_idx)
            files.ReadRecord.current().clear_caches()
            third_idx = shape_reader.read(self.repo, {"a.py": None})
            self.assertIsNot(third_idx, first_idx)

    def test_split_reader_skips_test_and_non_shebang_data_but_keeps_shebang_scripts(self) -> None:
        repository = files.Repository(self.repo)
        self.add_file("a.py", "def helper(x):\n    return x\n")
        self.add_file("data.json", '{"note": "helper"}\n')
        self.commit_all()
        first, _ = repository.commit("HEAD")
        assert first is not None
        self.add_file("a.py", "def helper(x):\n    return x + 1\n")
        self.add_file("tests/test_a.py", "from a import helper\nhelper(1)\n")
        self.add_file("data.json", '{"note": "helper", "pad": "' + "x" * 200 + '"}\n')
        self.add_file("bin/tool", "#!/usr/bin/env python3\nfrom a import helper\nhelper(1)\n")
        self.commit_all()
        second, _ = repository.commit("HEAD")
        assert second is not None
        config = adapters.load_config(self.repo)
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.PYTHON)
        context = adapters.AdapterContext(
            self.repo, config, next(iter(config.checks.values())), ["a.py", "bin/tool"],
            {"a.py": "python", "bin/tool": "python"}, "check: shape", {},
            self.repo, files.DiffBaseOverride(), inventory_files=["a.py", "bin/tool"],
            language_drivers=adapters.language_drivers(),
        )
        reader = shape._SplitReader(repository, context, driver, "python", {first, second})
        chunk = [(second, [shape._Trace("a.py", 1, "a.py:helper", "helper")])]
        prefetch = reader.prefetch_chunk(chunk)
        self.assertNotIn((second, "tests/test_a.py"), prefetch.blobs)
        self.assertIn((second, "bin/tool"), prefetch.blobs)
        old_paths, new_paths = reader.comparison(second, first, chunk[0][1], prefetch=prefetch)
        self.assertNotIn("tests/test_a.py", new_paths)
        self.assertNotIn("data.json", new_paths)
        self.assertIn("bin/tool", new_paths)
        self.assertEqual((old_paths, new_paths), reader.comparison(second, first, chunk[0][1]))
        with mock.patch.object(shape, "_MAX_OTHER_BLOB_BYTES", 16):
            oversized = reader.prefetch_chunk(chunk)
        self.assertIn("data.json", oversized.oversized[second])
        self.assertIn("bin/tool", oversized.oversized[second])
        self.assertEqual(
            reader.comparison(second, first, chunk[0][1], prefetch=oversized),
            (old_paths, new_paths),
        )

    def test_split_reader_batch_falls_back_per_commit_on_shallow_boundary(self) -> None:
        self.add_file("a.py", "def keep(x):\n    if x:\n        return 1\n    return 2\n")
        self.commit_all()
        self.add_file("b.py", "def boundary_fn(x):\n    return x\n")
        self.commit_all()
        boundary, _ = files.Repository(self.repo).commit("HEAD")
        assert boundary is not None
        self.add_file(
            "a.py",
            "def keep(x):\n    return _extracted(x)\n\n"
            "def _extracted(x):\n    if x:\n        return 1\n    return 2\n",
        )
        self.commit_all()
        tip, _ = files.Repository(self.repo).commit("HEAD")
        assert tip is not None
        shallow = self.base / "shallow-clone"
        self.git("clone", "--depth=2", self.repo.as_uri(), str(shallow))
        shallow_repo = files.Repository(shallow)
        config = adapters.load_config(shallow)
        driver = shape._shape_driver(adapters.language_drivers())(SourceLanguage.PYTHON)
        paths = ["a.py", "b.py"]
        context = adapters.AdapterContext(
            shallow, config, next(iter(config.checks.values())), paths,
            dict.fromkeys(paths, "python"), "check: shape", {},
            shallow, files.DiffBaseOverride(), inventory_files=paths,
            language_drivers=adapters.language_drivers(),
        )
        reader = shape._SplitReader(shallow_repo, context, driver, "python", {boundary, tip})
        chunk = [
            (boundary, [shape._Trace("b.py", 1, "b.py:boundary_fn", "boundary_fn")]),
            (tip, [shape._Trace("a.py", 4, "a.py:_extracted", "_extracted")]),
        ]
        with self.assertRaises(files.GitInspectionError):
            reader.prefetch_chunk(chunk)
        history = reader.batch(chunk)
        self.assertEqual([item.commit for item in history.missing], [boundary])
        self.assertEqual(len(history.splits), 1)
        self.assertEqual(history.splits[0].commit, tip)
        self.assertEqual(history.splits[0].caller, "a.py:keep")
