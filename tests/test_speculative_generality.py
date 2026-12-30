"""Exercise speculative-generality reporting through the gate command."""

import ast
import unittest
from pathlib import Path
from unittest import mock

from support import (
    PARTIAL_EXIT,
    assert_excluded_ledger_row, only_finding, report_object, report_rows, report_text,
    report_value,
)
from support import syntax_node
from support import GATE, FixtureCase, output
from support_speculative_generality import CHECK, CONFIG
from typing import override

from quality_gate import elisp_lang, python_lang, speculative_generality as generality

__all__ = ()


class SpeculativeGeneralityTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)

    def run_generality(self, code: int) -> tuple[dict[str, object], str]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        if result.returncode != code:
            self.fail(output(result))
        return self.check_by_id(report, CHECK), result.stderr

    def measure(self, code: int) -> dict[str, object]:
        check, _ = self.run_generality(code)
        self.assertEqual(check["satisfied"], code == PARTIAL_EXIT)
        return check

    def assert_unmeasured(self, reasons: dict[str, str]) -> None:
        measurement = report_value(self.measure(PARTIAL_EXIT), "measurement")
        self.assertEqual(report_value(measurement, "findings"), [])
        self.assert_reasons(measurement, reasons)

    def assert_reasons(self, measurement: object, reasons: dict[str, str]) -> None:
        self.assertEqual(
            {row["definition"]: row["reason"] for row in report_rows(measurement, "not_measured")},
            reasons,
        )

    def assert_finding(self, path: str, source: str, kind: str, definition: str, subject: str = "") -> None:
        self.add_file(path, source)
        check = self.measure(1)
        row = {"path": path, "line": 2, "kind": kind, "definition": definition}
        if subject:
            row["subject"] = subject
        self.assertEqual(report_value(check, "measurement", "findings"), [row])
        finding = only_finding(check)
        self.assertEqual(finding["measurement"], row)

    def test_python_constant_across_files(self) -> None:
        self.add_file("sample_calls.py", "import sample as lib\nlib.render(width=3)\n")
        self.assert_finding("sample.py", "\ndef render(width): pass\nrender(3)\n",
                            "constant_argument", "render", "width")

    def test_python_single_call_constant_argument_is_not_a_finding(self) -> None:
        self.add_file("sample.py", "\ndef render(width): pass\nrender(3)\n")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_python_unused_keyword_default(self) -> None:
        self.assert_finding("sample.py", "\ndef render(*, width=3): pass\nrender()\n",
                            "unused_default", "render", "width")

    def test_violation_is_a_finding(self) -> None:
        self.add_file("sample.py", "\ndef render(*, width=3): pass\nrender()\n")
        check, stderr = self.run_generality(1)
        finding = only_finding(check)
        self.assertEqual(finding["locations"], [{"path": "sample.py", "start_line": 2, "end_line": 2}])
        self.assertEqual(report_text(finding, "measurement", "kind"), "unused_default")
        self.assertIn("at sample.py:2", stderr)

    def test_python_callback_signature_is_not_speculative(self) -> None:
        self.add_file("sample_impl.py", """\
def render(event, *, options=None): pass
def refresh(event): pass
class Renderer:
    def draw(self, event): pass
""")
        self.add_file("sample.py", """\
from sample_impl import Renderer, refresh, render
renderer = Renderer()
register(render, renderer.draw)
(lambda *, refresh=refresh: register(refresh))()
render("done")
refresh("done")
renderer.draw("done")
""")
        self.assert_unmeasured({
            "refresh": "function value reference",
            "render": "function value reference",
            "Renderer.draw": "function value reference",
        })

    def test_python_single_entry_lookup(self) -> None:
        self.assert_finding("sample.py", '\nhandlers = {"x": print}\nhandlers.get("x")\n',
                            "single_entry_dispatch", "handlers")

    def test_python_single_implementation(self) -> None:
        for header in ("from abc import ABC as Parent; import abc",
                       "from typing import Protocol as Parent", "Parent = object"):
            with self.subTest(header=header):
                source = f"{header}\nclass Base(Parent): pass\nclass Only(Base): pass\n"
                self.assert_finding("sample.py", source, "single_implementation", "Base")

    def test_python_protocol_structural_implementation(self) -> None:
        source = """from typing import Protocol
class Renderer(Protocol):
    def render(self): ...
class One:
    def render(self): pass
renderer: Renderer = One()
"""
        self.assert_finding("sample.py", source, "single_implementation", "Renderer")
        self.add_file("sample.py", source + """
class Two:
    def render(self): pass
another: Renderer = Two()
""")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def method_call_findings(self, base: str, code: int) -> list[dict[str, object]]:
        self.add_file("sample.py", f"""from typing import Protocol
class Config({base}):
    def get(self, name: str) -> str: ...
def use(config: Config) -> str:
    config.get("depth")
    return config.get("depth")
""")
        return report_rows(report_value(self.measure(code), "measurement"), "findings")

    def test_protocol_method_parameters_are_not_judged(self) -> None:
        self.assertEqual(self.method_call_findings("Protocol", PARTIAL_EXIT), [])

    def test_plain_class_method_with_one_constant_argument_is_still_judged(self) -> None:
        self.assertEqual(self.method_call_findings("object", 1), [{
            "path": "sample.py", "line": 3, "kind": "constant_argument",
            "definition": "Config.get", "subject": "name",
        }])

    def test_python_near_misses(self) -> None:
        self.add_file("sample.py", """
def render(width, /, *, depth=1): pass
render(3)
render(4, depth=2)
class Base: pass
class First(Base): pass
class Second(Base): pass
handlers = {"x": print, "y": print}
handlers["x"]
metadata = {"x": 1}
metadata["y"] = 2
""")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def assert_entry_point_is_measured(
        self, path: str, definition: str, reasons: dict[str, str],
    ) -> None:
        measurement = report_value(self.measure(1), "measurement")
        self.assertEqual(
            [(row["definition"], row["kind"]) for row in report_rows(measurement, "findings")],
            [(definition, "unused_default")],
        )
        self.assert_reasons(measurement, reasons)
        self.write_config(CONFIG + f'public_entry_points = ["{path}:{definition}"]\n')
        result, report = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(f"checks.{CHECK}.public_entry_points: unknown key", report_text(report, "error"))

    def test_python_unmeasured(self) -> None:
        self.add_file("sample.py", """
class PublicType: pass
def unused(value=1): pass
def public(value=1): pass
def spread(value=1): pass
def named(value=1): pass
def invalid(value): pass
public()
spread()
spread(*items)
named(**options)
invalid()
""")
        self.assert_entry_point_is_measured("sample.py", "public", {
            "unused": "no resolved call sites",
            "spread": "unpacked arguments",
            "named": "unpacked arguments",
            "invalid": "unresolved argument binding",
        })

    def test_python_scopes_and_methods(self) -> None:
        self.add_file("sample_impl.py", """
class Renderer:
    async def render(self, value, /, *args, color=None, **options): pass
    @staticmethod
    def static(value): pass
    @classmethod
    def create(cls, value): pass
""")
        self.add_file("sample.py", """
from sample_impl import Renderer as Render
renderer = Render()
renderer.render(1, color=2)
Render.render(renderer, 2)
Render.static(1)
Render.static(2)
Render.create(1)
Render.create(2)
def run(callback):
    callback()
    def nested(width=1): pass
    nested()
    nested(2)
run(Render)
dynamic = [1, 2]
seen = {item for item in dynamic if item > 1}
mapped = {item: item for item in seen}
flattened = [item for group in (seen,) for item in group]
converted = lambda item: bool(item)
""")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_python_computed_target_and_nonliteral_argument(self) -> None:
        self.add_file("sample.py", """
def spread(value=1): pass
def render(value): pass
spread()
target = spread if flag else other
target(*items)
render(size())
handlers = {"x": print}
"x" in handlers
""")
        measurement = report_value(self.measure(1), "measurement")
        self.assertEqual(
            [row["kind"] for row in report_rows(measurement, "findings")], ["single_entry_dispatch"]
        )
        self.assertEqual(
            [row["reason"] for row in report_rows(measurement, "not_measured")], ["computed call target"]
        )

    def test_python_global_and_nonlocal_calls(self) -> None:
        self.add_file("sample.py", """
def render(argument): pass
def outer():
    width = 3
    def call():
        global render
        nonlocal width
        render(width)
    call()
outer()
""")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_elisp_constant_across_files(self) -> None:
        self.add_file("sample-calls.el", "(sample-render 3)\n")
        self.assert_finding("sample.el", "\n(defun sample-render (width) width)\n(sample-render 3)\n",
                            "constant_argument", "sample-render", "width")

    def test_elisp_single_call_constant_argument_is_not_a_finding(self) -> None:
        self.add_file("sample.el", "\n(defun sample-render (width) width)\n(sample-render 3)\n")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_elisp_call_head_positions_are_per_file(self) -> None:
        self.add_file("first.el", "(render 3)\n")
        self.add_file("second.el", " width\n")
        source = generality.Source(self.repo, lambda budget: budget, 30, (), ())
        reports = elisp_lang._generality_elisp_reports(source, ["first.el", "second.el"])
        self.assertEqual(elisp_lang._form_rows(reports, "first.el"), [[1, "call", "render", ["3"], [None]]])
        self.assertEqual(elisp_lang._form_rows(reports, "second.el"), [[1, "reference", "width"]])

    def test_elisp_direct_call_constant_survives_comments_and_strings(self) -> None:
        source = """
(defun sample-render (width) width)
;; sample-render is called directly.
(message "sample-render")
(sample-render 3)
(sample-render 3)
"""
        self.assert_finding("sample.el", source, "constant_argument", "sample-render", "width")
        self.add_file("sample.el", source + "(register-callback 'sample-render)\n")
        self.assert_unmeasured({"sample-render": "function value reference"})

    def test_elisp_revert_callback_signature_is_not_speculative(self) -> None:
        self.add_file("sample.el", """\
(defun sample-refresh (&optional _ignore-auto _noconfirm) (revert-buffer))
(setq-local revert-buffer-function #'sample-refresh)
(sample-refresh)
""")
        self.assert_unmeasured({"sample-refresh": "function value reference"})

    def test_elisp_process_sentinel_signature_is_not_speculative(self) -> None:
        self.add_file("sample.el", """\
(defun sample-sentinel (process _event) (process-status process))
(make-process :name "sample" :command command :sentinel #'sample-sentinel)
(sample-sentinel process "finished")
""")
        self.assert_unmeasured({"sample-sentinel": "function value reference"})

    def test_elisp_display_buffer_action_signature_is_not_speculative(self) -> None:
        self.add_file("sample.el", """\
(defun sample-display (buffer _alist) (get-buffer-window buffer))
(display-buffer buffer '(sample-display))
(sample-display buffer nil)
""")
        self.assert_unmeasured({"sample-display": "function value reference"})

    def test_elisp_button_action_signature_is_not_speculative(self) -> None:
        self.add_file("sample.el", """\
(defun sample-close (&optional button) (button-get button 'target))
(insert-text-button "Close" 'action #'sample-close)
(sample-close)
""")
        self.assert_unmeasured({"sample-close": "function value reference"})

    def test_elisp_file_notify_callback_signature_is_not_speculative(self) -> None:
        self.add_file("sample.el", """\
(defun sample-file-watch (file flags callback) (list file flags callback))
(advice-add 'file-notify-add-watch :around 'sample-file-watch)
(sample-file-watch "sample.el" '(change) #'ignore)
""")
        self.assert_unmeasured({"sample-file-watch": "function value reference"})

    def test_elisp_optional_and_keyword_defaults(self) -> None:
        for declaration in ("defun sample-render (&optional width)",
                            "cl-defun sample-render (&key (width 3))"):
            with self.subTest(declaration=declaration):
                self.assert_finding("sample.el", f"\n({declaration} width)\n(sample-render)\n",
                                    "unused_default", "sample-render", "width")

    def add_settings(self, source: str) -> None:
        self.write_config(CONFIG + """
settings_files = ["custom.toml"]

""")
        self.add_file("custom.toml", source)

    def test_elisp_defcustom_given_only_default(self) -> None:
        self.add_file("sample-calls.el", "(setq-default sample-width 3)\n")
        self.add_settings("(custom-set-variables '(sample-width 3))\n")
        self.assert_finding("sample.el", '\n(defcustom sample-width 3 "Width.")\n',
                            "unchanged_defcustom", "sample-width")

    def test_elisp_single_entry_lookup(self) -> None:
        for value, lookup in (("'((x . message))", "(assq 'x sample-table)"),
                              ("'(:x message)", "(plist-get sample-table :x)")):
            with self.subTest(lookup=lookup):
                self.assert_finding("sample.el", f"\n(defvar sample-table {value})\n{lookup}\n",
                                    "single_entry_dispatch", "sample-table")

    def test_elisp_declaration_is_not_a_second_binding(self) -> None:
        self.assert_finding("sample.el", "\n(defvar sample-table '((x . message)))\n(assq 'x sample-table)\n"
                            "(defvar sample-table)\n", "single_entry_dispatch", "sample-table")

    def test_elisp_single_implementation(self) -> None:
        for definitions in ("(cl-defgeneric sample-render (value))\n"
                            "(cl-defmethod sample-render ((value string)) value)",
                            "(defclass sample-base () ())\n(defclass sample-leaf (sample-base) ())"):
            with self.subTest(definitions=definitions):
                self.assert_finding("sample.el", "\n" + definitions + "\n", "single_implementation",
                                    "sample-render" if "generic" in definitions else "sample-base")

    def test_elisp_near_misses_and_settings_file(self) -> None:
        self.add_settings("(customize-set-variable 'sample-width 4)\n")
        self.add_file("sample.el", """
(cl-defun sample-render (width &key depth) (list width depth))
(sample-render 3)
(sample-render 4 :depth 2)
(defcustom sample-width 3 "Width.")
(defcustom sample-height 3 "Height.")
(setq sample-height 4)
(cl-defgeneric sample-other (value))
(cl-defmethod sample-other ((value string)) value)
(cl-defmethod sample-other ((value integer)) value)
(defclass sample-base () ())
(defclass sample-first (sample-base) ())
(defclass sample-second (sample-base) ())
(defvar sample-table '((a . 1) (b . 2)))
(assq 'a sample-table)
""")
        self.assertEqual(report_value(self.measure(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_elisp_unmeasured(self) -> None:
        self.add_file("sample.el", """
(defun sample-unused (&optional width) width)
(defun sample-public (&optional width) width)
(defun sample-apply (&optional width) width)
(defun sample-funcall (&optional width) width)
(sample-public)
(sample-apply)
(sample-funcall)
(apply (if flag #'sample-apply #'message) args)
(funcall (if flag #'sample-funcall #'message) 3)
""")
        self.assert_entry_point_is_measured("sample.el", "sample-public", {
            "sample-unused": "no resolved call sites",
            "sample-apply": "computed call target",
            "sample-funcall": "computed call target",
        })

    def test_elisp_literal_apply_and_lookup(self) -> None:
        self.add_file("sample.el", """
(cl-defun sample-render (&key ((:size width) 3)) width)
(apply #'sample-render (list :size 4))
""")
        self.assert_unmeasured({"sample-render": "function value reference"})
        self.assert_finding("sample.el", """
(let ((table '((x . 1)))) (assq 'x table) (assq 'x table))
""", "single_entry_dispatch", "table")

    def test_elisp_bound_computed_target_and_unknown_arguments(self) -> None:
        self.add_file("sample.el", """
(defun sample-spread (&optional width) width)
(defun sample-apply (&optional width) width)
(defun sample-unknown () nil)
(defun sample-required (value) value)
(cl-defmacro sample-destructure (((first) other)) first)
(cl-defun sample-key (&key width) width)
(sample-spread)
(sample-apply)
(sample-key computed 3)
(sample-unknown 5)
(sample-required)
(sample-destructure data)
(let ((target #'sample-spread)) (funcall target args))
(apply #'sample-apply args)
(funcall (get-function))
""")
        self.assert_unmeasured(
            {
                "sample-spread": "computed call target",
                "sample-apply": "unpacked arguments",
                "sample-key": "unresolved argument binding",
                "sample-unknown": "unresolved argument binding",
                "sample-required": "unresolved argument binding",
                "sample-destructure": "unresolved argument binding",
                "<call>": "computed call target",
            },
        )

    def test_shell_is_excluded_without_a_reader(self) -> None:
        self.add_file("sample.sh", "sample() { printf '%s' 1; }\n")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(report, CHECK)
        self.assertEqual((check["outcome"], check["reason"]), ("pass", None))
        self.assertEqual(report_value(check, "measurement", "findings"), [])
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))
        assert_excluded_ledger_row(self, report, CHECK, "bash", ["sample.sh"])

    def test_unreadable_input_is_a_check_failure(self) -> None:
        self.add_file("sample.py", "def incomplete(")
        check = self.measure(1)
        self.assertEqual(check["outcome"], "error")
        error = report_text(check, "diagnostics", "error")
        self.assertIn("cannot read sample.py", error)
        self.assertEqual(check["reason"], error)


class PythonGeneralityIndexTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        self.path = "sample.py"
        self.index = python_lang._GeneralityPython(
            generality.Source(GATE, lambda budget: budget, 30, (), ())
        )
        self.tree = ast.parse("""
from typing import Protocol
class Renderer(Protocol): pass
class Canvas:
    def draw(self, color): pass
canvas: Renderer = Canvas()
def render(width=1): pass
def paint(width=1): pass
target = render if ready else paint
handlers = {"draw": render}
""")
        self.index.register_module(self.path, self.tree)
        self.scope = self.index.scope
        self.renderer = syntax_node(self.tree.body[1], ast.ClassDef)
        self.canvas = syntax_node(self.tree.body[2], ast.ClassDef)
        self.render = syntax_node(self.tree.body[4], ast.FunctionDef)
        self.paint = syntax_node(self.tree.body[5], ast.FunctionDef)
        method, = self.canvas.body
        self.draw = syntax_node(method, ast.FunctionDef)
        self.result = generality.Measurement()
        self.index.collect(self.result)

    def test_lexical_scope_skips_class_bindings(self) -> None:
        method_scope = self.index.scopes[self.draw]
        self.assertIs(method_scope.lexical_parent(), self.scope)
        receiver = self.index._parameter_type(method_scope, self.draw.args.args[0], frozenset())
        assert isinstance(receiver, python_lang._GeneralityInstance)
        self.assertIs(receiver.cls, self.canvas)

    def test_attribute_resolves_a_bound_method(self) -> None:
        attribute = syntax_node(ast.parse("canvas.draw", mode="eval").body, ast.Attribute)
        self.index.walk(attribute)
        self.assertIn((self.scope, attribute), self.index.value_references)
        self.assertIs(self.index._attribute(self.scope, attribute, frozenset()), self.draw)
        self.assertIs(self.index._resolve_node(self.scope, attribute, frozenset()), self.draw)
        self.assertFalse(self.index._unbound_method(self.scope, self.draw, attribute))
        signature = self.index._call_signature(self.scope, self.draw, attribute)
        self.assertEqual(tuple(signature.parameters), ("color",))

    def test_indexes_functions_and_scope_declarations(self) -> None:
        outer = syntax_node(ast.parse("""
def outer():
    saved = 0
    def inner(callback):
        global render
        nonlocal saved
""").body[0], ast.FunctionDef)
        self.index._visit_function(outer)
        node = syntax_node(outer.body[1], ast.FunctionDef)
        scope = self.index.scopes[node]
        self.assertIn("callback", scope.bindings)
        self.assertEqual(scope.globals, {"render"})
        self.assertEqual(scope.nonlocals, {"saved"})
        declaration = ast.Global(names=["paint"])
        self.index.walk(declaration)
        self.assertNotIn("paint", self.scope.globals)
        self.index.scope = scope
        self.index.walk(declaration)
        self.index.walk(ast.Nonlocal(names=["pending"]))
        self.assertEqual(scope.globals, {"render", "paint"})
        self.assertEqual(scope.nonlocals, {"saved", "pending"})

    def test_expression_scopes_keep_local_shadowing(self) -> None:
        comprehension = syntax_node(
            ast.parse("[render(1) for render in handlers]", mode="eval").body, ast.ListComp
        )
        self.index._visit_comprehension(comprehension)
        lambda_node = syntax_node(ast.parse("lambda render: render(2)", mode="eval").body, ast.Lambda)
        self.index.walk(lambda_node)
        call = syntax_node(ast.parse("render(3)", mode="eval").body, ast.Call)
        self.index._visit_use(call)
        nested, delayed, top = self.index.expressions[-3:]
        self.assertIsNone(self.index.resolve(nested[0], syntax_node(nested[1], ast.Call).func))
        self.assertIsNone(self.index.resolve(delayed[0], syntax_node(delayed[1], ast.Call).func))
        self.assertEqual(top, (self.scope, call))
        self.index.walk(ast.Name(id="render", ctx=ast.Del()))
        self.assertIsNone(self.scope.lookup("render")[1])

    def test_collects_bindings_and_lookup_sites(self) -> None:
        calls = self.index.calls[self.render]
        self.assertEqual(calls.unmeasured_reason(), "function value reference")
        call = syntax_node(ast.parse("render(3)", mode="eval").body, ast.Call)
        self.index._record_arguments(self.scope, call, self.render)
        self.assertEqual(calls.arguments, [{"width": "3"}])
        self.assertEqual(calls.unmeasured_reason(), "function value reference")
        another = syntax_node(ast.parse("render(width=4)", mode="eval").body, ast.Call)
        result = generality.Measurement()
        self.index._record_call(self.scope, another, result)
        self.assertEqual(self.index.calls[self.render].arguments[-1], {"width": "4"})
        lookup = syntax_node(ast.parse("handlers['draw']", mode="eval").body, ast.Subscript)
        self.index._table_lookup(self.scope, lookup)
        table, = self.index.lookups
        self.assertEqual(table.name, "handlers")

        self.index.expressions = [(self.scope, node) for node in (call, another, lookup)]
        self.index.lookups.clear()
        self.index.calls[self.render].arguments.clear()
        self.index._collect_uses(result)
        self.assertEqual(self.index.lookups, {table})
        self.assertEqual(self.index.calls[self.render].arguments, [{"width": "3"}, {"width": "4"}])

    def test_computed_calls_invalidate_each_possible_target(self) -> None:
        call = syntax_node(ast.parse("target(*items)", mode="eval").body, ast.Call)
        target = self.index.resolve(self.scope, call.func)
        assert isinstance(target, ast.IfExp)
        self.assertEqual(set(self.index._possible_targets(self.scope, target, set())),
                         {self.render, self.paint})
        result = generality.Measurement()
        self.index._computed_call(self.scope, target, result, call)
        for definition in (self.render, self.paint):
            self.assertEqual(self.index.calls[definition].unresolved, "computed call target")
        self.assertEqual(result.unmeasured, [])

    def test_repeated_constant_argument_requires_two_string_calls(self) -> None:
        self.assertTrue(generality._constant_argument("3", [{}, {}]))
        self.assertFalse(generality._constant_argument("3", [{}]))
        self.assertFalse(generality._constant_argument(None, [{}, {}]))

    def test_counts_typed_implementations(self) -> None:
        self.assertTrue(self.index._protocol(self.renderer))
        self.assertFalse(self.index._protocol(self.canvas))
        self.assertEqual(list(self.index._typed_implementations()), [(self.renderer, self.canvas)])
        counts = self.index._implementation_counts()
        self.assertEqual(counts[self.renderer], 1)
        self.assertEqual(counts[self.canvas], 0)
        result = generality.Measurement()
        self.index._collect_implementations(result)
        expected = generality.Definition(self.path, self.renderer.lineno, self.renderer.name)
        self.assertEqual(result.findings, [generality.Finding(expected, "single_implementation")])


class ElispGeneralityReaderTests(unittest.TestCase):
    def test_reader_errors_name_every_requested_file(self) -> None:
        source = generality.Source(
            GATE, lambda budget: budget, 30, (), ("settings",),
        )
        paths = ["sample.el"]
        result = generality.Measurement()
        with mock.patch.object(elisp_lang, "_form_batch", side_effect=ValueError("invalid report")):
            elisp_lang.measure_speculative_generality(source, paths, result)
        self.assertEqual([(error.path, error.text) for error in result.errors], [
            ("sample.el", "cannot read sample.el: invalid report"),
            ("settings", "cannot read settings: invalid report"),
        ])

    def test_file_reader_and_data_join(self) -> None:
        source, settings = "sample.el", "settings"
        reports = {
            source: ([(1, "binding", "table", "alist"), (2, "lookup", "table", "alist")], None),
            settings: ([(1, "write", "width", "4")], None),
        }
        grouped = elisp_lang._elisp_group(elisp_lang._generality_elisp_file(reports, Path(source), source))
        writes = elisp_lang._elisp_group(elisp_lang._generality_elisp_file(reports, Path(settings), settings))
        measurement = elisp_lang._GeneralityElispData.from_events(grouped, writes)
        self.assertTrue(measurement.singleton("table", "alist"))
        self.assertFalse(measurement.unchanged("width", "3"))
        self.assertTrue(measurement.unchanged("width", "4"))


if __name__ == "__main__":
    unittest.main()
