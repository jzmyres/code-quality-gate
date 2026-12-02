"""Exercise the shared source language registry and measurement dispatch."""
from __future__ import annotations

import time
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from support import GATE

from quality_gate import (
    adapters, comments, elisp_crap, elisp_lang, elisp_tests, languages, module_graph,
    python_crap, python_lang, runner, shape, shell_lang, test_results, variant_dispatch,
)
from quality_gate.files import MeasurementUnavailableError

__all__ = ()


class LanguageRegistryTests(unittest.TestCase):
    def test_missing_measurements_are_explicit(self) -> None:
        shell = adapters.LANGUAGE_DRIVERS["bash"]
        self.assertIsNotNone(shell.crap)
        self.assertIsNone(shell.suite_translation)
        self.assertEqual(adapters.LANGUAGE_DRIVERS.keys(), {languages.PYTHON, languages.LISP, languages.BASH})
        for name, language in adapters.LANGUAGE_DRIVERS.items():
            with self.subTest(language=name):
                self.assertIsNotNone(language.comments)
                self.assertIsNotNone(language.module_edges)

    def test_comments_refuse_a_registered_language_without_a_driver(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS["bash"], comments=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"bash": shell}):
            rows, refusals = comments.measure(
                comments.CommentSource(Path("."), mock.Mock(), runner.remaining_budget, "emacs", 30),
                ["sample.sh"], {"sample.sh": "bash"},
                driver_for=adapters._comment_driver,
            )
        self.assertEqual(rows, [])
        self.assertEqual(refusals, [
            comments.ReadError("sample.sh", "sample.sh: bash: comments not measured"),
        ])

    def test_swallowed_errors_refuse_a_registered_language_without_a_driver(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS["bash"], swallowed_errors=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"bash": shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: swallowed errors not measured"):
                adapters._language_driver("swallowed_errors", "bash")

    def test_module_graph_refuses_a_registered_language_without_a_driver(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS["bash"], module_edges=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"bash": shell}), TemporaryDirectory() as root:
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: module edges not measured"):
                module_graph.dependencies(
                    Path(root),
                    {"sample.sh": "bash"},
                    execution=module_graph.GraphExecution(driver_for=adapters._edge_driver))
            graph = module_graph.dependencies(
                        Path(root),
                        {},
                        execution=module_graph.GraphExecution(driver_for=adapters._edge_driver))
        self.assertEqual(graph.modules, [])

    def test_registered_language_without_variant_shapes_is_unmeasured(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS[languages.BASH], variant_shapes=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {languages.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: variant shapes not measured"):
                adapters._variant_driver(languages.BASH)

    def test_crap_refuses_an_unavailable_measurement(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS["bash"], crap=None)
        with (mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"bash": shell}),
              self.assertRaisesRegex(MeasurementUnavailableError, "bash: CRAP not measured")):
            adapters._language_driver("crap", "bash")

    def test_crap_checks_report_missing_registered_drivers(self) -> None:
        python = replace(adapters.LANGUAGE_DRIVERS["python"], crap=None)
        lisp = replace(adapters.LANGUAGE_DRIVERS["lisp"], crap=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"python": python, "lisp": lisp}):
            python_result = python_crap._measure_crap(
                Path("."), [], Path("coverage"), "",
                measure=adapters._python_complexity,
            )
            lisp_result = elisp_crap._analyse(
                Path("."), [], [], measure=adapters._elisp_complexity,
            )
        self.assertEqual(python_result.failures, ["python: CRAP not measured"])
        self.assertEqual(lisp_result.failures, ["lisp: CRAP not measured"])
        self.assertEqual((python_result.findings, lisp_result.findings), ([], []))

    def test_shape_descriptor_uses_the_shared_spec_and_rules(self) -> None:
        descriptor = adapters.ADAPTERS["shape"]
        self.assertIs(descriptor.parse, shape.parse_spec)
        run = descriptor.run
        self.assertIsInstance(run, partial)
        assert isinstance(run, partial)
        self.assertIs(run.func, shape.run_shape)
        self.assertEqual(run.keywords["driver_for"], adapters._shape_driver)

    def test_missing_shape_driver_is_unmeasured(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS[languages.BASH], shape_facts=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {languages.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: shape facts not measured"):
                adapters._shape_driver(languages.BASH)

    def test_suite_translation_refuses_an_unavailable_measurement(self) -> None:
        with self.assertRaisesRegex(MeasurementUnavailableError, "bash: suite translation not measured"):
            adapters._language_driver("suite_translation", "bash")

    def test_suite_result_reports_a_missing_translator(self) -> None:
        record = replace(adapters.LANGUAGE_DRIVERS["python"], suite_translation=None)
        check = adapters.load_config(GATE).checks["tests"]
        context = SimpleNamespace(check=check, prefix="check: tests")
        child = runner.RunResult(argv=(), execution="completed", returncode=0)
        read_summary, collect_coverage = mock.Mock(), mock.Mock()
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"python": record}):
            result = test_results.finish_python(
                context,
                time.monotonic(),
                child,
                report_tools=test_results.PythonReportTools(
                    translator=adapters._python_translation,
                    read_summary=read_summary,
                    collect_coverage=collect_coverage,
                ),
                report_files=test_results.PythonReportFiles(report=None, temporary_reason=None),
            )
        self.assertEqual(result.outcome, "unsupported")
        self.assertEqual(result.reason, "python: suite translation not measured")
        elisp = replace(adapters.LANGUAGE_DRIVERS[languages.LISP], suite_translation=None)
        with (
            mock.patch.dict(adapters.LANGUAGE_DRIVERS, {languages.LISP: elisp}),
            self.assertRaisesRegex(MeasurementUnavailableError, "lisp: suite translation not measured"),
        ):
            adapters._elisp_translation([])
        read_summary.assert_not_called()
        collect_coverage.assert_not_called()

    def test_registry_exposes_the_measurement_entry_points(self) -> None:
        for language, implementation, comment_driver in (
            (languages.PYTHON, python_lang, comments.measure_python),
            (languages.LISP, elisp_lang, elisp_lang.measure_comments),
            (languages.BASH, shell_lang, shell_lang.measure_comments),
        ):
            with self.subTest(language=language):
                self.assertIs(adapters._comment_driver(language), comment_driver)
                self.assertIs(adapters._edge_driver(language), implementation.measure_edges)
                variants = adapters._variant_driver(language)
                self.assertIsInstance(variants, partial)
                assert isinstance(variants, partial)
                self.assertIs(variants.keywords["fixed"], variant_dispatch.FIXED_POSITIONS[language])
                if language == languages.BASH:
                    self.assertIs(variants.keywords["parse_shell"], adapters.GRAPH_SHELL_PARSER)
                self.assertIs(variants.func, implementation.measure_variant_shapes)
                facts = adapters._shape_driver(language)
                if isinstance(facts, partial):
                    self.assertIs(facts.keywords["parse_shell"], adapters.GRAPH_SHELL_PARSER)
                    facts = facts.func
                expected_facts = (
                    adapters._python_shape_facts
                    if language == languages.PYTHON else implementation.measure_shape_facts
                )
                self.assertIs(facts, expected_facts)
                mutants = adapters.LANGUAGE_DRIVERS[language].mutants
                if isinstance(mutants, partial):
                    self.assertIs(mutants.keywords["parse_shell"], adapters.GRAPH_SHELL_PARSER)
                    mutants = mutants.func
                self.assertIs(mutants, implementation.measure_mutants)
        self.assertIs(adapters._language_driver("crap", "python"), python_crap.measure_records)
        shell_crap = adapters._language_driver("crap", "bash")
        self.assertIsInstance(shell_crap, partial)
        assert isinstance(shell_crap, partial)
        self.assertIs(shell_crap.func, shell_lang.measure_coverage)
        self.assertIs(shell_crap.keywords["parse_shell"], adapters.GRAPH_SHELL_PARSER)
        self.assertIs(adapters._language_driver("suite_translation", "lisp"), elisp_tests.ert_records)
        rows: list[elisp_tests.ErtResult] = [{
            "position": 0, "id": "passing", "outcome": "ert-test-passed", "expected": True,
            "duration_seconds": 0.25, "worker_pid": 123, "started_at": 1.0, "ended_at": 1.25,
        }]
        translated, = adapters._elisp_translation(rows)
        self.assertEqual((translated.name, translated.duration), ("passing", 0.25))

    def test_shell_mutation_edits_only_pinned_parser_spans(self) -> None:
        path = "fixture.sh"
        source = (
            b"f() {\n"
            b"    printf 'test -eq 0 && exit 0'\n"
            b"    ! test 1 -eq 0 && [ a != b ] || [[ ! -z \"$1\" && 1 -lt 2 ]]\n"
            b"    test -n \"$1\"; test 1 -le 2; test 1 -ne 0; test a = b\n"
            b"    assigned=1\n"
            b"    exit 0; exit 1\n"
            b"}\n"
        )
        driver = adapters.GRAPH_SHELL_PARSER
        index = shell_lang.measure_shape_facts(
            languages.ShapeSources(Path("."), {path: source}), parse_shell=driver,
        )
        function, = index[path].functions
        changes = shell_lang.measure_mutants(function, source, 20, parse_shell=driver).changes
        first = shell_lang.measure_mutants(function, source, 1, parse_shell=driver).changes
        self.assertEqual(first, changes[:1])
        self.assertEqual([change.operator for change in changes], [
            "drop !", "-ne", "||", "=", "&&", "drop !", "-n", "||", "-le",
            "-z", "-lt", "-eq", "!=", "exit 1", "exit 0",
        ])
        for change in changes:
            with self.subTest(operator=change.operator, position=change.start):
                self.assertEqual(change.apply(source).splitlines()[1], source.splitlines()[1])
                driver(change.apply(source), path)

    def test_suite_parser_preserves_spec_and_metric(self) -> None:
        parse = mock.Mock()
        raw: dict[str, object] = {}
        root, path, key = Path("."), Path("quality-gate.toml"), "checks.suite"
        result = adapters._parse_suite(parse, raw, root, path, key)
        parse.assert_called_once_with(raw, root, path, key)
        self.assertIs(result.spec, parse.return_value)
        self.assertEqual(result.metric_version, "test-count/1")
