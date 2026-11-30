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
    python_crap, python_lang, runner, shell_lang, test_results,
)
from quality_gate.files import MeasurementUnavailableError


class LanguageRegistryTests(unittest.TestCase):
    def test_missing_measurements_are_explicit(self) -> None:
        shell = adapters.LANGUAGE_DRIVERS["bash"]
        self.assertIsNone(shell.crap)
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
                Path("."), ["sample.sh"], {"sample.sh": "bash"}, mock.Mock(), runner.remaining_budget,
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
                module_graph.dependencies(Path(root), {"sample.sh": "bash"}, driver_for=adapters._edge_driver)
            graph = module_graph.dependencies(Path(root), {}, driver_for=adapters._edge_driver)
        self.assertEqual(graph.modules, [])

    def test_registered_language_without_variant_shapes_is_unmeasured(self) -> None:
        shell = replace(adapters.LANGUAGE_DRIVERS[languages.BASH], variant_shapes=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {languages.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: variant shapes not measured"):
                adapters._variant_driver(languages.BASH)

    def test_crap_refuses_an_unavailable_measurement(self) -> None:
        with self.assertRaisesRegex(MeasurementUnavailableError, "bash: CRAP not measured"):
            adapters._language_driver("crap", "bash")

    def test_crap_checks_report_missing_registered_drivers(self) -> None:
        python = replace(adapters.LANGUAGE_DRIVERS["python"], crap=None)
        lisp = replace(adapters.LANGUAGE_DRIVERS["lisp"], crap=None)
        with mock.patch.dict(adapters.LANGUAGE_DRIVERS, {"python": python, "lisp": lisp}):
            python_result = python_crap.measure_crap(
                Path("."), [], Path("coverage"), "",
                measure=partial(adapters._measure_language, "crap", "python"),
            )
            lisp_result = elisp_crap._analyse(
                Path("."), [], [], measure=partial(adapters._measure_language, "crap", "lisp"),
            )
        self.assertEqual(python_result.failures, ["python: CRAP not measured"])
        self.assertEqual(lisp_result.failures, ["lisp: CRAP not measured"])
        self.assertEqual((python_result.findings, lisp_result.findings), ([], []))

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
                context, time.monotonic(), child, None, None,
                translator=partial(adapters._measure_language, "suite_translation", "python"),
                read_summary=read_summary, collect_coverage=collect_coverage,
            )
        self.assertEqual(result.outcome, "unsupported")
        self.assertEqual(result.reason, "python: suite translation not measured")
        read_summary.assert_not_called()
        collect_coverage.assert_not_called()

    def test_registry_exposes_the_measurement_entry_points(self) -> None:
        for language, implementation in (
            (languages.PYTHON, python_lang),
            (languages.LISP, elisp_lang),
            (languages.BASH, shell_lang),
        ):
            with self.subTest(language=language):
                self.assertIs(adapters._comment_driver(language), implementation.measure_comments)
                self.assertIs(adapters._edge_driver(language), implementation.measure_edges)
                variants = adapters._variant_driver(language)
                if isinstance(variants, partial):
                    self.assertIs(variants.keywords["parse_shell"], adapters.GRAPH_SHELL_PARSER)
                    variants = variants.func
                expected = (
                    adapters._python_variant_shapes
                    if language == languages.PYTHON else implementation.measure_variant_shapes
                )
                self.assertIs(variants, expected)
        self.assertIs(adapters._language_driver("crap", "python"), python_crap._measure_records)
        self.assertIs(adapters._language_driver("suite_translation", "lisp"), elisp_tests._ert_records)

    def test_suite_parser_preserves_spec_and_metric(self) -> None:
        parse = mock.Mock()
        raw, root, path, key = {}, Path("."), Path("quality-gate.toml"), "checks.suite"
        result = adapters._parse_suite(parse, raw, root, path, key)
        parse.assert_called_once_with(raw, root, path, key)
        self.assertIs(result.spec, parse.return_value)
        self.assertEqual(result.metric_version, "test-count/1")
