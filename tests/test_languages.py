"""Exercise the shared source language registry and measurement dispatch."""
from __future__ import annotations

import importlib
import time
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from support import GATE, fixture_check, fixture_context

from quality_gate import (
    adapters,
    comments,
    crap,
    elisp_crap,
    elisp_lang,
    elisp_tests,
    languages,
    module_graph,
    python_crap,
    python_lang,
    python_syntax,
    runner,
    shape,
    shell_lang,
    shell_syntax,
    test_results,
    variant_dispatch,
)
from quality_gate.adapter_core import language_measurement
from quality_gate.files import MeasurementUnavailableError

__all__ = ()


class LanguageRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.drivers = dict(adapters.language_drivers())

    def test_language_namespaces_pair_call_and_value_names(self) -> None:
        self.assertEqual(languages.language_namespaces(languages.PYTHON), ("module", "module"))
        self.assertEqual(languages.language_namespaces(languages.LISP), ("function", "value"))
        self.assertEqual(languages.language_namespaces(languages.BASH), ("function", "variable"))

    def test_language_private_name_is_a_driver_fact(self) -> None:
        self.assertIs(self.drivers[languages.PYTHON].private_name, python_syntax.is_private_name)
        self.assertIs(self.drivers[languages.LISP].private_name, elisp_lang.is_private_name)
        self.assertTrue(elisp_lang.is_private_name("sample--secret"))
        self.assertFalse(elisp_lang.is_private_name("sample-fetch"))
        self.assertIsNone(self.drivers[languages.BASH].private_name)
        self.assertIsNone(self.drivers[languages.MAKE].private_name)

    def test_missing_measurements_are_explicit(self) -> None:
        shell = self.drivers["bash"]
        self.assertIsNotNone(shell.crap)
        self.assertIsNotNone(shell.suite_translation)
        self.assertIsNone(shell.names)
        self.assertEqual(
            self.drivers.keys(),
            {
                languages.PYTHON, languages.LISP, languages.BASH,
                languages.MAKE, languages.TOML, languages.YAML,
            },
        )
        yaml = self.drivers[languages.YAML]
        self.assertIs(yaml.comments, comments.measure_yaml)
        self.assertIsNone(yaml.module_edges)
        for name in (languages.PYTHON, languages.LISP, languages.BASH):
            with self.subTest(language=name):
                self.assertIsNotNone(self.drivers[name].comments)
                self.assertIsNotNone(self.drivers[name].module_edges)
        with self.assertRaisesRegex(TypeError, "bash: expected a language record, got NoneType"):
            module_graph.edge_driver({languages.BASH: None})

    def test_comments_refuse_a_registered_language_without_a_driver(self) -> None:
        shell = replace(self.drivers["bash"], comments=None)
        with mock.patch.dict(self.drivers, {"bash": shell}):
            rows, refusals = comments._measure(
                comments.CommentSource(Path("."), runner.remaining_budget, 30),
                ["sample.sh"], {"sample.sh": "bash"},
                driver_for=partial(language_measurement, self.drivers, "comments"),
            )
        self.assertEqual(rows, [])
        self.assertEqual(refusals, [
            comments.ReadError("sample.sh", "sample.sh: bash: comments not measured"),
        ])

    def test_swallowed_errors_refuse_a_registered_language_without_a_driver(self) -> None:
        shell = replace(self.drivers["bash"], swallowed_errors=None)
        with mock.patch.dict(self.drivers, {"bash": shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: swallowed errors not measured"):
                language_measurement(self.drivers, "swallowed_errors", "bash")

    def test_module_graph_skips_a_registered_language_without_a_driver(self) -> None:
        shell = replace(self.drivers["bash"], module_edges=None)
        with mock.patch.dict(self.drivers, {"bash": shell}), TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "caller.py").write_text("import target\n", encoding="utf-8")
            (root / "target.py").write_text("", encoding="utf-8")
            (root / "sample.sh").write_text("source target.py\n", encoding="utf-8")
            graph = module_graph._dependencies(
                root,
                {"caller.py": "python", "target.py": "python", "sample.sh": "bash"},
                execution=module_graph.GraphExecution(driver_for=module_graph.edge_driver(self.drivers)),
            )
        self.assertEqual(graph.modules, ["caller.py", "sample.sh", "target.py"])
        self.assertEqual([(edge.source, edge.target) for edge in graph.edges], [("caller.py", "target.py")])
        self.assertEqual(graph.evidence.reader_refusals, [])

    def test_registered_language_without_variant_shapes_is_unmeasured(self) -> None:
        shell = replace(self.drivers[languages.BASH], variant_shapes=None)
        with mock.patch.dict(self.drivers, {languages.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: variant shapes not measured"):
                variant_dispatch._variant_language(self.drivers, languages.BASH)

    def test_crap_refuses_an_unavailable_measurement(self) -> None:
        shell = replace(self.drivers["bash"], crap=None)
        with (mock.patch.dict(self.drivers, {"bash": shell}),
              self.assertRaisesRegex(MeasurementUnavailableError, "bash: crap not measured")):
            languages.driver_lookup(self.drivers, "crap")("bash")

    def test_crap_checks_leave_missing_reader_reporting_to_the_runner(self) -> None:
        from support_crap import crap_descriptor

        for language in ("python", "lisp"):
            check = replace(fixture_check("crap", "crap"), descriptor=crap_descriptor(language))
            context = replace(fixture_context(check=check), language_drivers=self.drivers)
            without_crap = replace(self.drivers[language], crap=None)
            with self.subTest(language=language), mock.patch.dict(self.drivers, {language: without_crap}):
                result = crap._run(context)
                self.assertEqual(
                    (result.outcome, result.execution, result.satisfied), ("unsupported", "not_run", False),
                )
                self.assertIsNone(result.reason)

    def test_shape_descriptor_uses_the_shared_spec_and_rules(self) -> None:
        descriptor = adapters.ADAPTERS["shape"]
        self.assertIs(descriptor.parse, shape._parse_spec)
        self.assertIs(descriptor.run, shape._run_shape)

    def test_an_invalid_capability_is_not_reported_as_an_unavailable_measurement(self) -> None:
        for name in ("table_scope", "surface_owner"):
            with self.subTest(capability=name):
                with self.assertRaises((ValueError, MeasurementUnavailableError)) as caught:
                    language_measurement(self.drivers, name, languages.BASH)
                self.assertNotIsInstance(caught.exception, MeasurementUnavailableError)
                self.assertIn(f"'{name}' is not a measurement, expected one of comments", str(caught.exception))

    def test_missing_shape_driver_is_unmeasured(self) -> None:
        shell = replace(self.drivers[languages.BASH], shape_facts=None)
        with mock.patch.dict(self.drivers, {languages.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: shape facts not measured"):
                shape._shape_driver(self.drivers)(languages.BASH)

    def test_suite_translation_refuses_an_unavailable_measurement(self) -> None:
        self.drivers["bash"] = replace(self.drivers["bash"], suite_translation=None)
        with self.assertRaisesRegex(MeasurementUnavailableError, "bash: suite translation not measured"):
            language_measurement(self.drivers, "suite_translation", "bash")

    def test_suite_result_reports_a_missing_translator(self) -> None:
        from quality_gate.adapter_core import deferred_suite_translation

        record = replace(self.drivers["python"], suite_translation=None)
        check = adapters.load_config(GATE).checks["tests"]
        context = SimpleNamespace(check=check, prefix="check: tests")
        child = runner.RunResult(argv=(), execution="completed", returncode=0)
        read_summary, collect_coverage = mock.Mock(), mock.Mock()
        with mock.patch.dict(self.drivers, {"python": record}):
            result = test_results.finish_python(
                context,
                time.monotonic(),
                child,
                report_tools=test_results.PythonReportTools(
                    translator=deferred_suite_translation(self.drivers, "python"),
                    read_summary=read_summary,
                    collect_coverage=collect_coverage,
                ),
                report_files=test_results.PythonReportFiles(report=None, temporary_reason=None),
            )
        self.assertEqual(result.outcome, "unsupported")
        self.assertEqual(result.reason, "python: suite translation not measured")
        elisp = replace(self.drivers[languages.LISP], suite_translation=None)
        elisp_translation: elisp_tests.ErtTranslator = deferred_suite_translation(
            self.drivers, "lisp",
        )
        with (
            mock.patch.dict(self.drivers, {languages.LISP: elisp}),
            self.assertRaisesRegex(MeasurementUnavailableError, "lisp: suite translation not measured"),
        ):
            elisp_translation([])
        read_summary.assert_not_called()
        collect_coverage.assert_not_called()

    def test_registry_exposes_the_measurement_entry_points(self) -> None:
        for language, implementation, comment_driver in (
            (languages.PYTHON, python_lang, comments.measure_python),
            (languages.LISP, elisp_lang, elisp_lang.measure_comments),
            (languages.BASH, shell_lang, shell_lang.measure_comments),
        ):
            with self.subTest(language=language):
                self.assertIs(language_measurement(self.drivers, "comments", language), comment_driver)
                self.assertIs(module_graph.edge_driver(self.drivers)(language), implementation.measure_edges)
                variants, record = variant_dispatch._variant_language(self.drivers, language)
                self.assertIs(record, self.drivers[language])
                self.assertTrue(record.fixed_positions)
                if isinstance(variants, partial):
                    self.assertIs(variants.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
                    variants = variants.func
                self.assertIs(variants, implementation.measure_variant_shapes)
                scope = languages.TableScope.REPOSITORY
                if language == languages.BASH:
                    scope = languages.TableScope.SOURCED
                self.assertIs(record.table_scope, scope)
                facts = shape._shape_driver(self.drivers)(language)
                if isinstance(facts, partial):
                    self.assertIs(facts.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
                    facts = facts.func
                expected_facts = (
                    adapters._python_shape_facts
                    if language == languages.PYTHON else implementation.measure_shape_facts
                )
                self.assertIs(facts, expected_facts)
                mutants = self.drivers[language].mutants
                if isinstance(mutants, partial):
                    self.assertIs(mutants.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
                    mutants = mutants.func
                self.assertIs(mutants, implementation.measure_mutants)
        self.assertIs(self.drivers["python"].crap, python_crap.DRIVER)
        self.assertIs(self.drivers["lisp"].crap, elisp_crap.DRIVER)
        shell_driver = self.drivers["bash"].crap
        assert shell_driver is not None and isinstance(shell_driver.measure, partial)
        measure = shell_driver.measure.keywords["measure"]
        self.assertIs(measure.func, shell_lang.measure_coverage)
        self.assertIs(measure.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
        translate: elisp_tests.ErtTranslator = language_measurement(self.drivers, "suite_translation", "lisp")
        self.assertIs(translate, elisp_tests.ert_records)
        rows: list[elisp_tests._ErtResult] = [{
            "position": 0, "id": "passing", "outcome": "ert-test-passed", "expected": True,
            "duration_seconds": 0.25, "file": "tests/suite.el", "worker_pid": 123, "started_at": 1.0,
            "ended_at": 1.25, "assertions": 1,
        }]
        translated, = translate(rows)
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
        driver = shell_syntax.GRAPH_SHELL_PARSER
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
        suites = importlib.import_module("quality_gate.suites")
        spec = elisp_tests.ElispTestsSpec("suite.el", (), 60)
        parse = mock.Mock(return_value=spec)
        lisp = self.drivers["lisp"]
        assert lisp.suite is not None
        registry = {**self.drivers, "lisp": replace(lisp, suite=replace(lisp.suite, parse=parse))}
        parser = suites.bind(registry).parse
        assert parser is not None
        fields: dict[str, object] = {"suite": "suite.el"}
        root, path, key = Path("."), Path("quality-gate.toml"), "checks.suite"
        result = parser({"lisp": fields}, root, path, key)
        parse.assert_called_once_with(fields, root, path, f"{key}.lisp")
        self.assertIs(result.spec, spec)
        self.assertEqual(result.metric_version, "test-count/1")


class TestFilesTests(unittest.TestCase):
    def test_base_only_test_path_is_a_test_by_its_class_flag(self) -> None:
        from support import _FixtureSources, fixture_config

        from quality_gate.policy import ClassDef, Rule

        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests" / "live_test.py").write_text("", encoding="utf-8")
            config = replace(
                fixture_config(root),
                classes={
                    "suite": ClassDef("suite", "Suite inputs", code=True, test=True),
                    "python": ClassDef("python", "Source", code=True),
                },
                rules=(Rule(0, "tests/*", "suite", "suite"),),
            )
            inventory = ["tests/live_test.py"]
            classes = {"tests/live_test.py": "suite"}
            live = fixture_context(
                root=root, config=config,
                sources=_FixtureSources(files=inventory, inventory_files=inventory, classes=classes),
            )
            historical ={"lisp": {"tests/gone.el": b"(ert-deftest gone () t)\n"}}
            with_history = shape._include_historical_paths(live, historical)

            self.assertEqual(
                languages.shape_test_paths(with_history), frozenset({"tests/gone.el", "tests/live_test.py"}),
            )
            self.assertEqual(languages.test_files(live, "python"), ["tests/live_test.py"])
