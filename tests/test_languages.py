"""Exercise the shared source language registry and measurement dispatch."""
from __future__ import annotations

import ast
import importlib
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
    env_surface,
    files,
    languages,
    module_graph,
    profile,
    programs,
    python_crap,
    python_lang,
    python_syntax,
    runner,
    shape,
    shell_crap,
    shell_lang,
    shell_syntax,
    variant_dispatch,
)
from quality_gate.adapter_core import language_measurement
from quality_gate.files import MeasurementUnavailableError, SourceLanguage

__all__ = ()


class LanguageRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.drivers = dict(adapters.language_drivers())

    def test_language_namespaces_pair_call_and_value_names(self) -> None:
        for language, namespaces in (
            (SourceLanguage.PYTHON, ("module", "module")),
            (SourceLanguage.LISP, ("function", "value")),
            (SourceLanguage.BASH, ("function", "variable")),
        ):
            with self.subTest(language=language):
                self.assertEqual((language.call_namespace, language.value_namespace), namespaces)

    def test_language_private_name_is_a_driver_fact(self) -> None:
        self.assertIs(self.drivers[SourceLanguage.PYTHON].private_name, python_syntax.is_private_name)
        self.assertIs(self.drivers[SourceLanguage.LISP].private_name, elisp_lang.is_private_name)
        for name, private in (("<module>", True), ("<lambda@3>", True), ("_x", True), ("__init__", False),
                              ("Class.method", False), ("*", False)):
            with self.subTest(name=name):
                self.assertIs(python_syntax.is_private_name(name), private)
        self.assertTrue(elisp_lang.is_private_name("sample--secret"))
        self.assertFalse(elisp_lang.is_private_name("sample-fetch"))
        self.assertIsNone(self.drivers[SourceLanguage.BASH].private_name)
        self.assertIsNone(self.drivers[SourceLanguage.MAKE].private_name)

    def language_files(self) -> list[Path]:
        root = GATE / "quality_gate"
        found = [
            path for path in root.glob("*.py")
            if path.name.startswith(("python_", "elisp_", "shell_", "make_", "toml_", "yaml_"))
            or path.name in {
                "test_shards.py", "pytest_cost.py", "pytest_mutation_run.py",
                "suite_probe.py", "covrun.py", "coverage_tool.py", "unittest_bootstrap.py",
            }
        ]
        found.append(root / "elisp" / "__init__.py")
        return sorted(found)

    def shared_modules(self) -> list[Path]:
        language = set(self.language_files())
        return sorted(
            path for path in (GATE / "quality_gate").glob("*.py")
            if path not in language and path.name not in {"adapters.py", "files.py", "__init__.py"}
        )

    def test_language_files_import_no_check_result_or_run(self) -> None:
        offenders = []
        forbidden = {"CheckResult", "CheckRun"}
        for path in self.language_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    blocked = any(
                        alias.name in {"gate_result", "quality_gate.gate_result"}
                        or alias.name.endswith(".gate_result")
                        for alias in node.names
                    )
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    names = {alias.name for alias in node.names}
                    blocked = (
                        module in {"gate_result", "quality_gate.gate_result"}
                        or module.endswith(".gate_result")
                        or "gate_result" in names
                        or bool(names & forbidden)
                    )
                else:
                    continue
                if blocked:
                    offenders.append(
                        f"{path.relative_to(GATE)}:{node.lineno}: imports {ast.unparse(node)}"
                    )
        self.assertEqual("", "\n".join(offenders))

    def test_shared_modules_import_no_language_file_and_name_no_language(self) -> None:
        language_modules = {path.stem for path in self.language_files()} | {"elisp"}
        language_names = {"python", "lisp", "bash", "emacs", "elisp", "make", "toml", "yaml"}
        catalog_data = {"_NO_FIXTURE", "_NO_FLAG_FIXTURE", "_PINS_BY_LANGUAGE"}
        offenders: list[str] = []
        for path in self.shared_modules():
            filename = path.name
            stack: list[object] = list(ast.parse(path.read_text(encoding="utf-8")).body)
            while stack:
                node = stack.pop()
                if not isinstance(node, ast.AST):
                    continue
                match node:
                    case ast.Expr(value=ast.Constant(value=str())):
                        continue
                    case ast.Assign(targets=[ast.Name(id=name)]) if name in catalog_data:
                        continue
                    case ast.AnnAssign(target=ast.Name(id=name)) if name in catalog_data:
                        continue
                    case ast.AnnAssign(
                        target=ast.Name(id="TABLE"),
                        value=ast.Call(args=[ast.Dict(values=values)]),
                    ) if filename == "interface.py":
                        stack.extend(values)
                        continue
                    case ast.Call(func=func):
                        called = (
                            func.attr if isinstance(func, ast.Attribute)
                            else func.id if isinstance(func, ast.Name) else ""
                        )
                        if called in {"CatalogRule", "catalog"}:
                            continue
                        if called == "AdapterDescriptor":
                            stack.extend(node.args)
                            stack.extend(
                                keyword.value for keyword in node.keywords if keyword.arg != "rules"
                            )
                            continue
                    case ast.Constant(value=value):
                        if value in language_names:
                            offenders.append(f"{path.relative_to(GATE)}:{node.lineno}: names {value!r}")
                        continue
                    case ast.Attribute(value=ast.Name(id="SourceLanguage"), attr=attr):
                        if attr not in {"of_interpreter", "of_suffix"}:
                            offenders.append(
                                f"{path.relative_to(GATE)}:{node.lineno}: names {ast.unparse(node)}"
                            )
                        continue
                    case ast.Import(names=aliases):
                        if any(alias.name.rsplit(".", 1)[-1] in language_modules for alias in aliases):
                            offenders.append(
                                f"{path.relative_to(GATE)}:{node.lineno}: imports {ast.unparse(node)}"
                            )
                        continue
                    case ast.ImportFrom(module=module, names=aliases):
                        target = module or ""
                        names = {alias.name for alias in aliases}
                        if target.rsplit(".", 1)[-1] in language_modules or (
                            target in {"", "quality_gate"} and names & language_modules
                        ):
                            offenders.append(
                                f"{path.relative_to(GATE)}:{node.lineno}: imports {ast.unparse(node)}"
                            )
                        continue
                for value in vars(node).values():
                    if isinstance(value, list):
                        stack.extend(value)
                    elif isinstance(value, ast.AST):
                        stack.append(value)
        self.assertEqual("", "\n".join(sorted(offenders)))

    def test_made_up_language_receives_shared_check_results(self) -> None:
        from quality_gate.languages import EnvironmentFinding

        def read_comments(
            context: comments.CommentSource, paths: list[str],
        ) -> tuple[list[comments.Finding], list[comments.ReadError]]:
            return [comments.Finding.from_text(path, 1, "# made") for path in paths], []

        def read_environment(
            root: Path, paths: list[str],
        ) -> tuple[list[EnvironmentFinding], list[str]]:
            return [EnvironmentFinding("MADE", path, 1, "read") for path in paths], []

        try:
            record = languages.Language(
                read_comments, None, None, None,
                test_definitions=lambda root, path: True,
                env_surface=read_environment,
                module_paths=lambda context, classified, modules: (
                    set(classified) if "sample" in modules else set()
                ),
                launch_contract=lambda name, arguments, words: (),
                crap_check_id="madeup-crap",
            )
        except TypeError as error:
            self.fail(f"registry cannot declare a language's shared check facts: {error}")
        registry = {**self.drivers, "madeup": record}
        tree = comments.CommentSource(Path("."), runner.CheckDeadline.remaining, 30)
        rows, errors = comments._measure(
            tree, ["sample.madeup"], {"sample.madeup": "madeup"},
            driver_for=languages.Languages(registry).reader("comments"),
        )
        self.assertEqual(errors, [])
        self.assertEqual([row.text for row in rows], ["# made"])
        classes = files.InventoryClasses(
            {"sample.madeup": "madeup"}, {"sample.madeup": files.Source("madeup")},
            set(), gitlinks=set(),
        )
        context = replace(
            fixture_context(check=fixture_check("env_surface", "env_surface")),
            root=Path("."), classes=classes, files=["sample.madeup"],
            inventory_files=["sample.madeup"], language_drivers=registry,
        )
        findings, failures = env_surface._measure_environment(context, ["sample.madeup"])
        self.assertEqual(failures, [])
        self.assertEqual(findings, [EnvironmentFinding("MADE", "sample.madeup", 1, "read")])
        self.assertTrue(module_graph._defines_tests(registry, Path("."), "sample.madeup", "madeup"))
        self.assertEqual(
            programs.module_paths(context, {"sample.madeup": "madeup"}, {"sample"}),
            {"sample.madeup"},
        )
        self.assertEqual(profile._crap_check_id(registry, "madeup"), "madeup-crap")
        without = replace(record, test_definitions=None, crap_check_id=None)
        missing = {**self.drivers, "madeup": without}
        with self.assertRaisesRegex(MeasurementUnavailableError, "madeup: test definitions not measured"):
            module_graph._defines_tests(missing, Path("."), "sample.madeup", "madeup")
        with self.assertRaisesRegex(MeasurementUnavailableError, "madeup: crap check id not declared"):
            profile._crap_check_id(missing, "madeup")

    def test_missing_measurements_are_explicit(self) -> None:
        shell = self.drivers["bash"]
        self.assertIsNotNone(shell.crap)
        self.assertIsNone(shell.suite)
        with self.assertRaisesRegex(ValueError, "'suite_translation' is not a measurement"):
            language_measurement(self.drivers, "suite_translation", "bash")
        self.assertIsNone(shell.names)
        self.assertEqual(
            self.drivers.keys(),
            {
                SourceLanguage.PYTHON, SourceLanguage.LISP, SourceLanguage.BASH,
                SourceLanguage.MAKE, SourceLanguage.TOML, SourceLanguage.YAML,
            },
        )
        from quality_gate import yaml_lang
        yaml = self.drivers[SourceLanguage.YAML]
        self.assertIs(yaml.comments, yaml_lang.measure_comments)
        self.assertIsNone(yaml.module_edges)
        for name in (SourceLanguage.PYTHON, SourceLanguage.LISP, SourceLanguage.BASH):
            with self.subTest(language=name):
                self.assertIsNotNone(self.drivers[name].comments)
                self.assertIsNotNone(self.drivers[name].module_edges)
        with self.assertRaisesRegex(TypeError, "bash: expected a language record, got NoneType"):
            module_graph.edge_driver(vars(SimpleNamespace(bash=None)))

    def test_comments_refuse_a_registered_language_without_a_driver(self) -> None:
        shell = replace(self.drivers["bash"], comments=None)
        with mock.patch.dict(self.drivers, {"bash": shell}):
            rows, refusals = comments._measure(
                comments.CommentSource(Path("."), runner.CheckDeadline.remaining, 30),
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
                selection=module_graph._DependencyInputs(import_roots=(".",)),
                execution=module_graph.GraphExecution(drivers=self.drivers),
            )
        self.assertEqual(graph.modules, ["caller.py", "sample.sh", "target.py"])
        self.assertEqual([(edge.source, edge.target) for edge in graph.edges], [("caller.py", "target.py")])
        self.assertEqual(graph.evidence.reader_refusals, [])

    def test_registered_language_without_variant_shapes_is_unmeasured(self) -> None:
        shell = replace(self.drivers[SourceLanguage.BASH], variant_shapes=None)
        with mock.patch.dict(self.drivers, {SourceLanguage.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: variant shapes not measured"):
                variant_dispatch._variant_language(self.drivers, SourceLanguage.BASH)

    def test_crap_refuses_an_unavailable_measurement(self) -> None:
        shell = replace(self.drivers["bash"], crap=None)
        with (mock.patch.dict(self.drivers, {"bash": shell}),
              self.assertRaisesRegex(MeasurementUnavailableError, "bash: crap not measured")):
            languages.Languages(self.drivers).reader("crap")("bash")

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
        for name in ("sourced_tables", "surface_owner"):
            with self.subTest(capability=name):
                with self.assertRaises((ValueError, MeasurementUnavailableError)) as caught:
                    language_measurement(self.drivers, name, SourceLanguage.BASH)
                self.assertNotIsInstance(caught.exception, MeasurementUnavailableError)
                self.assertIn(f"'{name}' is not a measurement, expected one of", str(caught.exception))

    def test_missing_shape_driver_is_unmeasured(self) -> None:
        shell = replace(self.drivers[SourceLanguage.BASH], shape_facts=None)
        with mock.patch.dict(self.drivers, {SourceLanguage.BASH: shell}):
            with self.assertRaisesRegex(MeasurementUnavailableError, "bash: shape facts not measured"):
                shape._shape_driver(self.drivers)(SourceLanguage.BASH)

    def test_registry_exposes_the_measurement_entry_points(self) -> None:
        from quality_gate import python_facts
        for language, implementation, comment_driver in (
            (SourceLanguage.PYTHON, python_lang, python_facts.measure_comments),
            (SourceLanguage.LISP, elisp_lang, elisp_lang.measure_comments),
            (SourceLanguage.BASH, shell_lang, shell_lang.measure_comments),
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
                self.assertIs(record.sourced_tables, language == SourceLanguage.BASH)
                facts = shape._shape_driver(self.drivers)(language)
                if isinstance(facts, partial):
                    self.assertIs(facts.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
                    facts = facts.func
                self.assertIs(facts, implementation.measure_shape_facts)
                mutants = self.drivers[language].mutants
                if isinstance(mutants, partial):
                    self.assertIs(mutants.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
                    mutants = mutants.func
                self.assertIs(mutants, implementation.measure_mutants)
        self.assertIs(self.drivers["python"].crap, python_crap.DRIVER)
        self.assertIs(self.drivers["lisp"].crap, elisp_crap.DRIVER)
        shell_driver = self.drivers["bash"].crap
        shell_measure = vars(shell_driver).get("measure")
        self.assertIsNotNone(shell_measure)
        assert shell_measure is not None
        self.assertIs(shell_measure.func, shell_crap.measure_crap)
        measure = shell_measure.keywords["measure"]
        self.assertIs(measure.func, shell_lang.measure_coverage)
        self.assertIs(measure.keywords["parse_shell"], shell_syntax.GRAPH_SHELL_PARSER)
        with self.assertRaisesRegex(ValueError, "'suite_translation' is not a measurement"):
            language_measurement(self.drivers, "suite_translation", "lisp")
        row: elisp_tests._ErtResult = {
            "position": 0, "id": "passing", "outcome": "ert-test-passed", "expected": True,
            "duration_seconds": 0.25, "file": "tests/suite.el", "worker_pid": 123, "started_at": 1.0,
            "ended_at": 1.25, "assertions": 1,
        }
        translated = elisp_tests._ert_record(row)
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
            languages.ShapeSources(Path("."), {path: source}, python_import_roots=()), parse_shell=driver,
        )
        function, = index[path].functions
        try:
            changes = shell_lang.measure_mutants(function, source, parse_shell=driver).changes
        except TypeError:
            previous = vars(shell_lang)["measure_mutants"]
            changes = previous(function, source, 1, parse_shell=driver).changes
        self.assertEqual([change.operator for change in changes], [
            "drop !", "-ne", "||", "=", "&&", "drop !", "-n", "||", "-le",
            "-z", "-lt", "-eq", "!=", "exit 1", "exit 0",
        ])
        for change in changes:
            with self.subTest(operator=change.operator, position=change.start):
                self.assertEqual(change.apply(source).splitlines()[1], source.splitlines()[1])
                driver(change.apply(source), path)

    def test_shell_mutation_names_a_missing_definition(self) -> None:
        path = "fixture.sh"
        source = b"f() { :; }\n"
        driver = shell_syntax.GRAPH_SHELL_PARSER
        index = shell_lang.measure_shape_facts(
            languages.ShapeSources(Path("."), {path: source}, python_import_roots=()), parse_shell=driver,
        )
        function, = index[path].functions
        assert isinstance(function, languages.NativeFunction)
        missing = replace(function, name="missing")
        with self.assertRaisesRegex(
            ValueError, r"fixture\.sh: shfmt JSON cannot locate function missing at line 1",
        ):
            shell_lang.measure_mutants(missing, source, parse_shell=driver)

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
