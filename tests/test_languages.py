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
    files,
    languages,
    module_graph,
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


type _Loop = ast.For | ast.AsyncFor | ast.comprehension
_READER_MEMBERS = {*vars(languages.Language), *languages.Language.capabilities(), "driver", "read"}


def _spelled(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _loop_languages(loop: _Loop) -> set[str]:
    """Name the variable that holds a language when the loop goes through languages."""
    key = loop.target.elts[0] if isinstance(loop.target, ast.Tuple) else loop.target
    grouped = "partition_languages" in _spelled(loop.iter)
    return {name for name in _spelled(key) if grouped or "language" in name}


def _resolves(node: ast.AST, variables: set[str]) -> bool:
    match node:
        case ast.Call(args=arguments):
            return any(isinstance(item, ast.Name) and item.id in variables for item in arguments)
        case ast.Subscript(slice=ast.Name(id=name)):
            return name in variables
        case ast.Attribute(value=value, attr=attribute):
            return attribute in _READER_MEMBERS and _resolves(value, variables)
    return False


def _called(node: ast.AST) -> str:
    match node:
        case ast.Call(func=ast.Name(id=name) | ast.Attribute(attr=name)):
            return name
    return ""


def _runs_reader(body: list[ast.AST], variables: set[str], members: set[str]) -> bool:
    """Tell whether code that names a language by VARIABLES looks up its reader and calls or passes it on."""
    nodes = [node for item in body for node in ast.walk(item)]
    readers, looked_up = set(members), set()
    for node in nodes:
        match node:
            case ast.Assign(targets=[target], value=value) | ast.AnnAssign(
                target=target, value=ast.expr() as value,
            ) | ast.NamedExpr(target=target, value=value) if _resolves(value, variables) or (
                isinstance(value, ast.Attribute) and _spelled(value) & readers
            ):
                readers |= _spelled(target)
                if _called(value).endswith(("_for", "_measurement", "_reader", "_driver")):
                    looked_up |= _spelled(target)
    for call in (node for node in nodes if isinstance(node, ast.Call)):
        match call.func:
            case ast.Name(id=name) if name in readers:
                return True
            case ast.Attribute(value=ast.Name(id=name), attr=attribute) if (
                name in readers and attribute in _READER_MEMBERS
            ):
                return True
            case ast.Call() | ast.Subscript() | ast.Attribute() if _resolves(call.func, variables):
                return True
        for item in call.args:
            if isinstance(item, ast.Name) and item.id in looked_up:
                return True
            if isinstance(item, ast.Attribute) and _resolves(item, variables):
                return True
    return False


def _loops(function: ast.AST) -> list[tuple[_Loop, list[ast.AST]]]:
    found: list[tuple[_Loop, list[ast.AST]]] = []
    for node in ast.walk(function):
        match node:
            case ast.For() | ast.AsyncFor():
                found.append((node, [*node.body]))
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp():
                found.extend((loop, [node.elt, *loop.ifs]) for loop in node.generators)
            case ast.DictComp():
                found.extend((loop, [node.key, node.value, *loop.ifs]) for loop in node.generators)
    return found


def _reader_loops(path: Path) -> list[str]:
    """Name the functions of a file that loop over languages and run the reader of each."""
    functions = [
        node for node in ast.walk(ast.parse(path.read_bytes()))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    helpers = {
        function.name for function in functions
        if "language" in {row.arg for row in function.args.args}
        and _runs_reader([*function.body], {"language"}, set())
    }

    def runs(loop: _Loop, body: list[ast.AST]) -> bool:
        variables = _loop_languages(loop)
        delegated = any(
            _resolves(call, variables) and _called(call) in helpers
            for item in body for call in ast.walk(item)
        )
        return bool(variables) and (
            delegated or _runs_reader(body, variables, _spelled(loop.target) - variables)
        )

    return [
        f"{path.relative_to(GATE).as_posix()}:{function.name}" for function in functions
        if any(runs(loop, body) for loop, body in _loops(function))
    ]


def _language_declarations(path: Path, tree: ast.Module) -> set[ast.AST]:
    allowed: set[ast.AST] = set()
    for node in ast.walk(tree):
        match node:
            case ast.Call(func=ast.Name(id="CatalogRule"), args=[_, ast.Tuple(elts=items), *_]):
                allowed.update(items)
            case ast.Call(func=ast.Attribute(value=ast.Name(id="CatalogRule"), attr="catalog"),
                          args=[ast.Tuple(elts=items), *_]):
                allowed.update(items)
            case ast.AnnAssign(target=ast.Name(id=name), value=ast.Call(args=[ast.Dict(keys=keys)])) if (
                path.name == "checks.py" and name in {"_NO_FIXTURE", "_NO_FLAG_FIXTURE"}
            ):
                allowed.update(key.elts[1] for key in keys if isinstance(key, ast.Tuple))
            case ast.ClassDef(name="SourceLanguage") if path.name == "files.py":
                for member in node.body:
                    if isinstance(member, ast.Assign):
                        allowed.update(ast.walk(member))
            case ast.Assign(targets=[ast.Name(id=name)]) if path.name == "files.py" and name in {
                "_LANGUAGE_BY_NAME", "_INTERPRETER_LANGUAGE", "_DATA_LANGUAGES", "_DISCOVERY_SUFFIX",
            }:
                allowed.update(ast.walk(node.value))
    return allowed


class LanguageRegistryTests(unittest.TestCase):
    maxDiff = None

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

    def language_files(self) -> set[Path]:
        root = GATE / "quality_gate"
        prefixes = tuple(f"{language}_" for language in (*self.drivers, "elisp", "shell"))
        runners = {
            "test_shards", "pytest_cost", "pytest_mutation_run", "suite_probe",
            "covrun", "coverage_tool", "unittest_bootstrap",
        }
        return {
            path for path in root.rglob("*.py")
            if path.stem.startswith(prefixes) or path.stem in runners
            or path.relative_to(root).parts[0] in {*self.drivers, "elisp", "shell"}
        }

    def test_language_files_import_no_check_result_or_run(self) -> None:
        offenders = []
        for path in sorted(self.language_files()):
            for node in ast.walk(ast.parse(path.read_bytes())):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    imports = {alias.name.split(".")[-1] for alias in node.names}
                    if isinstance(node, ast.ImportFrom) and node.module:
                        imports.add(node.module.split(".")[-1])
                    if imports & {"CheckResult", "CheckRun", "gate_result"}:
                        offenders.append(f"{path.relative_to(GATE)}:{node.lineno}: {ast.unparse(node)}")
        self.assertEqual("", "\n".join(offenders))

    def test_one_function_loops_over_languages_and_runs_their_readers(self) -> None:
        loops = [
            name for path in sorted((GATE / "quality_gate").rglob("*.py")) for name in _reader_loops(path)
        ]
        self.assertEqual("quality_gate/adapter_core.py:run_readers", "\n".join(loops))

    def test_shared_modules_import_no_language_file_and_name_no_language(self) -> None:
        root = GATE / "quality_gate"
        readers = self.language_files()
        modules = {path.relative_to(root).parts[0].removesuffix(".py") for path in readers}
        names = {*self.drivers, "emacs", "elisp", "shell", "python3", "sh"}
        offenders = []
        for path in sorted(set(root.rglob("*.py")) - readers - {root / "adapters.py"}):
            tree = ast.parse(path.read_bytes())
            allowed = _language_declarations(path, tree)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    imported = {
                        alias.name.removeprefix("quality_gate.").split(".")[0] for alias in node.names
                    }
                    if isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.removeprefix("quality_gate.").split(".")[0])
                    if imported.isdisjoint(modules):
                        continue
                elif node in allowed:
                    continue
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value.lower() not in names:
                        continue
                elif isinstance(node, ast.Attribute) and node.attr in SourceLanguage.__members__:
                    if not isinstance(node.value, ast.Name) or node.value.id != "SourceLanguage":
                        continue
                else:
                    continue
                offenders.append(f"{path.relative_to(GATE)}:{node.lineno}: {ast.unparse(node)}")
        self.assertEqual("", "\n".join(offenders))

    def test_made_up_language_receives_shared_check_results(self) -> None:
        from quality_gate.languages import EnvironmentFinding

        paths = ["first.madeup", "second.madeup"]
        try:
            record = languages.Language(
                comments=None,
                module_edges=lambda graph, sources, prepared: [module_graph.Edge(sources[0], sources[1], 1)],
                crap=None, swallowed_errors=None,
                test_definitions=lambda root, path: True,
                env_surface=lambda root, sources: ([EnvironmentFinding("MADE", sources[0], 1, "read")], []),
            )
        except TypeError as error:
            self.fail(f"cannot register test definitions for a new language: {error}")
        inventory = files.InventoryClasses(
            dict.fromkeys(paths, "madeup-test"), dict.fromkeys(paths, files.Source("madeup")),
            set(paths), gitlinks=set(),
        )
        context = replace(
            fixture_context(), classes=inventory, files=paths, inventory_files=paths,
            language_drivers={**self.drivers, "madeup": record},
        )
        with mock.patch.dict(files.InventoryClasses.TABLE, {
            "madeup-test": files._FileClass("madeup tests", "madeup", test=True),
        }):
            for check, rule in (
                (fixture_check("env_surface", "env_surface"), "env_surface/read"),
                (adapters.survey_graph_check(context.root, context.config.path), "module_graph/suite-import"),
            ):
                run = adapters.check_descriptor(check).run
                assert run is not None
                result = run(replace(context, check=check))
                self.assertEqual(result.outcome, "fail", result.reason)
                self.assertEqual([row["rule"] for row in result.to_json()["findings"]], [rule])
            missing = replace(record, test_definitions=None)
            check = adapters.survey_graph_check(context.root, context.config.path)
            run = adapters.check_descriptor(check).run
            assert run is not None
            result = run(replace(context, check=check, language_drivers={"madeup": missing}))
            self.assertEqual(result.outcome, "error")
            self.assertIn("madeup: test definitions not measured", str(result.reason))

    def test_source_launch_requires_the_interpreter_contract_of_the_run(self) -> None:
        from quality_gate import consumers

        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "caller.py").write_text('import subprocess\nsubprocess.run(["emacs", "-f", "work"])\n')
            context = replace(
                fixture_context(root=root), inventory_files=["caller.py"],
                language_drivers={"python": self.drivers["python"]},
            )
            with self.assertRaisesRegex(MeasurementUnavailableError, "lisp: launch contract not measured"):
                consumers.measure_consumers(context)

    def test_settings_only_measurement_reports_a_missing_reader(self) -> None:
        from quality_gate import speculative_generality

        adapter = speculative_generality.ADAPTER
        settings = speculative_generality._Policy(("settings.el",))
        context = replace(
            fixture_context(check=fixture_check(adapter.name, adapter.name, settings)),
            language_drivers={"lisp": replace(self.drivers["lisp"], speculative_generality=None)},
        )
        assert adapter.run is not None
        result = adapter.run(context)
        self.assertEqual(result.outcome, "error")
        self.assertIn("settings.el: lisp: speculative generality not measured", str(result.reason))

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
        yaml = self.drivers[SourceLanguage.YAML]
        self.assertIsNotNone(yaml.comments)
        assert yaml.comments is not None
        self.assertEqual(yaml.comments.__module__, "quality_gate.yaml_lang")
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

    def test_language_use_reads_file_classification_and_launches(self) -> None:
        try:
            from quality_gate import launches, usage
        except ImportError as error:
            self.fail(f"language-use reader missing: {error}")
        surface = languages.Surface("a.py", 2, languages.Surface.COMMAND, "bash", ())
        other = languages.Surface("a.py", 3, languages.Surface.STATE_PATH, "value")
        launch = launches.Launch("a.py", 4, launches.Entry.SCRIPT, "tool.sh", language="bash")
        try:
            surface_language = usage._surface_language(surface)
        except NotImplementedError as error:
            self.fail(f"language-use surface reader missing: {error}")
        self.assertEqual(surface_language, "bash")
        self.assertIsNone(usage._surface_language(other))
        self.assertEqual(list(usage._row_languages([surface, launch])), ["bash", "bash"])
        self.assertEqual(
            usage._direct_languages(
                {"a.py": "python", "b.md": "markdown", "c.unknown": None}, self.drivers,
            ),
            frozenset({"python"}),
        )
        self.assertTrue(usage._is_launch_source("a.py", "python", {}, self.drivers))
        inventory = files.InventoryClasses(
            {"a.py": "python-test"}, {"a.py": files.Source("python")}, set(), gitlinks=set(),
        )
        self.assertFalse(usage._is_launch_source("a.py", "python", inventory, self.drivers))
        mixed = files.InventoryClasses(
            {"a.py": "python", "b.py": "python-test"},
            {"a.py": files.Source("python"), "b.py": files.Source("python")},
            set(), gitlinks=set(),
        )
        self.assertEqual(
            usage._launch_sources(
                {"a.py": "python", "b.py": "python-test", "c.md": "markdown"},
                mixed, self.drivers,
            ),
            {"a.py": "python"},
        )
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "a.py"
            source.write_text("print('a')\n", encoding="utf-8")
            self.assertIsNotNone(usage._file_state(root, "a.py"))
            self.assertIsNone(usage._file_state(root, "missing.py"))
            key = usage._signature(root, ["a.py"], {"a.py": "python"}, self.drivers)
            self.assertEqual(key.root, str(root.resolve()))

            def surface_reader(_root: Path, _paths: list[str]) -> list[languages.Surface]:
                return [surface]

            def broken_reader(_root: Path, _paths: list[str]) -> list[languages.Surface]:
                raise ValueError("broken reader")

            def fallback_launch(
                _root: Path, _paths: list[str], _contracts: launches.ContractLookup,
            ) -> list[launches.Launch]:
                return [launch]

            python_record = self.drivers[SourceLanguage.PYTHON]
            registry: dict[str, languages.Language] = {
                "python": replace(python_record, surfaces=surface_reader),
            }
            found, unread = usage._launch_languages(root, {"a.py": "python"}, registry)
            self.assertEqual((found, unread), (["bash"], []))
            broken: dict[str, languages.Language] = {
                "python": replace(python_record, surfaces=broken_reader),
            }
            self.assertEqual(
                usage._launch_languages(root, {"a.py": "python"}, broken),
                ([], [("python", "broken reader")]),
            )
            self.assertEqual(
                usage._measured_use(root, {"a.py": "python"}, {}, registry, frozenset({"python"})).languages,
                frozenset({"python", "bash"}),
            )
            fallback: dict[str, languages.Language] = {
                "python": replace(python_record, surfaces=None, launches=fallback_launch),
            }
            reader = usage._launch_reader(fallback, "python")
            self.assertEqual(
                [row.language for row in reader(root, ["a.py"]) if isinstance(row, launches.Launch)],
                ["bash"],
            )
            contracts = languages.Languages(self.drivers).reader("launch_contract")
            self.assertEqual(
                [row.language for row in usage._program_reader(
                    fallback_launch, contracts, root, ["a.py"],
                )],
                ["bash"],
            )
            with self.assertRaisesRegex(MeasurementUnavailableError, "no language record"):
                usage._launch_reader({}, "python")
            absent: dict[str, languages.Language] = {
                "python": replace(python_record, surfaces=None, launches=None),
            }
            with self.assertRaisesRegex(MeasurementUnavailableError, "launches not measured"):
                usage._launch_reader(absent, "python")
            first = usage.languages_in_use(root, ["a.py"], {"a.py": "python"}, self.drivers)
            second = usage.languages_in_use(root, ["a.py"], {"a.py": "python"}, self.drivers)
            self.assertEqual((first.languages, first.unread), (frozenset({"python"}), ()))
            self.assertEqual(second, first)
            usage._CACHE.clear()
            result = usage._LanguageUse(frozenset({"python"}))
            usage._remember(key, result)
            self.assertEqual(usage._CACHE, {key: result})
            usage._remember(key, usage._LanguageUse(frozenset(), (("python", "failed"),)))
            self.assertEqual(usage._CACHE, {key: result})
            for index in range(usage._CACHE_ENTRIES + 1):
                usage._remember(
                    usage._CacheKey("root", (), (("driver", index),), (), "tools"), result,
                )
            self.assertNotIn(key, usage._CACHE)
            self.assertLessEqual(len(usage._CACHE), usage._CACHE_ENTRIES)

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
