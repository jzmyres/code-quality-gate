"""Compose the shipped check adapters and load policy against the registry."""
from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TypeGuard

from . import (
    adapter_core,
    api_shape,
    call_owner,
    change_cost,
    clones,
    comments,
    compat_shims,
    crap,
    documents,
    elisp_crap,
    elisp_facts,
    elisp_lang,
    elisp_lint,
    elisp_tests,
    embedded_programs,
    env_surface,
    fails_first,
    history,
    languages,
    lint,
    make_lang,
    module_depth,
    module_graph,
    names,
    path_scope,
    policy,
    python_env,
    python_facts,
    profile,
    python_api,
    python_call_owner,
    python_crap,
    python_lang,
    python_programs,
    python_syntax,
    python_tests,
    python_types,
    secrets,
    shape,
    shell_crap,
    shell_facts,
    shell_lang,
    shell_lint,
    source_chars,
    speculative_generality,
    surface_owner,
    suites,
    swallowed_errors,
    test_results,
    toml_lang,
    type_check,
    untyped_interior,
    unused,
    variant_dispatch,
    verification,
    yaml_lang,
)
from .adapter_core import ADAPTERS as ADAPTERS
from .adapter_core import AdapterContext as AdapterContext
from .adapter_core import AdapterDescriptor as AdapterDescriptor
from .api_contract import ApiFinding, ApiSources, InterfaceDeclarations
from .crap_evidence import CrapDriver
from .file_reads import FileRead, FileReadDriver
from .files import InventoryClasses, Repository, SourceLanguage, select_files
from .graph_evidence import DependencyEvidence as DependencyEvidence
from .graph_evidence import GraphCache as GraphCache
from .languages import EnvironmentFinding, Surface
from .launches import ContractLookup, Launch
from .mutation import MutationOptions as MutationOptions
from .policy import Config
from .policy import ConfigError as ConfigError
from .policy import ParsedSpec as ParsedSpec
from .policy import CHECK_BUDGET_SECONDS, GateError
from .runner import Scratch
from .shell_syntax import GRAPH_SHELL_PARSER

_adapter_names = AdapterDescriptor.adapter_names
_remove_adapter = AdapterDescriptor.remove_adapter
bounded_graph_report = module_graph.bounded_report
measure_history = history.measure


def _python_definitions(root: Path, path: str) -> list[str]:
    return python_crap.definition_identities(root, [path])


def _elisp_definitions(root: Path, path: str) -> list[str]:
    return elisp_crap.definition_identities(root, [path])


_shell_outgoing_edges = partial(shell_lang.measure_outgoing_edges, parse_shell=GRAPH_SHELL_PARSER)


def _environment_occurrences(
    result: tuple[list[EnvironmentFinding], list[str]],
) -> Iterator[tuple[str, str, str | None]]:
    rows, errors = result
    if errors:
        raise GateError(errors[0])
    for row in rows:
        if row.read:
            yield row.access, row.path, row.name if row.access == "read" else row.signature


def _python_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    return _environment_occurrences(python_env.measure_env_surface(root, [path]))


def _elisp_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    result = elisp_facts.measure_env_surface(root, [path], budget=CHECK_BUDGET_SECONDS)
    return _environment_occurrences(result)


def _shell_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    return _environment_occurrences(shell_lang.measure_env_surface(root, [path]))


def _python_suppressions(root: Path, files: list[str]) -> Iterator[tuple[str, languages.Suppressions]]:
    for path in files:
        yield path, python_lang.measure_suppressions(path, Repository(root).read_text(path))


_NOT_IMPLEMENTED = 'def {name}(*args, **kwargs):\n    raise NotImplementedError("not implemented")\n'


def _python_suite_definitions(
    _spec: policy.AdapterSpec, root: Path, files: list[str],
) -> Iterator[test_results.Definition]:
    for path in files:
        if path.endswith(".py"):
            for name, scope in python_syntax.definition_names(root, path):
                if not scope:
                    stub = _NOT_IMPLEMENTED.format(name=name)
                else:
                    placeholder = "_qg_not_implemented"
                    stub = (
                        f"{_NOT_IMPLEMENTED.format(name=placeholder)}"
                        f"{scope}.{name} = {placeholder}\ndel {placeholder}\n"
                    )
                yield test_results.Definition(name, f"{path}:{scope}", path, stub)


def _elisp_suite_definitions(
    spec: policy.AdapterSpec, root: Path, files: list[str],
) -> Iterator[test_results.Definition]:
    assert isinstance(spec, elisp_tests.ElispTestsSpec)
    sources = [path for path in files if path.endswith(".el")]
    if sources:
        for path, name, stub in elisp_lang.definitions(root, sources, spec.budget_seconds):
            yield test_results.Definition(name, "", path, stub)


_ELISP_DECLARATIONS = InterfaceDeclarations(
    definers=frozenset({
        "defcustom", "defface", "defgroup", "define-minor-mode", "define-global-minor-mode",
        "define-globalized-minor-mode", "define-derived-mode", "defvar-keymap",
    }),
    marks=frozenset({";;;###autoload", "interactive"}),
    variable_definers=frozenset({"defvar", "defconst"}),
    hook_runners=MappingProxyType({
        "run-hooks": None,
        "run-mode-hooks": None,
        "run-hook-with-args": 1,
        "run-hook-with-args-until-success": 1,
        "run-hook-with-args-until-failure": 1,
        "run-hook-wrapped": 1,
        "run-hook-query-error-with-timeout": 1,
    }),
)


def _elisp_api_shape(sources: ApiSources) -> list[ApiFinding]:
    paths = [path for path in sources.paths if path not in sources.tests]
    return elisp_lang.measure_api(sources.root, paths).findings(sources.selected, sources.consumed)


def _elisp_interfaces(root: Path, paths: list[str]) -> frozenset[tuple[str, str]]:
    return elisp_lang.measure_api(root, paths).interfaces(_ELISP_DECLARATIONS)


def _elisp_launches(root: Path, paths: list[str], contracts: ContractLookup) -> list[Launch]:
    return elisp_lang.measure_api(root, paths).launches(contracts)


def _elisp_surfaces(root: Path, paths: list[str]) -> list[Surface]:
    return elisp_lang.measure_surfaces(root, paths).external()


def _elisp_file_reads(root: Path, paths: list[str]) -> list[FileRead]:
    return elisp_lang.measure_surfaces(root, paths).file_reads()


def _elisp_forms(root: Path, forms: list[str]) -> list[frozenset[str]]:
    with Scratch.directory(prefix="qg-elisp-forms-") as temporary:
        paths = [str(Path(temporary) / f"{index}.el") for index in range(len(forms))]
        for path, form in zip(paths, forms, strict=True):
            Path(path).write_text(form, encoding="utf-8")
        return elisp_lang.measure_api(root, paths).references()


_PYTHON_DECLARATIONS = python_api.Declarations(export_list=python_syntax.EXPORT_LIST, main_module="__main__")


LANGUAGE_DRIVERS: Mapping[str, languages.Language] = MappingProxyType({
    SourceLanguage.LISP: languages.Language(
        elisp_lang.measure_comments,
        elisp_lang.measure_edges,
        elisp_crap.DRIVER,
        elisp_lang.measure_swallowed_errors,
        elisp_lang.measure_compat_shims,
        elisp_lang.measure_speculative_generality,
        test_definitions=elisp_facts.test_definitions,
        code_forms=elisp_lang.measure_code_forms,
        env_surface=elisp_facts.measure_env_surface,
        embedded_programs=elisp_lang.EMBEDDED_PROGRAMS.sources,
        program_definitions=elisp_lang.EMBEDDED_PROGRAMS.definitions,
        definitions=_elisp_definitions,
        outgoing_edges=elisp_lang.measure_outgoing_edges,
        environment_reads=_elisp_environment_reads,
        variant_shapes=elisp_lang.measure_variant_shapes,
        launch_contract=elisp_facts.interpreter_entries,
        reads_settings=True,
        fixed_positions={
            "arg0": frozenset({
                "require", "featurep", "provide", "executable-find", "call-process", "process-file",
            }),
            "arg1": frozenset({"declare-function"}),
            "arg2": frozenset({"start-process", "start-file-process", "call-process-region"}),
            "data": frozenset({"message", "error", "user-error", "format", "warn"}),
            "signal-data": frozenset({"signal"}),
            "keywords": frozenset({"make-process", "make-network-process", "start-process"}),
            "argv": frozenset({"make-process"}),
            "columns": frozenset({"tabulated-list-format"}),
            "sort-key": frozenset({"tabulated-list-sort-key"}),
        },
        lint=elisp_lint.measure,
        suite=test_results.SuiteDriver(
            keys=("suite", "load_path", "budget_seconds"),
            parse=elisp_tests.parse_spec,
            command=elisp_tests.prepare_suite,
            instrumented_languages=frozenset({SourceLanguage.LISP}),
            missing_test_cpu_reason=(
                "no per-test CPU evidence from ERT (requires current-cpu-time and child CPU counters)"
            ),
            probe=elisp_tests.probe_suite,
            definitions=_elisp_suite_definitions,
            full_measurement_reason="ERT suite runtime dependencies have no measurement contract",
            sharded_sampling=True,
            merge_evidence=elisp_tests.merge_edebug_evidence,
        ),
        names=elisp_lang.measure_names,
        shape_facts=elisp_lang.measure_shape_facts,
        mutants=elisp_lang.measure_mutants,
        mutation_runner=elisp_tests.MUTATION_RUNNER,
        required_mutation_suite=elisp_tests.required_mutation_suite,
        api_shape=_elisp_api_shape,
        interfaces=_elisp_interfaces,
        launches=_elisp_launches,
        forms=_elisp_forms,
        surfaces=_elisp_surfaces,
        file_reads=_elisp_file_reads,
        suppressions=elisp_lang.measure_suppressions,
        dynamic_evaluations=elisp_lang.measure_dynamic_evaluations,
        private_name=elisp_lang.is_private_name,
    ),
    SourceLanguage.BASH: languages.Language(
        shell_lang.measure_comments,
        shell_lang.measure_edges,
        CrapDriver(
            check_id="shell-crap",
            measure=partial(
                shell_crap.measure_crap,
                measure=partial(shell_lang.measure_coverage, parse_shell=GRAPH_SHELL_PARSER),
            ),
            metric_version="shell-xtrace/1",
        ),
        shell_lang.measure_swallowed_errors,
        shell_lang.measure_compat_shims,
        test_definitions=shell_facts.test_definitions,
        code_forms=partial(shell_lang.measure_code_forms, parse_shell=GRAPH_SHELL_PARSER),
        env_surface=shell_lang.measure_env_surface,
        embedded_programs=shell_lang.EMBEDDED_PROGRAMS.sources,
        program_definitions=shell_lang.EMBEDDED_PROGRAMS.definitions,
        outgoing_edges=_shell_outgoing_edges,
        environment_reads=_shell_environment_reads,
        variant_shapes=partial(shell_lang.measure_variant_shapes, parse_shell=GRAPH_SHELL_PARSER),
        fixed_positions={
            "source-file": frozenset({"source", "."}),
            "message": frozenset({"echo", "printf", "logger"}),
            "command": frozenset({"command", "exec"}),
        },
        sourced_tables=True,
        shape_facts=partial(shell_lang.measure_shape_facts, parse_shell=GRAPH_SHELL_PARSER),
        mutants=partial(shell_lang.measure_mutants, parse_shell=GRAPH_SHELL_PARSER),
        mutation_runner=languages.MutationRunner(),
        launch_contract=shell_facts.interpreter_entries,
        suite_languages=("python", "lisp"),
        lint=shell_lint.measure,
        suppressions=partial(shell_lang.measure_suppressions, parse_shell=GRAPH_SHELL_PARSER),
        launches=partial(
            shell_lang.measure_launches,
            parse_shell=GRAPH_SHELL_PARSER,
        ),
        surfaces=partial(shell_lang.measure_surfaces, parse_shell=GRAPH_SHELL_PARSER),
        file_reads=partial(shell_lang.measure_file_reads, parse_shell=GRAPH_SHELL_PARSER),
        dynamic_evaluations=partial(shell_lang.measure_dynamic_evaluations, parse_shell=GRAPH_SHELL_PARSER),
    ),
    SourceLanguage.PYTHON: languages.Language(
        python_facts.measure_comments,
        python_lang.measure_edges,
        python_crap.DRIVER,
        python_lang.measure_swallowed_errors,
        python_lang.measure_compat_shims,
        python_lang.measure_speculative_generality,
        test_definitions=python_facts.test_definitions,
        code_forms=python_facts.measure_code_forms,
        env_surface=python_env.measure_env_surface,
        embedded_programs=python_programs.EMBEDDED_PROGRAMS.sources,
        program_definitions=python_programs.EMBEDDED_PROGRAMS.definitions,
        requires_error_root=True,
        definitions=_python_definitions,
        outgoing_edges=python_lang.measure_outgoing_edges,
        environment_reads=_python_environment_reads,
        variant_shapes=python_lang.measure_variant_shapes,
        module_paths=python_facts.module_paths,
        launch_contract=python_facts.interpreter_entries,
        fixed_positions={
            "message": frozenset({"print", "builtins.print"}),
            "logging": frozenset({
                "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log",
            }),
            "logger": frozenset({"logging.getLogger", "logging.Logger", "logging.LoggerAdapter"}),
        },
        lint=lambda root, files, spec: python_lang.measure_lint(root, files, spec),
        suite=test_results.SuiteDriver(
            keys=("run", "budget_seconds"),
            parse=lambda raw, _root, path, key: python_tests.parse_spec(raw, path, key),
            command=python_tests.prepare_suite,
            selection_refusal=python_tests.selection_refusal,
            merge_evidence=python_tests.merge_coverage_evidence,
            instrumented_languages=frozenset({SourceLanguage.PYTHON, SourceLanguage.BASH}),
            missing_test_cpu_reason="suite driver provided no per-test CPU evidence",
            probe=python_tests.probe_suite,
            definitions=_python_suite_definitions,
            location_coverage="partial",
            full_measurement_reason="Python suite runtime dependencies have no measurement contract",
        ),
        names=python_lang.measure_names,
        shape_facts=python_lang.measure_shape_facts,
        mutants=python_lang.measure_mutants,
        mutation_runner=python_lang.MUTATION_RUNNER,
        required_mutation_suite=python_lang.required_mutation_suite,
        types=python_types.measure,
        api_shape=python_api.measure,
        interfaces=partial(python_api.measure_interfaces, declarations=_PYTHON_DECLARATIONS),
        launches=python_lang.Launches.entries,
        call_owner=python_call_owner.measure_call_owner,
        untyped_interior=python_lang.measure_untyped_interior,
        module_initializer="__init__.py",
        surfaces=python_lang.measure_surfaces,
        file_reads=python_lang.measure_file_reads,
        suppressions=_python_suppressions,
        dynamic_evaluations=python_lang.measure_dynamic_evaluations,
        private_name=python_syntax.is_private_name,
    ),
    SourceLanguage.MAKE: languages.Language(
        make_lang.measure_comments, None, None, None,
        launches=partial(
            shell_lang.measure_make_launches,
            parse_shell=GRAPH_SHELL_PARSER,
        ),
        profile=False,
    ),
    SourceLanguage.TOML: languages.Language(
        toml_lang.measure_comments, None, None, None, profile=False,
    ),
    SourceLanguage.YAML: languages.Language(
        yaml_lang.measure_comments, None, None, None, profile=False,
    ),
})


_register_adapter = partial(
    AdapterDescriptor.register_adapter,
    capabilities=languages.Language.capabilities(), language_drivers=LANGUAGE_DRIVERS,
    peers=ADAPTERS.values(),
)


def language_drivers() -> Mapping[str, languages.Language]:
    """Provide the composed language and configuration readers for check execution."""
    return LANGUAGE_DRIVERS


@dataclass
class ReadEvidence:
    """Accumulate readers and the changed inputs their patterns account for."""
    paths: frozenset[str]
    targets: set[str]
    matched: set[str] = field(default_factory=set)
    unknown: int = 0
    unsupported: list[str] = field(default_factory=list)

    def include(self, language: str | None, root: Path, paths: list[str]) -> None:
        """Keep each matching reader once, even when several inputs match."""
        reader: FileReadDriver | None = adapter_core.declared_reader(LANGUAGE_DRIVERS, "file_reads", language)
        if reader is None:
            self.unsupported.append(str(language))
            return
        for read in reader(root, paths):
            self.unknown += read.unresolved
            for path in self.paths:
                if read.matches(path):
                    self.matched.add(path)
                    self.targets.add(read.path)


def check_descriptor(check: policy.CheckDef) -> AdapterDescriptor:
    """Resolve a runnable adapter with the configured language driver's capabilities."""
    descriptor = AdapterDescriptor.adapter_for(check.adapter)
    if descriptor is None or descriptor.run is None:
        raise GateError(f"unsupported adapter {check.adapter!r}")
    language = check.language
    if language is not None and descriptor.with_language is not None:
        return descriptor.with_language(descriptor, language)
    return descriptor


def _public_definition_names(
    identities: Iterable[Hashable], prefix: str, private: Callable[[str], bool],
) -> list[str]:
    public: list[str] = []
    for identity in identities:
        if isinstance(identity, str):
            name = identity.removeprefix(prefix)
            if not any(map(private, name.split("."))):
                public.append(name)
    return public


def public_definition_names(root: Path, path: str, language: str) -> list[str] | None:
    """Name callable definitions within their file by the public-name rules of the coverage reports."""
    record = LANGUAGE_DRIVERS.get(language)
    if record is None or record.definitions is None or record.private_name is None:
        return None
    try:
        identities = record.definitions(root, path)
    except GateError:
        return None
    return _public_definition_names(identities, f"{path}:", record.private_name)


def survey_graph_check(root: Path, path: Path) -> policy.CheckDef:
    """Build the module graph check that a survey measures."""
    descriptor = module_graph.ADAPTER
    assert descriptor.parse is not None
    graph = descriptor.parse({}, root, path, "checks.module-graph")
    return policy.CheckDef(
        id="module-graph", adapter=descriptor.name,
        metric_version=graph.metric_version, evidence=graph.evidence,
        spec=graph.spec,
        threshold=graph.threshold, descriptor=descriptor, layer=descriptor.layer,
    )


_source_driver = partial(adapter_core.language_measurement, LANGUAGE_DRIVERS)


def measure_change_cost(root: Path, base: str, head: str | None) -> change_cost.Cost:
    """Compare the named commits using the registered source readers and report where edits land."""
    return change_cost.measure(root, base, head, driver_for=_source_driver)


_SHIPPED = (
    clones.ADAPTER,
    source_chars.ADAPTER,
    path_scope.ADAPTER,
    suites.bind(LANGUAGE_DRIVERS),
    fails_first.ADAPTER,
    api_shape.ADAPTER,
    lint.ADAPTER,
    type_check.ADAPTER,
    crap.bind(LANGUAGE_DRIVERS),
    shape.ADAPTER,
    unused.ADAPTER,
    variant_dispatch.ADAPTER,
    verification.ADAPTER,
    module_graph.ADAPTER,
    module_depth.ADAPTER,
    surface_owner.ADAPTER,
    call_owner.ADAPTER,
    env_surface.ADAPTER,
    untyped_interior.ADAPTER,
    comments.ADAPTER,
    swallowed_errors.ADAPTER,
    compat_shims.ADAPTER,
    speculative_generality.ADAPTER,
    names.ADAPTER,
    secrets.ADAPTER,
    embedded_programs.ADAPTER,
    documents.ADAPTER,
)
for _descriptor in _SHIPPED:
    _register_adapter(_descriptor, peers=_SHIPPED)


def _selection_can_skip_adapter(
    descriptor: policy.PolicyAdapter | None, context: AdapterContext,
) -> TypeGuard[AdapterDescriptor]:
    if not isinstance(descriptor, AdapterDescriptor):
        return False
    rule = descriptor.profile_rule
    if rule.driver == "suite":
        return False
    predicate = descriptor.can_skip_empty_selection
    return not rule.repository_wide if predicate is None else predicate(context)


def empty_class_selection(context: AdapterContext) -> tuple[list[str], str | None] | None:
    """Explain when a check has no selected files despite covering an inventoried language."""
    check = context.check
    descriptor = check.descriptor
    if not _selection_can_skip_adapter(descriptor, context):
        return None
    selected, names = select_files(
        context.config, check, context.inventory_files, context.classes, context.language_drivers,
    )
    if not set(selected).isdisjoint(context.files):
        return None
    if selected:
        return names, None
    rule = descriptor.profile_rule
    language = descriptor.requires_suite_coverage
    drivers = languages.Languages(
        LANGUAGE_DRIVERS if language is None else {language: LANGUAGE_DRIVERS[language]},
    ).profiled()
    files = context.inventory_files
    if descriptor.selects_inventory_code:
        assert isinstance(context.classes, InventoryClasses)
        files = sorted(context.classes.code_paths)
    return names, rule.empty_selection_reason(files, context.classes, drivers)


def candidate_policy(root: Path) -> policy.ConfigDocument:
    """Read the repository policy once, so its digest survives a later refusal."""
    path = root / policy.ConfigDocument.POLICY_NAME
    raw = Repository(root).read_input(path.name)
    if raw is None:
        raise policy.ConfigError(f"{path}: expected a configuration file, got missing")
    return policy.ConfigDocument(path, raw)


def load_config(
    root: Path, document: policy.ConfigDocument | None = None,
) -> Config:
    """Enforce the standard profile of the repository policy against the candidate inventory.

    DOCUMENT is the policy the caller has already read.
    """
    config = (document or candidate_policy(root)).config(ADAPTERS)
    return profile.validate(root, config, LANGUAGE_DRIVERS)
