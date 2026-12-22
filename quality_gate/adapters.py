"""Compose the shipped check adapters and load policy against the registry."""
from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import NamedTuple, TypeGuard

from . import (
    adapter_core,
    api_shape,
    change_cost,
    clones,
    command,
    comments,
    compat_shims,
    crap,
    elisp_batch,
    elisp_crap,
    elisp_lang,
    elisp_lint,
    elisp_tests,
    env_surface,
    fails_first,
    history,
    languages,
    lint,
    module_depth,
    module_graph,
    mutation,
    names,
    path_scope,
    policy,
    profile,
    python_api,
    python_crap,
    python_lang,
    python_syntax,
    python_tests,
    python_types,
    secrets,
    shape,
    shell_crap,
    shell_lang,
    shell_lint,
    source_chars,
    speculative_generality,
    surface_owner,
    suites,
    swallowed_errors,
    test_cost,
    test_only,
    test_results,
    type_check,
    untyped_interior,
    variant_dispatch,
    verification,
)
from .adapter_core import ADAPTERS as ADAPTERS
from .adapter_core import AdapterContext as AdapterContext
from .adapter_core import AdapterDescriptor as AdapterDescriptor
from .api_contract import ApiFinding, ApiSources, LispDeclarations
from .elisp import list_command
from .files import InventoryClasses, Repository, SourceLanguage, select_files
from .graph_evidence import DependencyEvidence as DependencyEvidence
from .graph_evidence import ElispGraphRows
from .graph_evidence import GraphCache as GraphCache
from .json_input import JsonValue
from .languages import EnvironmentFinding
from .launches import Launch
from .policy import Config
from .policy import ConfigError as ConfigError
from .policy import ParsedSpec as ParsedSpec
from .policy import RATCHET_BUDGET_SECONDS, GateError
from .run_state import RunState
from .runner import ExecutionOutcome, RunLimits, run, Scratch
from .shell_syntax import GRAPH_SHELL_PARSER

_adapter_names = AdapterDescriptor.adapter_names
_remove_adapter = AdapterDescriptor.remove_adapter
bounded_graph_report = module_graph.bounded_report
measure_history = history.measure


def _python_definitions(root: Path, path: str) -> list[str]:
    return python_crap.definition_identities(root, [path])


def _elisp_definitions(root: Path, path: str) -> list[str]:
    return elisp_crap.definition_identities(root, [path])


class _ElispFeatureEdge(NamedTuple):
    path: str
    form: str
    feature: tuple[int, ...]
    deferred: JsonValue


class _ElispFilenameEdge(NamedTuple):
    path: str
    form: str
    name: str
    exact: bool
    append: bool
    deferred: JsonValue


type _ElispEdge = _ElispFeatureEdge | _ElispFilenameEdge


def _elisp_outgoing_edges(root: Path, path: str) -> Iterator[_ElispEdge]:
    with Scratch.directory(prefix="qg-change-elisp-") as directory:
        state = RunState(Path(directory))
        report = state.result
        manifest = state.write_source_manifest({"sources": [path]}, ensure_ascii=True)
        command = list_command(elisp_batch.MODULE_GRAPH_READER)
        child = run(
            [*command, str(manifest), str(report)],
            cwd=root,
            limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS),
        )
        if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
            raise GateError(child.error or child.stderr_text.strip() or f"Emacs reader: {child.execution}")
        rows = elisp_lang.graph_elisp_report(report, [path], set())
    yield from _elisp_edge_lookups(path, rows)


def _elisp_edge_lookups(path: str, rows: ElispGraphRows) -> Iterator[_ElispEdge]:
    for row in rows[path]:
        deferred_value = row.get("deferred", False)
        assert isinstance(deferred_value, (str, int, float, type(None), list, dict))
        deferred: JsonValue = deferred_value
        match row:
            case {elisp_lang.GraphField.KIND: "feature-lookup"}:
                yield _ElispFeatureEdge(path, "require", elisp_lang.feature_key(row), deferred)
            case {elisp_lang.GraphField.KIND: "filename-lookup", "form": str() as form,
                  elisp_lang.GraphField.NAME: str() as name,
                  "exact": bool() as exact, "append": bool() as append}:
                yield _ElispFilenameEdge(path, form, name, exact, append, deferred)
            case {elisp_lang.GraphField.KIND: "reader-error" | "outside", "message": str() as reason} if (
                row.get("form") != "provide"
            ):
                raise ValueError(reason)


def _shell_outgoing_edges(root: Path, path: str) -> Iterator[tuple[str, str, str]]:
    scripts = shell_lang.read_shell(root, [path], GRAPH_SHELL_PARSER)
    for _, _, call in shell_lang.shell_dependencies(scripts):
        if call.path is None:
            raise ValueError(call.reason or f"computed {call.kind} target {call.operand!r}")
        yield path, call.kind, call.path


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
    return _environment_occurrences(env_surface.measure(root, [path]))


def _elisp_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    result = env_surface.measure(root, [path], budget=RATCHET_BUDGET_SECONDS)
    return _environment_occurrences(result)


def _shell_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    return _environment_occurrences(shell_lang.measure_env_surface(root, [path]))


def _required_mutation_suite(
    context: AdapterContext, check: policy.CheckDef,
) -> languages.MutationSuite | None:
    """Build the mutation suite that the required check's own producer supplies."""
    if isinstance(check.spec, command.CommandSpec):
        return command.mutation_suite(context, check)
    if isinstance(check.spec, elisp_tests.ElispTestsSpec):
        return elisp_tests.required_mutation_suite(context, check)
    return python_lang.required_mutation_suite(context, check)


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
    assert isinstance(spec, adapter_core.ElispTestsSpec)
    sources = [path for path in files if path.endswith(".el")]
    if sources:
        for path, name, stub in elisp_lang.definitions(root, sources, spec.budget_seconds):
            yield test_results.Definition(name, "", path, stub)


_ELISP_DECLARATIONS = LispDeclarations(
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


def _elisp_launches(root: Path, paths: list[str]) -> list[Launch]:
    return elisp_lang.measure_api(root, paths).launches()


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
        env_surface=env_surface.measure,
        definitions=_elisp_definitions,
        outgoing_edges=_elisp_outgoing_edges,
        environment_reads=_elisp_environment_reads,
        variant_shapes=elisp_lang.measure_variant_shapes,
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
            run=elisp_tests.run_tests,
            run_alone=elisp_tests.run_alone,
            run_selection=None,
            instrumented_languages=frozenset({SourceLanguage.LISP}),
            missing_test_cpu_reason=(
                "no per-test CPU evidence from ERT (requires current-cpu-time and child CPU counters)"
            ),
            probe=elisp_tests.probe_suite,
            definitions=_elisp_suite_definitions,
            full_measurement_reason="ERT suite runtime dependencies have no measurement contract",
        ),
        names=elisp_lang.measure_names,
        shape_facts=elisp_lang.measure_shape_facts,
        mutants=elisp_lang.measure_mutants,
        mutation_runner=elisp_tests.MUTATION_RUNNER,
        api_shape=_elisp_api_shape,
        interfaces=_elisp_interfaces,
        launches=_elisp_launches,
        forms=_elisp_forms,
        surfaces=elisp_lang.measure_surfaces,
        suppressions=elisp_lang.measure_suppressions,
        dynamic_evaluations=elisp_lang.measure_dynamic_evaluations,
        private_name=elisp_lang.is_private_name,
    ),
    SourceLanguage.BASH: languages.Language(
        shell_lang.measure_comments,
        shell_lang.measure_edges,
        replace(
            crap.ADAPTER,
            run=partial(
                shell_crap.run_shell_crap,
                measure=partial(shell_lang.measure_coverage, parse_shell=GRAPH_SHELL_PARSER),
            ),
            requires_suite_coverage=SourceLanguage.BASH,
            metric_version=lambda _suite: "shell-xtrace/1",
        ),
        shell_lang.measure_swallowed_errors,
        shell_lang.measure_compat_shims,
        env_surface=shell_lang.measure_env_surface,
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
        mutation_runner=languages.MutationRunner(required_suite=_required_mutation_suite),
        lint=shell_lint.measure,
        suppressions=partial(shell_lang.measure_suppressions, parse_shell=GRAPH_SHELL_PARSER),
        launches=partial(shell_lang.measure_launches, parse_shell=GRAPH_SHELL_PARSER),
        surfaces=partial(shell_lang.measure_surfaces, parse_shell=GRAPH_SHELL_PARSER),
        dynamic_evaluations=partial(shell_lang.measure_dynamic_evaluations, parse_shell=GRAPH_SHELL_PARSER),
    ),
    SourceLanguage.PYTHON: languages.Language(
        comments.measure_python,
        python_lang.measure_edges,
        python_crap.DRIVER,
        python_lang.measure_swallowed_errors,
        python_lang.measure_compat_shims,
        python_lang.measure_speculative_generality,
        env_surface=env_surface.measure,
        definitions=_python_definitions,
        outgoing_edges=python_lang.measure_outgoing_edges,
        environment_reads=_python_environment_reads,
        variant_shapes=python_lang.measure_variant_shapes,
        fixed_positions={
            "message": frozenset({"print", "builtins.print"}),
            "logging": frozenset({
                "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log",
            }),
            "logger": frozenset({"logging.getLogger", "logging.Logger", "logging.LoggerAdapter"}),
        },
        lint=lambda root, files, spec: python_lang.measure_lint(root, files, spec),
        suite=test_results.SuiteDriver(
            keys=("run", "tests_pattern", "skipped_pattern", "budget_seconds", "coverage"),
            parse=lambda raw, _root, path, key: python_tests.parse_spec(raw, path, key),
            run=python_tests.run_python_tests,
            run_alone=python_tests.run_alone,
            run_selection=python_tests.run_selection,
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
        mutation_runner=replace(python_lang.MUTATION_RUNNER, required_suite=_required_mutation_suite),
        types=python_types.measure,
        api_shape=python_api.measure,
        interfaces=partial(python_api.measure_interfaces, declarations=_PYTHON_DECLARATIONS),
        launches=python_lang.measure_launches,
        untyped_interior=python_lang.measure_untyped_interior,
        module_initializer="__init__.py",
        surfaces=python_lang.measure_surfaces,
        suppressions=_python_suppressions,
        dynamic_evaluations=python_lang.measure_dynamic_evaluations,
        private_name=python_syntax.is_private_name,
    ),
    SourceLanguage.MAKE: languages.Language(
        comments.measure_make, None, None, None,
        launches=partial(shell_lang.measure_make_launches, parse_shell=GRAPH_SHELL_PARSER), profile=False,
    ),
    SourceLanguage.TOML: languages.Language(
        comments.measure_toml, None, None, None, profile=False,
    ),
    SourceLanguage.YAML: languages.Language(
        comments.measure_yaml, None, None, None, profile=False,
    ),
})


_register_adapter = partial(
    AdapterDescriptor.register_adapter,
    capabilities=languages.Language.capabilities(), language_drivers=LANGUAGE_DRIVERS,
)


def language_drivers() -> Mapping[str, languages.Language]:
    """Provide the composed language and configuration readers for check execution."""
    return LANGUAGE_DRIVERS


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


def survey_graph_check(root: Path, path: Path, classes: list[str]) -> policy.CheckDef:
    """Build a module graph check narrowed to the derived classes; an empty list selects no files."""
    descriptor = module_graph.ADAPTER
    assert descriptor.parse is not None
    graph = descriptor.parse({}, root, path, "checks.module-graph")
    return policy.CheckDef(
        id="module-graph", adapter=descriptor.name,
        metric_version=graph.metric_version, evidence=graph.evidence,
        spec=graph.spec,
        threshold=graph.threshold, descriptor=descriptor, layer=descriptor.layer,
        classes=tuple(classes),
    )


_source_driver = partial(adapter_core.language_measurement, LANGUAGE_DRIVERS)


def measure_change_cost(root: Path, base: str, head: str | None) -> change_cost.Cost:
    """Compare the named commits using the registered source readers and report where edits land."""
    return change_cost.measure(root, base, head, driver_for=_source_driver)


for _descriptor in (
    command.ADAPTER,
    clones.ADAPTER,
    source_chars.ADAPTER,
    path_scope.ADAPTER,
    suites.bind(LANGUAGE_DRIVERS),
    test_cost.ADAPTER,
    fails_first.ADAPTER,
    api_shape.ADAPTER,
    lint.ADAPTER,
    type_check.ADAPTER,
    crap.bind(LANGUAGE_DRIVERS),
    shape.ADAPTER,
    test_only.ADAPTER,
    mutation.bind(LANGUAGE_DRIVERS),
    variant_dispatch.ADAPTER,
    verification.ADAPTER,
    module_graph.ADAPTER,
    module_depth.ADAPTER,
    surface_owner.ADAPTER,
    env_surface.ADAPTER,
    untyped_interior.ADAPTER,
    comments.ADAPTER,
    swallowed_errors.ADAPTER,
    compat_shims.ADAPTER,
    speculative_generality.ADAPTER,
    names.ADAPTER,
    secrets.ADAPTER,
):
    _register_adapter(_descriptor)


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
    return names, rule.empty_selection_reason(context.inventory_files, context.classes, drivers)


def candidate_policy(root: Path) -> policy.ConfigDocument:
    """Read the repository policy once, so its digest survives a later refusal."""
    path = root / policy.ConfigDocument.POLICY_NAME
    raw = Repository(root).read_input(path.name)
    if raw is None:
        raise policy.ConfigError(f"{path}: expected a configuration file, got missing")
    return policy.ConfigDocument(path, raw)


def parse_config(document: policy.ConfigDocument, *, allow_unknown: bool) -> Config:
    """Validate adapter declarations and class selections without inspecting the worktree."""
    config = document.config(ADAPTERS, allow_unknown=allow_unknown)
    for check in config.checks.values():
        unknown = sorted(set(check.classes or ()) - InventoryClasses.TABLE.keys())
        if unknown:
            raise ConfigError(
                f"{config.path}: checks.{check.id}.classes: expected inventory classes from "
                f"[{', '.join(sorted(InventoryClasses.TABLE))}], got unknown classes {unknown}"
            )
    return config


def load_config(
    root: Path, document: policy.ConfigDocument | None = None, *, allow_unknown: bool = False,
) -> Config:
    """Enforce the standard profile of the repository policy against the candidate inventory.

    DOCUMENT is the policy the caller has already read.
    """
    config = parse_config(document or candidate_policy(root), allow_unknown=allow_unknown)
    return profile.validate(root, config, LANGUAGE_DRIVERS)


def judging_files(config: Config) -> list[str]:
    """Name the policy file and each lint check's Ruff configuration file, which decide a run's verdict."""
    ruff_configs = {
        check.spec.ruff_path for check in config.checks.values()
        if isinstance(check.spec, lint.LintSpec)
    }
    return [config.path.name, *sorted(ruff_configs)]
