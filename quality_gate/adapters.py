"""The adapter descriptor registry: one declaration per adapter.

Every adapter's identity lives here exactly once: the configuration keys it
accepts, its parser, its runner, location coverage, number display, subject
noun, failure wording and direction rule, whether it produces test counts, the baseline
extras it trusts, its baseline and budget handling, and its per-process setup.
"""
from __future__ import annotations

import ast
import itertools
import json
import keyword
import re
import sys
import time
from .policy import DuplicateKey, IntegerBounds
from .gate_result import RatchetRecord
from collections import ChainMap, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from datetime import date
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import (
    Callable,
    Literal,
    NotRequired,
    Protocol,
    TypeGuard,
    TypedDict,
    Unpack,
    overload,
    runtime_checkable,
)

from . import (
    api_shape,
    python_api,
    change_cost,
    clones,
    command as command,
    comments,
    compat_shims,
    crap,
    dead_code,
    digest_fields,
    domain_model,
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
    module_graph,
    module_tree,
    names,
    policy,
    profile,
    python_crap,
    python_lang,
    mutation,
    python_tests,
    python_types,
    ratchet,
    secrets,
    shared_files,
    shape,
    shell_lang,
    shell_crap,
    shell_syntax,
    source_chars,
    speculative_generality,
    static_findings,
    surface_owner,
    swallowed_errors,
    type_check,
    untyped_interior,
    variant_dispatch,
    verification,
)
from .files import (
    GitExecution,
    CheckSelection,
    InventoryClasses,
    MeasurementUnavailableError,
    partition_languages,
    parent_fd,
    select_files,
    enumerate_entries,
    run_git,
    source_languages as source_languages,
)
from .gate_result import (
    CheckResult,
    FAIL,
    MAP_GRAPH_FIELDS,
    AdapterContext as AdapterContext,
    adapter_selection,
    load_check_baseline,
    check_result,
    configuration_error,
    finish_ratchet,
    ratchet_error,
)
from .module_graph import DependencyEvidence as DependencyEvidence, GraphCache as GraphCache
from .policy import (
    REQUIRED_STRING,
    COMMON_CHECK_KEYS,
    RATCHET_BUDGET_SECONDS,
    CheckDef,
    Config,
    ConfigError as ConfigError,
    GateError,
    ParsedSpec as ParsedSpec,
    RawTable,
    UnsupportedError,
    baseline_path,
    check_keys,
    config_error,
    describe,
    integer,
    optional_string_list,
    read_scalar,
    string,
    string_list,
    test_check_dependencies,
    unique,
    validate_exact_path,
    validate_module_path,
)
from .runner import (
    RunLimits,
    Diagnostics,
    RunResult,
    RunTimeoutError,
    default_workers,
    execution_outcome,
    mark_step,
    remaining_budget,
    run as run,
    temporary_directory,
)
from .tools import tool_binary


def _default_budget(_spec: object) -> int:
    return RATCHET_BUDGET_SECONDS


@dataclass(frozen=True)
class AdapterDescriptor:
    """Everything the core needs to know about one adapter."""

    name: str
    keys: tuple[str, ...]
    parse: Callable[[dict[str, object], Path, Path, str], ParsedSpec] | None
    run: Callable[[AdapterContext], CheckResult] | None
    location_coverage: str = "none"
    display: Callable[[float], str] = ratchet.baseline_number
    subject_noun: str = ""
    failure_wording: str = "metric"
    default_direction: str | None = None
    extras: tuple[str, ...] = ()
    requires_adapter: str | None = None
    requires_tests: bool = False
    budget: Callable[[object], int] = _default_budget
    entry_direction: Callable[[str, str], str] | None = None
    parse_candidate_inputs: bool = False
    no_tests_hint: str = ""
    runs_suite: bool = field(kw_only=True)
    layer: str | None = None
    advisory_context_adapters: tuple[str, ...] = ()
    map_fields: tuple[str, ...] = ()

    def allowed_keys(self) -> tuple[str, ...]:
        """Return the common policy fields and adapter-specific fields accepted at load time."""
        return (*COMMON_CHECK_KEYS, *self.keys)

    def direction_for_subject(self, subject: str, configured: str) -> str:
        """Apply any subject-specific direction before comparing the measurement to its bounds."""
        if self.entry_direction is not None:
            return self.entry_direction(subject, configured)
        return self.default_direction or configured

    def required_checks(
        self, requires: str | None, earlier: list[CheckDef]
    ) -> tuple[str, ...]:
        """The earlier check ids a check of this adapter depends on."""
        if not self.requires_tests or self.name == policy.AdapterName.MUTATION:
            return () if requires is None else (requires,)
        return (
            *test_check_dependencies(requires, earlier),
            *(check.id for check in earlier if check.adapter == "python_crap"),
        )


def _python_definitions(root: Path, path: str) -> list[str]:
    return python_crap.definition_identities(root, [path])


def _elisp_definitions(root: Path, path: str) -> list[str]:
    return elisp_crap.definition_identities(root, [path])


def _python_outgoing_edges(root: Path, path: str) -> Iterator[tuple[str, str, str]]:
    facts = python_lang.extract_python(root, path)
    for node in facts.imports:
        prefix = ""
        if isinstance(node, ast.ImportFrom):
            module = f"{node.module}." if node.module else ""
            prefix = "." * node.level + module
        for alias in node.names:
            yield path, "import", prefix + alias.name
    yield from _python_declared_dynamic_imports(root, path, facts.dynamic_imports)
    yield from _python_declared_path_loads(path, facts.references)


def _python_declared_dynamic_imports(
    root: Path, path: str, calls: Iterable[ast.Call],
) -> Iterator[tuple[str, str, str]]:
    imports = module_graph.PythonImports(root, (".",))
    for call in calls:
        base = python_lang.dynamic_import_base(imports, Path(path), call)
        if base is None:
            raise ValueError(f"line {call.lineno}: relative dynamic import has no package")
        yield path, "import", base[0]


def _python_declared_path_loads(
    path: str, references: Iterable[python_lang.LoaderReference],
) -> Iterator[tuple[str, str, str]]:
    for reference in references:
        if reference.call is not None and reference.target in python_lang.PATH_LOADERS:
            target = python_lang.string_literal(python_lang.path_operand(reference.call, reference.target))
            if target is None:
                raise ValueError(f"line {reference.node.lineno}: path-load target is computed")
            yield path, "path-load", target


def _elisp_edge_rows(root: Path, path: str) -> list[dict[str, object]]:
    with temporary_directory(prefix="qg-change-elisp-") as directory:
        manifest = Path(directory) / "files.json"
        report = Path(directory) / "result.json"
        manifest.write_text(json.dumps({"sources": [path]}), encoding="utf-8")
        command = elisp_batch.batch_command("emacs", None, elisp_batch.MODULE_GRAPH_READER)
        child = run(
            [*command, str(manifest), str(report)],
            cwd=root,
            limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS),
        )
        if (child.execution, child.returncode) != ("completed", 0):
            raise GateError(child.error or child.stderr_text.strip() or f"Emacs reader: {child.execution}")
        return elisp_lang.graph_elisp_report(report, [path], set())[path]


type _ElispEdge = tuple[str, str, tuple[int, ...], object] | tuple[str, str, str, bool, bool, object]


def _elisp_outgoing_edges(root: Path, path: str) -> Iterator[_ElispEdge]:
    for row in _elisp_edge_rows(root, path):
        match row:
            case {"kind": "feature-lookup"}:
                yield path, "require", elisp_lang.feature_key(row), row.get("deferred", False)
            case {"kind": "filename-lookup", "form": str() as form, "name": str() as name,
                  "exact": bool() as exact, "append": bool() as append}:
                yield path, form, name, exact, append, row.get("deferred", False)
            case {"kind": "reader-error" | "outside", "message": str() as reason} if (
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
    result: tuple[list[env_surface.Finding], list[str]],
) -> Iterator[tuple[str, str, str | None]]:
    rows, errors = result
    if errors:
        raise GateError(errors[0])
    for row in rows:
        if row.access in {"read", "computed"}:
            yield row.access, row.path, row.name if row.access == "read" else row.signature


def _python_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    return _environment_occurrences(env_surface.measure(root, [path]))


def _elisp_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    result = env_surface.measure(root, [path], "emacs", RATCHET_BUDGET_SECONDS)
    return _environment_occurrences(result)


def _shell_environment_reads(root: Path, path: str) -> Iterator[tuple[str, str, str | None]]:
    return _environment_occurrences(shell_lang.measure_env_surface(root, [path], parse_shell=_parse_shell))


def _parse_shell(
    content: bytes, filename: str, required_fields: Callable[[dict[str, object]], dict[str, type]],
    *, verify_reproduction: bool = False,
) -> dict[str, object]:
    mark_step(f"shfmt parsing {filename}")
    try:
        return shell_syntax.parse(
            content,
            filename,
            required_fields,
            parser=shell_syntax.ShellParserRuntime(
                tool_binary=tool_binary,
                run=lambda argv, stdin, budget: run(
                    argv, stdin=stdin, limits=RunLimits(budget_seconds=budget, capture_limit=None)
                ),
                execution_outcome=execution_outcome,
                remaining_budget=remaining_budget,
                verify_reproduction=verify_reproduction,
            ),
        )
    except RunTimeoutError:
        raise
    except (GateError, OSError) as error:
        raise ValueError(f"{filename}: cannot run shfmt: {error}") from error


GRAPH_SHELL_PARSER = partial(_parse_shell, required_fields=lambda _node: {}, verify_reproduction=True)


def _python_shape_facts(sources: languages.ShapeSources) -> shape.ShapeIndexes[python_lang.ShapeFunction]:
    return python_lang.measure_shape_facts(sources, index_file=python_lang.file_index)


LANGUAGE_DRIVERS = {
    languages.LISP: languages.Language(
        elisp_lang.measure_comments,
        elisp_lang.measure_edges,
        elisp_crap.measure_records,
        elisp_tests.ert_records,
        elisp_lang.measure_swallowed_errors,
        elisp_lang.measure_compat_shims,
        elisp_lang.measure_speculative_generality,
        domain_model=elisp_lang.measure_domain_model,
        definitions=_elisp_definitions,
        outgoing_edges=_elisp_outgoing_edges,
        environment_reads=_elisp_environment_reads,
        variant_shapes=partial(
            elisp_lang.measure_variant_shapes, fixed=variant_dispatch.FIXED_POSITIONS[languages.LISP],
        ),
        lint=elisp_lint.measure,
        suite=languages.SuiteDriver(
            "elisp_tests", elisp_tests.probe_suite
        ),
        names=elisp_lang.measure_names,
        shape_facts=elisp_lang.measure_shape_facts,
        mutants=elisp_lang.measure_mutants,
        api_shape=elisp_lang.measure_api_shape,
        surfaces=elisp_lang.measure_surfaces,
        shapes=elisp_lang.measure_shapes,
    ),
    languages.BASH: languages.Language(
        shell_lang.measure_comments,
        shell_lang.measure_edges,
        partial(shell_lang.measure_coverage, parse_shell=GRAPH_SHELL_PARSER),
        None,
        shell_lang.measure_swallowed_errors,
        shell_lang.measure_compat_shims,
        shell_lang.measure_speculative_generality,
        env_surface=shell_lang.measure_env_surface,
        outgoing_edges=_shell_outgoing_edges,
        environment_reads=_shell_environment_reads,
        variant_shapes=partial(
            shell_lang.measure_variant_shapes, parse_shell=GRAPH_SHELL_PARSER,
            fixed=variant_dispatch.FIXED_POSITIONS[languages.BASH],
        ),
        shape_facts=partial(shell_lang.measure_shape_facts, parse_shell=GRAPH_SHELL_PARSER),
        mutants=partial(shell_lang.measure_mutants, parse_shell=GRAPH_SHELL_PARSER),
    ),
    languages.PYTHON: languages.Language(
        comments.measure_python,
        python_lang.measure_edges,
        python_crap.measure_records,
        python_tests.result_report,
        python_lang.measure_swallowed_errors,
        python_lang.measure_compat_shims,
        python_lang.measure_speculative_generality,
        domain_model=python_lang.measure_domain_model,
        definitions=_python_definitions,
        outgoing_edges=_python_outgoing_edges,
        environment_reads=_python_environment_reads,
        variant_shapes=partial(
            python_lang.measure_variant_shapes, fixed=variant_dispatch.FIXED_POSITIONS[languages.PYTHON],
        ),
        lint=lambda root, files, spec: python_lang.measure_lint(root, files, spec),
        suite=languages.SuiteDriver(
            "python_tests", python_tests.probe_suite
        ),
        names=python_lang.measure_names,
        shape_facts=_python_shape_facts,
        mutants=python_lang.measure_mutants,
        types=python_types.measure,
        api_shape=python_api.measure,
        untyped_interior=python_lang.measure_untyped_interior,
        module_initializer="__init__.py",
        surfaces=python_lang.measure_surfaces,
        shapes=python_lang.measure_shapes,
    ),
}

_CONFIG_FORMAT_DRIVERS = {
    languages.MAKE: languages.Language(comments.measure_make, None, None, None, None),
    languages.TOML: languages.Language(comments.measure_toml, None, None, None, None),
}
_DRIVER_REGISTRY = ChainMap(LANGUAGE_DRIVERS, _CONFIG_FORMAT_DRIVERS)
_language_driver = partial(languages.measurement, _DRIVER_REGISTRY)


def _driver_lookup[Driver](
    kind: str, select: Callable[[languages.Language], Driver | None],
) -> Callable[[str | None], Driver]:
    return partial(languages.driver, _DRIVER_REGISTRY, kind, select=select)


_edge_driver = _driver_lookup("module_edges", lambda driver: driver.module_edges)
_comment_driver = _driver_lookup("comments", lambda driver: driver.comments)
_swallowed_driver = _driver_lookup("swallowed_errors", lambda driver: driver.swallowed_errors)
_shim_driver = _driver_lookup("compat_shims", lambda driver: driver.compat_shims)
_generality_driver = _driver_lookup("speculative_generality", lambda driver: driver.speculative_generality)
_domain_model_driver = _driver_lookup("domain_model", lambda driver: driver.domain_model)
_api_driver = _driver_lookup("api_shape", lambda driver: driver.api_shape)
_lint_driver = _driver_lookup("lint", lambda driver: driver.lint)
_types_driver = _driver_lookup("types", lambda driver: driver.types)
_untyped_interior_driver = _driver_lookup(
    "untyped_interior", lambda driver: driver.untyped_interior,
)
_names_driver = _driver_lookup("names", lambda driver: driver.names)
_environment_driver = _driver_lookup("env_surface", lambda driver: driver.env_surface)
_variant_shapes_driver = _driver_lookup("variant_shapes", lambda driver: driver.variant_shapes)
_surface_driver = _driver_lookup(policy.AdapterName.SURFACE_OWNER, lambda driver: driver.surfaces)
_definition_shape_driver = _driver_lookup(policy.AdapterName.PARALLEL_VARIANTS, lambda driver: driver.shapes)
measure_history = history.measure


def _source_driver(kind: str, language: str | None) -> languages.SourceDriver:
    match kind:
        case change_cost.DEFINITIONS:
            return languages.driver(_DRIVER_REGISTRY, kind, language, lambda driver: driver.definitions)
        case change_cost.OUTGOING_EDGES:
            return languages.driver(_DRIVER_REGISTRY, kind, language, lambda driver: driver.outgoing_edges)
        case change_cost.ENVIRONMENT_READS:
            return languages.driver(_DRIVER_REGISTRY, kind, language, lambda driver: driver.environment_reads)
    raise languages.unavailable(kind, language)


def measure_change_cost(root: Path, base: str, head: str | None) -> change_cost.Cost:
    """Compare the named commits using the registered source readers and report where edits land."""
    return change_cost.measure(root, base, head, driver_for=_source_driver)


def _variant_driver(language: str | None) -> Callable[[Path, list[str]], languages.VariantShapes] | None:
    return _variant_shapes_driver(language) if language in LANGUAGE_DRIVERS else None


_shape_driver = _driver_lookup("shape_facts", lambda record: record.shape_facts)


_SHAPE_SUITE_PATHS: dict[str, Callable[[AdapterContext, CheckDef], Iterable[str]]] = {
    languages.LISP: lambda _context, check: (
        (check.spec.suite,) if isinstance(check.spec, elisp_tests.ElispTestsSpec) else ()
    ),
    languages.BASH: lambda context, check: (
        select_files(context.config, check, context.inventory_files, context.classes)[0]
    ),
}


def _shape_suites(context: AdapterContext, language: str) -> frozenset[str]:
    select = _SHAPE_SUITE_PATHS.get(language)
    if select is None or (suite := LANGUAGE_DRIVERS[language].suite) is None:
        return frozenset()
    selected = (
        select(context, check) for check in context.config.checks.values() if check.adapter == suite.adapter
    )
    return frozenset(itertools.chain.from_iterable(selected))


@dataclass(frozen=True)
class _ParallelSpec:
    min_family: int
    min_nodes: int


def _parallel_variants_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Require explicit family and node minima and accept a reasoned baseline."""
    spec = _ParallelSpec(
        min_family=integer(raw, "min_family", path, f"{key}.min_family", bounds=IntegerBounds(minimum=1)),
        min_nodes=integer(raw, "min_nodes", path, f"{key}.min_nodes", bounds=IntegerBounds(minimum=1)),
    )
    return ParsedSpec(
        spec, "parallel-variants/1", ("static",), threshold=0,
        baseline=baseline_path(raw, root, path, key),
    )


def _parallel_literal_positions(members: list[languages.DefinitionShape]) -> list[int]:
    return [
        position for position, values in enumerate(zip(*(row.literals for row in members), strict=True), 1)
        if len(set(values)) > 1
    ]


def _parallel_family(language: str | None, members: list[languages.DefinitionShape]) -> ratchet.Finding:
    members.sort(key=lambda member: (member.path, member.line, member.name))
    shape = members[0]
    digest = sha256(shape.syntax.encode("utf-8", errors="surrogatepass")).hexdigest()
    locations = tuple(ratchet.Location(row.path, row.line, row.line) for row in members)
    positions = _parallel_literal_positions(members)
    sites = ", ".join(map(str, locations))
    differing = ", ".join(map(str, positions)) or "none"
    message = (
        f"{sites}. Differing literal positions: {differing}. "
        "Use one function that takes these values from a table."
    )
    return ratchet.Finding(
        f"{language}/{digest}", len(members), message,
        {
            "language": language, "nodes": shape.nodes, "literal_positions": positions,
            "members": [dict(path=row.path, line=row.line, name=row.name) for row in members],
            "message": message,
        },
        locations,
    )


def _parallel_families(
    language: str | None, shapes: list[languages.DefinitionShape], spec: _ParallelSpec,
) -> Iterator[ratchet.Finding]:
    groups: dict[str, list[languages.DefinitionShape]] = defaultdict(list)
    for definition in shapes:
        if definition.nodes >= spec.min_nodes:
            groups[definition.syntax].append(definition)
    for members in groups.values():
        if len(members) >= spec.min_family:
            yield _parallel_family(language, members)


def _parallel_production_paths(
    context: AdapterContext, selected: list[str],
) -> Iterator[tuple[str | None, list[str]]]:
    classified = source_languages(context.root, selected, context.config, context.classes)
    for language, paths in partition_languages(classified).items():
        suites = _shape_suites(context, language or "")
        production = [path for path in paths if not languages.is_native_test_path(path, suites)]
        if production:
            yield language, production


def _parallel_findings(
    context: AdapterContext, selected: list[str], spec: _ParallelSpec,
) -> tuple[list[ratchet.Finding], list[dict[str, str]]]:
    findings: list[ratchet.Finding] = []
    unavailable: list[dict[str, str]] = []
    for language, production in _parallel_production_paths(context, selected):
        try:
            reader = _definition_shape_driver(language)
        except MeasurementUnavailableError as error:
            unavailable.extend(dict(path=path, reason=str(error)) for path in production)
        else:
            findings.extend(_parallel_families(language, reader(context.root, production), spec))
    return findings, unavailable


def _run_parallel_variants(context: AdapterContext) -> CheckResult:
    """Measure families through the registered language drivers and evaluate their baseline."""
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _ParallelSpec)
    try:
        entries = load_check_baseline(context.check)
        findings, unavailable = _parallel_findings(context, selected, spec)
    except (GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    for row in unavailable:
        print(f"{context.prefix}: {row['path']}: {row['reason']}", file=sys.stderr)
    findings.sort(key=lambda finding: finding.subject)
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} parallel variant families measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=ratchet.Domain.all(),
            measurement={"not_measured": unavailable},
        ),
    )


def _mutation_suite_paths(
    context: AdapterContext, language: str, required: tuple[CheckDef, ...],
) -> frozenset[str]:
    select = _SHAPE_SUITE_PATHS.get(language)
    suite = LANGUAGE_DRIVERS[language].suite
    if select is None or suite is None:
        return frozenset()
    return frozenset(
        path for check in required if check.adapter == suite.adapter for path in select(context, check)
    )


def _ert_mutation_verified(result: RunResult) -> bool:
    summaries = re.findall(
        r"^Ran ([0-9]+) tests?, [0-9]+ results? as expected, ([0-9]+) unexpected",
        result.combined_text, flags=re.MULTILINE,
    )
    if not summaries:
        return False
    total, unexpected = map(int, summaries[-1])
    return total > 0 and int(unexpected > 0) == result.returncode


def _ert_mutation_suite(spec: elisp_tests.ElispTestsSpec) -> mutation.Suite:
    load_path = tuple(argument for path in spec.load_path for argument in ("-L", path))
    return mutation.Suite(
        (spec.emacs, "-Q", "--batch", *load_path, "-l", spec.suite, "-f", "ert-run-tests-batch-and-exit"),
        (spec.suite,), failure_exit=1, verified=_ert_mutation_verified,
    )


@runtime_checkable
class _PythonSuite(Protocol):
    @property
    def run(self) -> tuple[str, ...]:
        ...


def _mutation_command_argument(argument: str, files: list[str]) -> Iterable[str]:
    if command.is_files_argument(argument):
        return (f"./{name}" if name.startswith("-") else name for name in files)
    if match := re.fullmatch(r"\{tool:([^{}]+)\}", argument):
        return (str(tool_binary(match[1])),)
    return (argument,)


def _python_mutation_argv(root: Path, run: tuple[str, ...]) -> tuple[str, ...]:
    prefix = (sys.executable, "-I", "-B")
    argv = tuple(arg for token in run for arg in (prefix if token == "{python}" else (token,)))
    if _uses_unittest_shards(root, run):
        return (*argv, "--workers", str(default_workers()))
    return argv


def _uses_unittest_shards(root: Path, run: tuple[str, ...]) -> bool:
    if len(run) < 2 or run[0] != "{python}":
        return False
    shard_runner = Path(__file__).with_name("test_shards.py")
    try:
        return (root / run[1]).samefile(shard_runner)
    except OSError:
        return False


def _required_mutation_command(context: AdapterContext, check: CheckDef, files: list[str]) -> tuple[str, ...]:
    spec = check.spec
    if isinstance(spec, command.CommandSpec):
        expand = partial(_mutation_command_argument, files=files)
        return tuple(itertools.chain.from_iterable(map(expand, spec.run)))
    if check.adapter == policy.AdapterName.PYTHON_TESTS and isinstance(spec, _PythonSuite):
        return _python_mutation_argv(context.root, spec.run)
    raise GateError(f"check {check.id}: test adapter {check.adapter!r} has no mutation runner")


def _required_mutation_suite(context: AdapterContext, check: CheckDef) -> mutation.Suite:
    if isinstance(check.spec, elisp_tests.ElispTestsSpec):
        return _ert_mutation_suite(check.spec)
    selected, _names = select_files(context.config, check, context.inventory_files, context.classes)
    tests = tuple(path for path in selected if languages.is_test_path(path))
    return mutation.Suite(_required_mutation_command(context, check, selected), tests or (check.id,))


_MUTATION_DRIVERS = mutation.MutationDrivers(
    LANGUAGE_DRIVERS, _mutation_suite_paths, _required_mutation_suite, python_lang.mutation_test_cohorts,
)


@overload
def _measure_language(
    kind: Literal["suite_translation"], language: Literal["python"], report: Path | None, /,
) -> python_tests.UnittestEvidence: ...


@overload
def _measure_language(
    kind: Literal["suite_translation"], language: Literal["lisp"], rows: list[elisp_tests.ErtResult], /,
) -> list[elisp_tests.TestRecord]: ...


@overload
def _measure_language(
    kind: Literal["crap"], language: Literal["python"], root: Path, files: list[str], evidence: Path,
    settings: str, /,
) -> tuple[list[crap.Measurement], list[str]]: ...


@overload
def _measure_language(
    kind: Literal["crap"], language: Literal["lisp"], root: Path, definitions: list[elisp_crap.Definition],
    evidence: list[elisp_crap.EdebugDefinition], /,
) -> list[crap.Measurement]: ...


@overload
def _measure_language(
    kind: Literal["crap"], language: Literal["bash"], path: str, content: bytes,
    executed: set[int], /,
) -> list[crap.Measurement]: ...


def _measure_language(kind: str, language: str, *args: object) -> object:
    return _language_driver(kind, language)(*args)


def _python_translation(report: Path | None) -> python_tests.UnittestEvidence:
    return _measure_language("suite_translation", "python", report)


def _elisp_translation(rows: list[elisp_tests.ErtResult]) -> list[elisp_tests.TestRecord]:
    return _measure_language("suite_translation", "lisp", rows)


def _python_complexity(
    root: Path, files: list[str], evidence: Path, settings: str,
) -> tuple[list[crap.Measurement], list[str]]:
    return _measure_language("crap", "python", root, files, evidence, settings)


def _elisp_complexity(
    root: Path, definitions: list[elisp_crap.Definition], evidence: list[elisp_crap.EdebugDefinition],
) -> list[crap.Measurement]:
    return _measure_language("crap", "lisp", root, definitions, evidence)


def _shell_complexity(path: str, content: bytes, executed: set[int]) -> list[crap.Measurement]:
    return _measure_language("crap", "bash", path, content, executed)


_suite_spec = partial(ParsedSpec, metric_version="test-count/1", evidence=("tests",))


def _parse_suite(
    parse: Callable[[dict[str, object], Path, Path, str], object],
    raw: dict[str, object], root: Path, path: Path, key: str,
) -> ParsedSpec:
    return _suite_spec(parse(raw, root, path, key))


def _module_graph_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    classes = string_list(raw, "classes", path, f"{key}.classes")
    if not classes:
        raise config_error(path, f"{key}.classes", "at least one inventory class", "an empty list")
    suites = optional_string_list(raw, "suites", path, f"{key}.suites")
    programs = optional_string_list(raw, "programs", path, f"{key}.programs")
    spec = module_graph.GraphSpec(classes, suites, programs)
    return ParsedSpec(spec, "module-graph/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _tree_spec(
    raw: dict[str, object], root: Path, path: Path, key: str, *, metric_version: str,
) -> ParsedSpec:
    if raw.get("direction") == "min":
        raise config_error(path, f"{key}.direction", "'max'", "'min'")
    return ParsedSpec(None, metric_version, ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


_module_tree_spec = partial(_tree_spec, metric_version="module-tree/1")


def _graph_finding(
    subject: str, edges: tuple[module_graph.Edge, ...], **measurement: object
) -> ratchet.Finding:
    locations = []
    descriptions = []
    for edge in edges:
        source = ratchet.Location(edge.source, edge.line, edge.line)
        locations.append(source)
        if edge.target_line is None:
            descriptions.append(str(source))
        else:
            target = ratchet.Location(edge.target, edge.target_line, edge.target_line)
            locations.append(target)
            descriptions.append(f"{source} -> {target}")
    return ratchet.Finding(subject, 1, ", ".join(descriptions), measurement, tuple(locations))


def _graph_cycle_finding(component: list[str], cycle: tuple[module_graph.Edge, ...]) -> ratchet.Finding:
    route = " -> ".join([*(edge.source for edge in cycle), cycle[0].source])
    kinds = {edge.kind for edge in cycle}
    kind = cycle[0].kind if len(kinds) == 1 else "dependency"
    return _graph_finding(
        f"Cyclic {kind} ({route}), component [{', '.join(component)}]", cycle,
        component=component, cycle=[edge.to_json() for edge in cycle],
    )


def _graph_findings(
    cycles: list[module_graph.Cycle], suite_edges: list[module_graph.Edge],
    program_edges: list[module_graph.Edge],
) -> list[ratchet.Finding]:
    findings = [_graph_cycle_finding(component, cycle) for component, cycle in cycles]
    findings.extend(
        _graph_finding(
            f"Suite {edge.kind} ({edge.source} -> {edge.target}) at line {edge.line}",
            (edge,), edge=edge.to_json(),
        )
        for edge in suite_edges
    )
    findings.extend(
        _graph_finding(
            f"Dependency on program ({edge.source} -> {edge.target}) at line {edge.line}",
            (edge,), edge=edge.to_json(),
        )
        for edge in program_edges
    )
    return findings


def _graph_candidates(context: AdapterContext, spec: module_graph.GraphSpec) -> list[str]:
    unknown = sorted(set(spec.classes) - context.config.classes.keys())
    if unknown:
        key = f"checks.{context.check.id}.classes"
        known = ", ".join(sorted(context.config.classes))
        raise GateError(f"{key}: expected inventory classes from [{known}], got unknown classes {unknown}")
    selected, _ = select_files(context.config, context.check, context.inventory_files, context.classes)
    return selected


bounded_graph_report = module_graph.bounded_report


@dataclass(frozen=True)
class _ContractGraphInputs:
    root: Path
    config: Config
    classes: InventoryClasses
    evidence_dir: Path
    graph_cache: GraphCache | None
    files: list[str]
    inventory_files: list[str]


def _graph_languages(context: AdapterContext | _ContractGraphInputs, candidates: list[str]) -> dict[str, str]:
    if context.graph_cache is not None:
        errors = context.graph_cache.classification_errors
        blocked = errors.keys() & candidates
        if blocked:
            raise errors[min(blocked)]
    classified = source_languages(context.root, candidates, context.config, context.classes)
    return {path: kind for path, kind in classified.items() if kind in LANGUAGE_DRIVERS}


def _require_graph_budget() -> None:
    if remaining_budget(_default_budget(None)) <= 0:
        raise ValueError("module graph dependency extraction deadline exceeded")


def _read_graph(
    context: AdapterContext | _ContractGraphInputs, sources: dict[str, str],
    execution: module_graph.GraphExecution,
) -> module_graph.Extraction:
    _require_graph_budget()
    mark_step("module graph dependencies")
    extraction = module_graph.dependencies(
        context.root,
        sources,
        selection=module_graph.DependencyInputs(
            parse_shell=GRAPH_SHELL_PARSER, python_import_roots=context.config.python_import_roots,
        ),
        execution=execution,
    )
    _require_graph_budget()
    return extraction


def _extract_graph(
    context: AdapterContext | _ContractGraphInputs, sources: dict[str, str], partial: DependencyEvidence,
) -> module_graph.Extraction:
    key = tuple(sorted(sources.items())), context.config.python_import_roots
    _require_graph_budget()
    cache = context.graph_cache
    if cache is not None and key in cache.completed:
        return cache.completed[key]
    extraction = _read_graph(context, sources, module_graph.GraphExecution(
        partial=partial, evidence_dir=context.evidence_dir,
        budget=_default_budget(None), driver_for=_edge_driver,
    ))
    if cache is not None and not extraction.evidence.reader_refusals:
        cache.completed[key] = extraction
    return extraction


def _variant_edges(
    context: AdapterContext,
) -> tuple[list[module_graph.Edge], list[module_graph.ImportBinding]]:
    sources = _graph_languages(context, context.files)
    bindings: list[module_graph.ImportBinding] = []
    python_edges = partial(python_lang.measure_edges, bindings=bindings)

    def edge_driver(language: str | None) -> module_graph.EdgeDriver:
        return python_edges if language == languages.PYTHON else _edge_driver(language)

    extraction = _read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, budget=_default_budget(None), driver_for=edge_driver,
    ))
    kinds = {"import", "require", "deferred-require", "source"}
    return [edge for edge in extraction.edges if edge.kind in kinds], bindings


def module_ownership(
    config: Config, files: list[str], classes: InventoryClasses,
) -> tuple[dict[str, str], list[dict[str, object]]]:
    """Assign inventoried paths to policy modules and report ambiguous or missing ownership."""
    return module_graph.resolve_ownership(
        config.modules, files, classes.code_paths, config.capabilities.items(),
    )


@dataclass(frozen=True, kw_only=True)
class ContractInventory:
    """Carry the classified repository paths and the cache shared by graph consumers."""
    classes: InventoryClasses
    inventory_files: list[str]
    graph_cache: GraphCache | None


@dataclass(frozen=True, kw_only=True)
class _SourceEvidence:
    rows: Iterable[static_findings.Occurrence]
    errors: list[str]
    unmeasured: frozenset[str] = frozenset()


@dataclass(frozen=True, kw_only=True)
class ContractEvidence:
    """Hold the output directory and the partial graph data available if extraction fails."""
    evidence_dir: Path
    partial: DependencyEvidence


def extract_contract_graph(
    root: Path,
    config: Config,
    owners: dict[str, str],
    *,
    inventory: ContractInventory,
    evidence: ContractEvidence,
) -> module_graph.Extraction:
    """Resolve dependencies for owned source files into edges with source locations."""
    context = _ContractGraphInputs(
        root,
        config,
        inventory.classes,
        evidence.evidence_dir,
        inventory.graph_cache,
        sorted(owners),
        inventory.inventory_files,
    )
    return _extract_graph(context, _graph_languages(context, context.files), evidence.partial)


def module_contract_findings(
    config: Config, owners: dict[str, str], graph: module_graph.Extraction,
    tracked_code_paths: frozenset[str],
) -> list[dict[str, object]]:
    """Compare dependency edges with allowed module and capability entry points."""
    findings = module_graph.interface_findings(config.modules, owners, graph.edges)
    if config.capabilities:
        findings.extend(module_graph.capability_findings(config.capabilities, owners, graph.edges))
    if config.shared_base is not None:
        findings.extend(module_graph.multi_module_findings(owners, graph.edges, tracked_code_paths))
    return findings


def _print_graph_diagnostics(context: AdapterContext, rows: list[dict[str, object]]) -> None:
    for row in rows:
        print(f"{context.prefix}: {row['file']}:{row['line']}: {row['message']}", file=sys.stderr)


def _report_graph_diagnostics(context: AdapterContext, graph: module_graph.Extraction) -> None:
    cache = context.graph_cache
    if cache is None or id(graph) not in cache.diagnosed:
        _print_graph_diagnostics(context, graph.evidence.diagnostics())
        if cache is not None and not graph.evidence.reader_refusals:
            cache.diagnosed.add(id(graph))


def _graph_error(
    context: AdapterContext, start: float, error: Exception, partial: DependencyEvidence,
) -> CheckResult:
    result = ratchet_error(context.check, start, context.prefix, error)
    if partial.reader_refusals:
        result.measurement = partial.report()
        _print_graph_diagnostics(context, partial.reader_refusals)
    return result


def _run_module_graph(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, module_graph.GraphSpec)
    partial = DependencyEvidence(python_import_roots=context.config.python_import_roots)
    try:
        mark_step("baseline loading")
        entries = load_check_baseline(check)
        source_kinds = _graph_languages(context, _graph_candidates(context, spec))
        graph = _extract_graph(context, source_kinds, partial)
        test_sources = frozenset(path for path in graph.modules if languages.is_test_path(path))
        measurement, cycles, suite_edges, program_edges = module_graph.measure_graph(
            graph, spec, test_sources=test_sources,
        )
    except (GateError, ValueError, RecursionError) as error:
        return _graph_error(context, start, error, partial)
    _report_graph_diagnostics(context, graph)
    findings = _graph_findings(cycles, suite_edges, program_edges)
    return finish_ratchet(
        check,
        context.prefix,
        start,
        f"{len(graph.modules)} modules measured",
        record=RatchetRecord(
            findings=findings, entries=entries, measurement=measurement,
            domain=_tree_domain(graph.evidence, findings),
        ),
    )


def _run_module_tree(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    partial = DependencyEvidence(python_import_roots=context.config.python_import_roots)
    source_kinds = {}
    try:
        source_kinds = _graph_languages(context, sorted(context.inventory_files))
        mark_step("baseline loading")
        entries = load_check_baseline(context.check)
        graph = _extract_graph(context, source_kinds, partial)
        if context.check.adapter == policy.AdapterName.TREE_EDGES:
            findings = _tree_edge_findings(context, graph, source_kinds)
            measurement = {**graph.report(), "value": len(findings), "threshold": 0}
        else:
            measurement, cycles = module_graph.measure_tree(graph, source_kinds)
            findings = [_tree_cycle_finding(edges) for edges in cycles]
    except (GateError, ValueError, RecursionError) as error:
        result = _graph_error(context, start, error, partial)
    else:
        _report_graph_diagnostics(context, graph)
        result = finish_ratchet(
            context.check, context.prefix, start, f"{len(graph.modules)} modules measured",
            record=RatchetRecord(
                findings=findings, entries=entries, measurement=measurement,
                domain=_tree_domain(graph.evidence, findings),
            ),
        )
    reason = context.selection.reason if context.selection is not None else "full run"
    selection = CheckSelection(dict.fromkeys(source_kinds, reason), {}, reason)
    result.report_fields["selection"] = selection.report()
    return result


def _tree_domain(evidence: DependencyEvidence, findings: list[ratchet.Finding]) -> ratchet.Domain:
    if evidence.reader_refusals:
        return ratchet.Domain.of_subjects([finding.subject for finding in findings])
    return ratchet.Domain.all()


def _tree_cycle_finding(edges: tuple[module_graph.Edge, ...]) -> ratchet.Finding:
    edge = edges[0]
    subject = json.dumps(["file-cycle", None, edge.source, edge.target, edge.kind], separators=(",", ":"))
    return _graph_finding(
        subject, edges, rule="file-cycle", boundary=None, occurrences=[edge.to_json() for edge in edges],
    )


def _tree_edge_findings(
    context: AdapterContext, graph: module_graph.Extraction, source_kinds: dict[str, str],
) -> list[ratchet.Finding]:
    suites = frozenset(
        suite for language in set(source_kinds.values()) for suite in _shape_suites(context, language)
    )
    initializers = {
        path: LANGUAGE_DRIVERS[language].module_initializer for path, language in source_kinds.items()
    }
    return module_tree.findings(
        graph, initializers, context.config.modules,
        root_name=context.root.name, test_suites=suites,
    )


def _run_shared_files(context: AdapterContext) -> CheckResult:
    suites = _shape_suites(context, languages.LISP) | _shape_suites(context, languages.BASH)
    return shared_files.run(context, test_suites=suites)


@dataclass(frozen=True)
class _AllowEntry:
    owner: str
    name: str | None = None
    prefix: str | None = None

    def matches(self, name: str) -> bool:
        if self.prefix is not None:
            return name.startswith(self.prefix)
        return name == self.name


def _env_allow_entry(raw: object, path: Path, key: str) -> _AllowEntry:
    if not isinstance(raw, dict):
        raise config_error(path, key, "an allowlist table", describe(raw))
    check_keys(raw, ("name", "prefix", "owner"), path, key)
    selectors = raw.keys() & {"name", "prefix"}
    if len(selectors) != 1:
        raise config_error(path, key, "exactly one of name or prefix", repr(raw))
    selector, = selectors
    return _AllowEntry(
        string(raw, "owner", path, f"{key}.owner"),
        **{selector: string(raw, selector, path, f"{key}.{selector}")},
    )


def _env_surface_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    """Parse an allowlist, defaulting to no allowed names."""
    entries = raw.get("allow", [])
    if not isinstance(entries, list):
        raise config_error(path, f"{key}.allow", "an array of tables", describe(entries))
    allowed = tuple(
        _env_allow_entry(entry, path, f"{key}.allow[{index}]")
        for index, entry in enumerate(entries)
    )
    return ParsedSpec(allowed, "env-surface/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _env_violations(
    findings: list[env_surface.Finding], allow: tuple[_AllowEntry, ...]
) -> list[env_surface.Finding]:
    return [
        row for row in findings
        if row.name is None or not any(entry.matches(row.name) for entry in allow)
    ]


def _env_problems(findings: list[env_surface.Finding], allow: tuple[_AllowEntry, ...]) -> list[str]:
    return [
        f"{row.path}:{row.line}: {row.access} {row.name!r}"
        for row in _env_violations(findings, allow)
    ]


def _source_occurrences(
    context: AdapterContext,
    start: float,
    measurement: dict[str, object],
    family: str,
    *,
    evidence: _SourceEvidence,
) -> CheckResult:
    if evidence.errors:
        return ratchet_error(context.check, start, context.prefix, GateError("\n".join(evidence.errors)))
    try:
        entries = load_check_baseline(context.check)
    except GateError as error:
        return ratchet_error(context.check, start, context.prefix, error)
    findings = static_findings.aggregate(family, evidence.rows)
    domain = ratchet.Domain.all()
    if evidence.unmeasured:
        subjects = {entry.subject for entry in entries} - evidence.unmeasured
        domain = ratchet.Domain.of_subjects(tuple(sorted(subjects)))
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(findings)} distinct source findings measured",
        record=RatchetRecord(findings=findings, entries=entries, domain=domain, measurement=measurement),
    )


def _env_occurrence(row: env_surface.Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    identity = (row.access, row.name, row.signature)
    return static_findings.Occurrence(row.path, identity, (location,), dict(row.report()))


def _env_failure_reason(errors: list[str], violations: int) -> str | None:
    messages = list(errors)
    if violations:
        messages.append(f"{violations} environment accesses are outside the allowlist or computed")
    return "\n".join(messages) or None


def _is_environment_allowlist(value: object) -> TypeGuard[tuple[_AllowEntry, ...]]:
    return isinstance(value, tuple) and all(isinstance(entry, _AllowEntry) for entry in value)


def _run_env_surface(context: AdapterContext) -> CheckResult:
    """Report the complete inventory and fail on unapproved access or unread files."""
    allow, start, selected, _classes = adapter_selection(context)
    assert _is_environment_allowlist(allow)
    findings, errors = _measure_environment(context, selected)
    measurement: dict[str, object] = {"findings": [row.report() for row in findings]}
    if context.check.baseline is not None:
        occurrences = (_env_occurrence(row) for row in _env_violations(findings, allow))
        return _source_occurrences(
                   context,
                   start,
                   measurement,
                   "environment",
                   evidence=_SourceEvidence(rows=occurrences, errors=errors))
    violations = _env_problems(findings, allow)
    for problem in [*errors, *violations]:
        print(f"{context.prefix}: {problem}", file=sys.stderr)
    reason = _env_failure_reason(errors, len(violations))
    return check_result(
        context.check, start, "fail" if reason else "pass", reason=reason,
        measurement=measurement,
    )


def _measure_environment(
    context: AdapterContext, selected: list[str],
) -> tuple[list[env_surface.Finding], list[str]]:
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
    except GateError as error:
        return [], [str(error).replace("cannot read shebang of ", "cannot read ", 1)]
    shell = [path for path, language in sources.items() if language == languages.BASH]
    other = [path for path, language in sources.items() if language != languages.BASH]
    shell_driver = _environment_driver(languages.BASH)
    rows = shell_driver(context.root, shell, _parse_shell)
    return env_surface.measure(context.root, other, shell=rows)


def _comments_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        None, "comments/1", ("static",), threshold=0, baseline=baseline_path(raw, root, path, key)
    )


def _comment_occurrence(row: comments.Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(row.path, row.signature, (location,), dict(row.report()))


def _comments_problems(findings: list[comments.Finding], errors: list[comments.ReadError]) -> list[str]:
    ordered = [(error.path, 0, error.text) for error in errors]
    ordered.extend((row.path, row.line, f"{row.path}:{row.line}: {row.text}") for row in findings)
    ordered.sort(key=lambda item: item[:2])
    return [text for _, _, text in ordered]


def _comment_diagnostics(
    context: AdapterContext, start: float, measurement: dict[str, object], problems: list[str],
) -> CheckResult:
    for problem in problems:
        print(f"{context.prefix}: {problem}", file=sys.stderr)
    reason = "\n".join(problems) or None
    return check_result(context.check, start, "fail" if reason else "pass", reason=reason,
                         measurement=measurement)


def _run_comments(context: AdapterContext) -> CheckResult:
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    findings, errors = comments.measure(
        comments.CommentSource(context.root, _parse_shell, remaining_budget, "emacs", 30),
        selected, languages, driver_for=_comment_driver,
    )
    measurement: dict[str, object] = {"findings": [row.report() for row in findings]}
    if context.check.baseline is None:
        return _comment_diagnostics(context, start, measurement, _comments_problems(findings, errors))
    return _source_occurrences(
        context,
        start,
        measurement,
        "comment",
        evidence=_SourceEvidence(
            rows=(_comment_occurrence(row) for row in findings), errors=[error.text for error in errors]
        ),
    )


def _swallowed_errors_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(None, "swallowed-errors/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _swallowed_occurrence(row: swallowed_errors.Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    identity = (row.language, row.construct, row.signature)
    return static_findings.Occurrence(row.path, identity, (location,), dict(row.report()))


def _run_swallowed_errors(context: AdapterContext) -> CheckResult:
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = comments.CommentSource(context.root, _parse_shell, remaining_budget, "emacs", 30)
    findings, errors = swallowed_errors.measure(source, languages, driver_for=_swallowed_driver)
    measurement: dict[str, object] = {"findings": [row.report() for row in findings]}
    problems = [error.text for error in errors]
    if context.check.baseline is None:
        problems.extend(map(swallowed_errors.Finding.diagnostic, findings))
        return _comment_diagnostics(context, start, measurement, problems)
    return _source_occurrences(
        context,
        start,
        measurement,
        "swallowed-error",
        evidence=_SourceEvidence(rows=map(_swallowed_occurrence, findings), errors=problems),
    )


def _compat_shims_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(None, "compat-shims/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _shim_occurrence(row: compat_shims.Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(row.path, (row.alias, row.target), (location,), dict(row.report()))


def _run_compat_shims(context: AdapterContext) -> CheckResult:
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = compat_shims.Source(
        context.root, _parse_shell, remaining_budget, "emacs", 30, context.config.python_import_roots,
    )
    findings, errors = compat_shims.measure(source, languages, driver_for=_shim_driver)
    return _shim_result(context, start, findings, errors)


def _shim_result(
    context: AdapterContext, start: float, findings: list[compat_shims.Finding],
    errors: list[comments.ReadError],
) -> CheckResult:
    measurement: dict[str, object] = {"findings": [row.report() for row in findings]}
    if errors or context.check.baseline is None:
        return _comment_diagnostics(context, start, measurement, _shim_problems(findings, errors))
    return _source_occurrences(
        context,
        start,
        measurement,
        "compat-shim",
        evidence=_SourceEvidence(rows=map(_shim_occurrence, findings), errors=[]),
    )


def _shim_problems(
    findings: list[compat_shims.Finding], errors: list[comments.ReadError],
) -> list[str]:
    return [error.text for error in errors] + [row.diagnostic() for row in findings]


def _speculative_generality_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    public = optional_string_list(raw, "public_entry_points", path, f"{key}.public_entry_points")
    settings = optional_string_list(raw, "settings_files", path, f"{key}.settings_files")
    for entry in public:
        filename, separator, definition = entry.rpartition(":")
        if not separator or not definition.strip():
            raise config_error(path, f"{key}.public_entry_points", "'path:definition'", repr(entry))
        validate_exact_path(path, f"{key}.public_entry_points", filename)
    for filename in settings:
        validate_exact_path(path, f"{key}.settings_files", filename)
    return ParsedSpec(
        speculative_generality.Policy(public, settings), "speculative-generality/1", ("static",),
        threshold=0, baseline=baseline_path(raw, root, path, key),
    )


def _generality_occurrence(row: speculative_generality.Finding) -> static_findings.Occurrence:
    definition = row.definition
    location = ratchet.Location(definition.path, definition.line, definition.line)
    return static_findings.Occurrence(
        definition.path, (row.kind, definition.name, row.subject), (location,), dict(row.report()),
    )


_GENERALITY_FAMILY = "speculative-generality"


def _generality_unmeasured(rows: list[speculative_generality.Unmeasured]) -> frozenset[str]:
    return frozenset(
        _generality_occurrence(speculative_generality.Finding(row.definition, kind, subject)).subject(
            _GENERALITY_FAMILY,
        )
        for row in rows if row.definition
        for kind, subject in row.subjects
    )


def _run_speculative_generality(context: AdapterContext) -> CheckResult:
    policy, start, selected, _classes = adapter_selection(context)
    assert isinstance(policy, speculative_generality.Policy)
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = speculative_generality.Source(
        context.root, _parse_shell, remaining_budget, "emacs", 30, context.config.python_import_roots, policy,
    )
    result = speculative_generality.measure(source, languages, driver_for=_generality_driver)
    measurement = result.report()
    problems = [error.text for error in result.errors]
    if problems or context.check.baseline is None:
        return _comment_diagnostics(
            context, start, dict(measurement), problems + [row.diagnostic() for row in result.findings],
        )
    return _source_occurrences(
        context,
        start,
        dict(measurement),
        _GENERALITY_FAMILY,
        evidence=_SourceEvidence(
            rows=map(_generality_occurrence, result.findings),
            errors=[],
            unmeasured=_generality_unmeasured(result.unmeasured),
        ),
    )


def _run_domain_model(context: AdapterContext) -> CheckResult:
    _spec, start, selected, _classes = adapter_selection(context)
    source = comments.CommentSource(context.root, _parse_shell, remaining_budget, "emacs", 30)
    languages = source_languages(context.root, selected, context.config, context.classes)
    findings, unavailable, errors = domain_model.measure(source, languages, driver_for=_domain_model_driver)
    if errors:
        return ratchet_error(context.check, start, context.prefix, GateError("\n".join(
            error.text for error in errors
        )))
    rows = list(map(domain_model.Finding.to_json, findings))
    counts = dict.fromkeys((domain_model.DATA_CLUMP, domain_model.PRIMITIVE_HEAVY_SIGNATURE), 0)
    for finding, row in zip(findings, rows, strict=True):
        counts[finding.kind] += 1
        print(f"{context.prefix}: {row['message']}", file=sys.stderr)
    measurement = {"counts": counts, "not_measured": unavailable}
    outcome, reason = ("fail", f"{len(rows)} domain model findings") if rows else ("pass", None)
    return check_result(
        context.check, start, outcome, findings=rows, measurement=measurement, reason=reason,
    )


_PROVENANCE_RECORD_FIELDS = ("record", "pointer")
_PROVENANCE_FIELDS = (*_PROVENANCE_RECORD_FIELDS, "payload", "payload_sha256")
_GZIP_DIGEST_FIELDS = ("compressed_sha256", "decoded_sha256")
_GIT_PAYLOAD_FIELDS = ("path", "commit", "blob", "size")
_GZIP_PAYLOAD_FIELDS = ("path", "compressed_sha256", "decoded_size")
_REMOVED_SECRET_KEYS = ("public_vocabulary", "public_hardware_model_v1", "public_git_revision_v1")


def _valid_python_pointer(parts: tuple[str, ...]) -> bool:
    return (
        len(parts) == 2
        and parts[0].isascii()
        and parts[0].isidentifier()
        and not keyword.iskeyword(parts[0])
        and bool(parts[1])
    )


def _read_pointer(pointer: str, path: Path, where: str, *, python: bool) -> tuple[str, ...]:
    if not pointer.startswith("/") or re.search(r"~(?:[^01]|$)", pointer):
        raise config_error(path, where, "a non-root JSON Pointer", "invalid syntax")
    parts = tuple(part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:])
    if python and not _valid_python_pointer(parts):
        raise config_error(path, where, "/ASSIGNMENT/literal-key", "invalid Python pointer")
    return parts


def _provenance_digest(row: dict[str, object], field: str, path: Path, where: str) -> str:
    key = f"{where}.{field}"
    digest = string(row, field, path, key)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise config_error(path, key, "64 lowercase hex digits", "invalid value")
    return digest


def _gzip_digests(row: dict[str, object], record: str, path: Path, where: str) -> secrets.GzipDigests | None:
    if record.endswith(".json.gz"):
        compressed, decoded = (_provenance_digest(row, field, path, where) for field in _GZIP_DIGEST_FIELDS)
        return secrets.GzipDigests(compressed, decoded)
    if any(field in row for field in _GZIP_DIGEST_FIELDS):
        raise config_error(path, where, "gzip digest pins only for a .json.gz record", "unexpected pins")
    return None


def _git_payload(raw: dict[str, object], path: Path, where: str) -> secrets.GitPayload:
    check_keys(raw, _GIT_PAYLOAD_FIELDS, path, where)
    name, commit, blob = (
        string(raw, field, path, f"{where}.{field}") for field in _GIT_PAYLOAD_FIELDS[:3]
    )
    validate_exact_path(path, f"{where}.path", name)
    valid_ids = all(secrets.FULL_GIT_OBJECT.fullmatch(value) for value in (commit, blob))
    if not valid_ids or len(commit) != len(blob):
        raise config_error(
            path, where, "full lowercase commit and blob IDs in the same Git object format", "invalid IDs",
        )
    size = integer(
               raw,
               "size",
               path,
               f"{where}.size",
               bounds=IntegerBounds(minimum=0, maximum=secrets.MAX_GIT_PAYLOAD_BYTES))
    return secrets.GitPayload(name, commit, blob, size)


def _gzip_payload(raw: dict[str, object], path: Path, where: str) -> secrets.GzipPayload:
    check_keys(raw, _GZIP_PAYLOAD_FIELDS, path, where)
    name = string(raw, "path", path, f"{where}.path")
    validate_exact_path(path, f"{where}.path", name)
    compressed = _provenance_digest(raw, "compressed_sha256", path, where)
    size = integer(
        raw,
        "decoded_size",
        path,
        f"{where}.decoded_size",
        bounds=IntegerBounds(minimum=0, maximum=secrets.MAX_GZIP_PAYLOAD_BYTES),
    )
    return secrets.GzipPayload(name, compressed, size)


def _provenance_payload(
    row: dict[str, object], path: Path, where: str, *, python: bool,
) -> secrets.Payload:
    value = row.get("payload")
    key = f"{where}.payload"
    if isinstance(value, dict):
        if value.keys() & {"compressed_sha256", "decoded_size"}:
            return _gzip_payload(value, path, key)
        if python:
            raise config_error(path, key, "a tracked raw or gzip payload for a .py record", "Git object")
        return _git_payload(value, path, key)
    name = string(row, "payload", path, key)
    validate_exact_path(path, key, name)
    return name


def _parse_provenance(row: object, path: Path, where: str) -> secrets.Provenance:
    if not isinstance(row, dict):
        raise config_error(path, where, "a table", type(row).__name__)
    check_keys(row, (*_PROVENANCE_FIELDS, *_GZIP_DIGEST_FIELDS), path, where)
    record, pointer_text = (
        string(row, field, path, f"{where}.{field}") for field in ("record", "pointer")
    )
    validate_exact_path(path, f"{where}.record", record)
    python = record.endswith(".py")
    payload = _provenance_payload(row, path, where, python=python)
    payload_path = payload if isinstance(payload, str) else payload.path
    if not record.endswith((".json", ".json.gz", ".py")) or record == payload_path:
        raise config_error(
            path, where, "a .json, .json.gz or .py record and a separate payload", "invalid paths",
        )
    digest = _provenance_digest(row, "payload_sha256", path, where)
    pointer = _read_pointer(pointer_text, path, f"{where}.pointer", python=python)
    return secrets.Provenance(record, pointer, payload, digest, _gzip_digests(row, record, path, where))


def _secrets_provenance(raw: dict[str, object], path: Path, key: str) -> tuple[secrets.Provenance, ...]:
    name = f"{key}.sha256_provenance"
    rows = raw.get("sha256_provenance", [])
    if not isinstance(rows, list):
        raise config_error(path, name, "an array of tables", type(rows).__name__)
    declarations = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for index, row in enumerate(rows):
        where = f"{name}[{index}]"
        declaration = _parse_provenance(row, path, where)
        unique(
            seen,
            (declaration.record, declaration.pointer),
            config_error,
            problem=DuplicateKey(
                path=path, where=where, expected="a unique record and pointer", actual="duplicate"
            ),
        )
        declarations.append(declaration)
    return tuple(declarations)


_DIGEST_FIELD_KEY = "digest_fields"


def _digest_field_paths(row: dict[str, object], path: Path, where: str) -> tuple[str, ...]:
    field = f"{where}.paths"
    patterns = string_list(row, "paths", path, field)
    if not patterns:
        raise config_error(path, field, "one or more relative record patterns", "empty list")
    for pattern in patterns:
        validate_module_path(path, field, pattern)
    return patterns


def _digest_field_pointer(row: dict[str, object], path: Path, where: str) -> tuple[str, ...]:
    field = f"{where}.pointer"
    pointer = string_list(row, "pointer", path, field)
    if not pointer or pointer == ("**",) or "**" in pointer[1:] or pointer[-1] == "*":
        raise config_error(
            path, field, "a named field selector with an optional leading '**'", "invalid selector",
        )
    return pointer


def _digest_field_declaration(row: object, path: Path, where: str) -> digest_fields.Declaration:
    if not isinstance(row, dict):
        raise config_error(path, where, "a table", type(row).__name__)
    check_keys(row, ("paths", "pointer", "algorithm", "writer", "reason"), path, where)
    algorithm, writer, reason = (
        string(row, field, path, f"{where}.{field}") for field in ("algorithm", "writer", "reason")
    )
    if algorithm not in digest_fields.HEX_WIDTHS:
        raise config_error(path, f"{where}.algorithm", "sha256, sha384 or sha512", repr(algorithm))
    if writer not in reason:
        raise config_error(path, f"{where}.reason", "a reason naming the declared writer", "writer missing")
    return digest_fields.Declaration(
        _digest_field_paths(row, path, where), _digest_field_pointer(row, path, where),
        algorithm, writer, reason,
    )


def _digest_field_specs(
    raw: dict[str, object], path: Path, key: str,
) -> tuple[digest_fields.Declaration, ...]:
    name = f"{key}.{_DIGEST_FIELD_KEY}"
    rows = raw.get(_DIGEST_FIELD_KEY, [])
    if not isinstance(rows, list):
        raise config_error(path, name, "an array of tables", type(rows).__name__)
    return tuple(_digest_field_declaration(row, path, f"{name}[{index}]") for index, row in enumerate(rows))


@dataclass(frozen=True)
class _SecretsSpec:
    digests: tuple[secrets.Provenance, ...]
    digest_fields: tuple[digest_fields.Declaration, ...]


def _secrets_spec(raw: dict[str, object], _root: Path, path: Path, key: str) -> ParsedSpec:
    for removed in _REMOVED_SECRET_KEYS:
        if removed in raw:
            raise ConfigError(f"{path}: {key}.{removed}: removed from the gate")
    spec = _SecretsSpec(_secrets_provenance(raw, path, key), _digest_field_specs(raw, path, key))
    return ParsedSpec(spec, "secrets/1", ("static",))


def _secrets_result(context: AdapterContext, start: float, child: RunResult, budget: int) -> CheckResult:
    passed = child.execution == "completed" and child.returncode == 0
    reason = None if passed else child.error or f"Betterleaks exited {child.returncode}"
    return check_result(
        context.check, start, "pass" if passed else "fail", execution=child.execution,
        reason=reason, diagnostics=child.diagnostics(), budget_seconds=budget,
    )


def _redacted_locations(coordinates: tuple[secrets.Coordinate, ...]) -> list[dict[str, str | int]]:
    fields = ("path", "rule", "start_line", "end_line", "start_column", "end_column")
    return [dict(zip(fields, coordinate, strict=True)) for coordinate in coordinates]


def _scanner_measurement(scan: secrets.VerifiedScan, spec: _SecretsSpec) -> dict[str, object]:
    measurement: dict[str, object] = {"verified_sha256_provenance": scan.verified}
    if spec.digest_fields:
        measurement["verified_digest_fields"] = len(scan.declared_digest_fields)
        measurement["digest_field_locations"] = _redacted_locations(scan.declared_digest_fields)
    return measurement


def _verified_secrets_result(
    context: AdapterContext, start: float, scan: secrets.VerifiedScan, budget: int, spec: _SecretsSpec,
) -> CheckResult:
    child = scan.child
    reason = child.error
    if child.execution == "completed" and scan.unresolved:
        reason = f"Betterleaks reported {scan.unresolved} unresolved finding(s)"
    return check_result(
        context.check, start,
        "pass" if child.execution == "completed" and scan.unresolved == 0 else "fail",
        execution=child.execution, reason=reason, diagnostics=child.diagnostics(),
        budget_seconds=budget, measurement=_scanner_measurement(scan, spec),
    )


def _secrets_paths(root: Path) -> tuple[list[str], set[str]]:
    entries = enumerate_entries(root)
    selected = [entry.path for entry in entries if not entry.gitlink]
    tracked = {entry.path for entry in entries if entry.mode in ("100644", "100755")}
    return selected, tracked


def _secrets_git_command(
    root: Path, budget: float, args: tuple[str, ...], env: dict[str, str], capture_limit: int,
) -> RunResult | None:
    remaining = remaining_budget(budget)
    if remaining <= 0:
        return None
    probe = args[:2] in (
        ("config", "--get-regexp"), ("rev-parse", "--verify"), ("merge-base", "--is-ancestor"),
    )
    return run_git(
        root, ["-c", "advice.graftFileDeprecated=false", *args], "Git payload inspection",
        expected=(0, 1) if probe else (0,),
        execution=GitExecution(
            env=env, limits=RunLimits(budget_seconds=remaining, capture_limit=capture_limit), execute=run
        ),
    )


def _trusted_proof_spec(context: AdapterContext) -> _SecretsSpec | None:
    if not context.config.trusted_policy:
        return None
    spec = context.check.spec
    assert isinstance(spec, _SecretsSpec)
    if not context.config.policy_from_trusted_directory:
        spec = _SecretsSpec(spec.digests, ())
    return spec if spec.digests or spec.digest_fields else None


def _scan_secrets(
    context: AdapterContext, binary: Path, directory: Path, start: float, budget: int,
) -> CheckResult:
    root = context.root.resolve()
    selected, tracked = _secrets_paths(root)
    spec = _trusted_proof_spec(context)
    launch = partial(run, cwd=directory, env={}, limits=RunLimits(budget_seconds=budget, capture_limit=None))
    if spec is not None:
        verified = secrets.scan_verified(
            binary,
            selected,
            proofs=secrets.PayloadProofs(
                declarations=spec.digests, tracked=tracked, field_declarations=spec.digest_fields
            ),
            execution=secrets.VerifiedScannerExecution(
                open_parent=parent_fd, run=launch, git_run=partial(_secrets_git_command, root, budget)
            ),
            checkout=secrets.ScanCheckout(root=root, directory=directory),
        )
        return _verified_secrets_result(context, start, verified, budget, spec)
    child = secrets.scan(
                binary,
                root,
                directory,
                selected,
                execution=secrets.ScannerExecution(open_parent=parent_fd, run=launch))
    return _secrets_result(context, start, child, budget)


def _run_secrets(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    try:
        mark_step("verifying Betterleaks")
        binary = tool_binary("betterleaks").resolve(strict=True)
    except (OSError, UnsupportedError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(context.check, start, "unsupported", execution="error", reason=str(error))

    try:
        with temporary_directory(prefix="qg-secrets-", dir=context.evidence_dir) as directory:
            mark_step("snapshot and scan of Git-selected files")
            return _scan_secrets(context, binary, Path(directory), start, RATCHET_BUDGET_SECONDS)
    except (GateError, OSError, ValueError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(
            context.check, start, "error", execution="error", reason=str(error),
            diagnostics=Diagnostics(error=str(error)),
        )


@runtime_checkable
class _BudgetedSpec(Protocol):
    @property
    def budget_seconds(self) -> int:
        ...


def _spec_budget(spec: object) -> int:
    assert isinstance(spec, _BudgetedSpec)
    return spec.budget_seconds


def _mutation_budget(spec: object) -> int:
    assert isinstance(spec, mutation.MutationSpec)
    return mutation.budget(spec)


ADAPTERS: dict[str, AdapterDescriptor] = {}


def _register_adapter(descriptor: AdapterDescriptor) -> AdapterDescriptor:
    name = descriptor.name
    label = f"adapter {name!r}"
    if name in ADAPTERS:
        raise ValueError(f"{label}: duplicate name")
    _validate_adapter_keys(descriptor.keys, label)
    if not callable(descriptor.budget):
        raise ValueError(f"{label}: budget must be callable")
    ADAPTERS[name] = descriptor
    return descriptor


def _validate_adapter_keys(keys: tuple[str, ...], label: str) -> None:
    if not isinstance(keys, tuple):
        raise ValueError(f"{label}: keys must be a tuple")
    seen = set(COMMON_CHECK_KEYS)
    try:
        for index, key in enumerate(keys):
            field = f"keys[{index}]"
            read_scalar(label, field, key, REQUIRED_STRING)
            unique(
                seen,
                key,
                config_error,
                problem=DuplicateKey(
                    path=label,
                    where=field,
                    expected="a distinct adapter key",
                    actual=f"duplicate or reserved key {key!r}",
                ),
            )
    except ConfigError as error:
        raise ValueError(str(error)) from error


def _remove_adapter(name: str) -> None:
    ADAPTERS.pop(name, None)


def adapter_for(name: str | AdapterDescriptor | None) -> AdapterDescriptor | None:
    """Resolve a descriptor or registered adapter name for a ratchet consumer."""
    if isinstance(name, AdapterDescriptor):
        return name
    return ADAPTERS.get(name) if name is not None else None


def _selection_can_skip_adapter(context: AdapterContext, rule: profile.ProfileRule) -> bool:
    check = context.check
    if rule.repository_wide or rule.driver in ("suite_translation", "suite"):
        return False
    if check.adapter == policy.AdapterName.COMMAND:
        spec = check.spec
        assert isinstance(spec, command.CommandSpec)
        return any(map(command.is_files_argument, spec.run))
    if check.adapter == policy.AdapterName.ELISP_CRAP:
        return _has_elisp_crap_evidence(context)
    return True


def _has_elisp_crap_evidence(context: AdapterContext) -> bool:
    spec = context.check.spec
    assert isinstance(spec, elisp_crap.ElispCrapSpec)
    suite = context.prior.get(spec.requires)
    return suite is not None and suite.outcome == "pass" and suite.adapter_data is not None


def empty_class_selection(context: AdapterContext) -> tuple[list[str], str | None] | None:
    """Explain when a check has no selected files despite covering an inventoried language."""
    check = context.check
    rule = profile.PROFILE.get(check.adapter)
    if rule is None or not _selection_can_skip_adapter(context, rule):
        return None
    selected, names = select_files(context.config, check, context.inventory_files, context.classes)
    if selected or set(names).difference(context.config.classes):
        return None
    return names, rule.empty_selection_reason(context.inventory_files, context.classes, LANGUAGE_DRIVERS)


def load_config(root: Path, *, validate_headers: bool = True,
                candidate_root: Path | None = None, parse_candidate_inputs: bool = True) -> Config:
    """Read the repository policy and enforce the standard profile against the candidate inventory."""
    config = policy.load_config(
        root, adapters=ADAPTERS, validate_headers=validate_headers,
        candidate_root=candidate_root, parse_candidate_inputs=parse_candidate_inputs,
    )
    return profile.validate(candidate_root or root, config, LANGUAGE_DRIVERS)


_DEFAULT_POLICY_VALIDATION = policy.PolicyValidation()


def config_from_document(
    root: Path,
    path: Path,
    decoded: policy.DecodedPolicy,
    *,
    validation: policy.PolicyValidation = _DEFAULT_POLICY_VALIDATION,
) -> Config:
    """Parse a policy, applying the profile when its file and inputs share a root."""
    candidate_root = validation.candidate_root
    config = policy.config_from_data(root, path, decoded, adapters=ADAPTERS, validation=validation)
    if path.parent != root:
        return config
    return profile.validate(candidate_root, config, LANGUAGE_DRIVERS)


class _RatchetOptions(TypedDict):
    threshold: float
    enforcement: str
    prefix: str
    domain: ratchet.Domain
    today: NotRequired[date | None]
    direction: NotRequired[str]


class _BaselineOptions(TypedDict):
    check_id: str
    metric_version: str
    allowed_extras: NotRequired[tuple[str, ...]]
    direction: NotRequired[str]


def _evaluate(findings: list[ratchet.Finding], entries: list[ratchet.BaselineEntry], *,
             adapter: str | AdapterDescriptor, **options: Unpack[_RatchetOptions]) -> ratchet.RatchetResult:
    criteria = ratchet.RatchetCriteria(
        threshold=options["threshold"], enforcement=options["enforcement"], prefix=options["prefix"],
        direction=options.get("direction", "max"), adapter=adapter, descriptor=adapter_for(adapter),
    )
    return ratchet.evaluate(
        findings, entries, domain=options["domain"], today=options.get("today"), criteria=criteria
    )


def _load_baseline(path: Path, *, adapter: str | AdapterDescriptor | None = None,
                  **options: Unpack[_BaselineOptions]) -> list[ratchet.BaselineEntry]:
    metric = ratchet.BaselineMetric(
        check_id=options["check_id"], metric_version=options["metric_version"],
        allowed_extras=options.get("allowed_extras", ()), direction=options.get("direction", "max"),
        descriptor=adapter_for(adapter),
    )
    return ratchet.load_baseline(path, metric=metric)


def _adapter_names() -> tuple[str, ...]:
    return tuple(ADAPTERS)


def _command_with_baseline_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    parsed = command.parse_spec(raw, root, path, key)
    baseline = baseline_path(raw, root, path, key)
    if baseline is None:
        return parsed
    if raw.get("direction") == "min":
        raise config_error(path, f"{key}.direction", "'max'", "'min'")
    return replace(parsed, threshold=0, baseline=baseline)


def _run_command_with_baseline(context: AdapterContext) -> CheckResult:
    check = context.check
    if check.baseline is None:
        return command.run_command(context)
    start = time.monotonic()
    try:
        entries = load_check_baseline(check)
    except GateError as error:
        return configuration_error(check, start, context.prefix, error)
    result = command.run_command(context)
    if not result.completed_with_verdict():
        return result
    findings = [ratchet.Finding("command", 1, "")] if result.outcome == FAIL else []
    measured = finish_ratchet(
        check,
        context.prefix,
        start,
        "command measured",
        record=RatchetRecord(findings=findings, entries=entries, domain=ratchet.Domain.all()),
    )
    result.ratchet = measured.ratchet
    result.findings = measured.findings
    result.resolved_baseline_entries = measured.resolved_baseline_entries
    result.outcome = measured.outcome
    result.satisfied = measured.is_satisfied()
    return result


_MAP_CRAP_FIELDS = ("function_measurements",)

_register_adapter(AdapterDescriptor(
    "module_contracts", (), None, None, runs_suite=False, layer=policy.ARCHITECTURE_LAYER,
    map_fields=(*MAP_GRAPH_FIELDS, "owners"),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.COMMAND,
    ("run", "budget_seconds", "must_match", "tests_pattern", "skipped_pattern", "layer", "baseline"),
    _command_with_baseline_spec,
    _run_command_with_baseline,
    no_tests_hint=" (no tests_pattern)",
    budget=_spec_budget,
    runs_suite=False,
    layer="configured",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.CLONES,
    ("min_tokens", "baseline"),
    clones.parse_spec,
    clones.run_clones,
    location_coverage="complete",
    subject_noun="clone",
    failure_wording="occurrences",
    extras=("files",),
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.SOURCE_CHARS,
    ("scope", "base", "include_untracked", "allow", "deny", "baseline"),
    source_chars.parse_spec,
    source_chars.run_source_chars,
    location_coverage="complete",
    subject_noun="character",
    failure_wording="occurrences",
    runs_suite=False,
    layer=policy.DETAIL_LAYER,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.PYTHON_TESTS,
    ("run", "tests_pattern", "skipped_pattern", "budget_seconds"),
    partial(_parse_suite, lambda raw, *location: python_tests.parse_spec(raw, *location[1:])),
    partial(python_tests.run_python_tests,
            translate=_python_translation),
    budget=_spec_budget,
    runs_suite=True,
    layer="no_debt",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.ELISP_TESTS,
    ("suite", "load_path", "emacs", "budget_seconds"),
    lambda raw, root, path, key: _suite_spec(elisp_tests.parse_spec(raw, root, path, key)),
    partial(elisp_tests.run_tests,
            translate=_elisp_translation),
    budget=_spec_budget,
    parse_candidate_inputs=True,
    runs_suite=True,
    layer="no_debt",
))
_register_adapter(AdapterDescriptor(
    "fails_first",
    (),
    lambda *_: ParsedSpec(None, "fails-first/1", ("static",), threshold=0),
    partial(fails_first.run, registry=LANGUAGE_DRIVERS, adapters=ADAPTERS),
    runs_suite=True,
    location_coverage="partial",
    layer="no_debt",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.API_SHAPE,
    (),
    api_shape.parse_spec,
    partial(api_shape.run, driver_for=_api_driver),
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.LINT,
    ("baseline", "load_path", "emacs", "budget_seconds"),
    lambda raw, root, path, key: ParsedSpec(
        lint.LintSpec(*elisp_tests.common_spec(raw, root, path, key)), "lint/1", ("static",), threshold=0,
    ),
    partial(lint.run, driver_for=_lint_driver),
    location_coverage="complete",
    default_direction="max",
    budget=_spec_budget,
    parse_candidate_inputs=True,
    runs_suite=False,
    layer=policy.DETAIL_LAYER,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.TYPES,
    ("budget_seconds",),
    lambda raw, _root, path, key: ParsedSpec(
        type_check.TypesSpec(policy.integer(
            raw,
            "budget_seconds",
            path,
            f"{key}.budget_seconds",
            bounds=policy.IntegerBounds(default=policy.DEFAULT_TESTS_BUDGET_SECONDS, minimum=1),
        )),
        "types/1", ("static",), threshold=0,
    ),
    partial(type_check.run, driver_for=_types_driver),
    location_coverage="complete",
    default_direction="max",
    budget=_spec_budget,
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.PYTHON_CRAP,
    ("requires", "threshold", "baseline"),
    python_crap.parse_spec,
    partial(python_crap.run_python_crap,
            measure=_python_complexity),
    location_coverage="complete",
    display=crap.display,
    requires_adapter="python_tests",
    runs_suite=True,
    layer=policy.DETAIL_LAYER,
    map_fields=_MAP_CRAP_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.SHAPE,
    (
        "scope", "base", "max_chain", "clone_min_tokens", "clone_similarity",
        "crap_check",
    ),
    shape.parse_spec,
    partial(shape.run_shape, driver_for=_shape_driver, suites_for=_shape_suites),
    location_coverage="complete",
    runs_suite=False,
    layer="shape",
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS, policy.AdapterName.PYTHON_CRAP,
                               policy.AdapterName.ELISP_CRAP),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.MUTATION,
    ("scope", "base", "mutant_seconds", "function_mutants", "run_seconds", "test_runner", "requires"),
    mutation.parse_spec,
    partial(mutation.run_mutation, drivers=_MUTATION_DRIVERS),
    location_coverage="complete",
    budget=_mutation_budget,
    requires_tests=True,
    runs_suite=True,
    layer=policy.DETAIL_LAYER,
    advisory_context_adapters=(policy.AdapterName.PYTHON_TESTS, policy.AdapterName.ELISP_TESTS),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.VARIANT_DISPATCH,
    ("scope", "base", "baseline"),
    variant_dispatch.parse_spec,
    partial(variant_dispatch.run_variant_dispatch, driver_for=_variant_driver, suites_for=_shape_suites,
            edges_for=_variant_edges),
    location_coverage="complete",
    runs_suite=False,
    layer="interface",
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.PARALLEL_VARIANTS,
    ("min_family", "min_nodes", "baseline"),
    _parallel_variants_spec,
    _run_parallel_variants,
    location_coverage="complete",
    subject_noun="parallel variant family",
    default_direction="max",
    runs_suite=False,
    layer=policy.INTERFACE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
))
_register_adapter(AdapterDescriptor(
    "dead_code",
    ("baseline", "native_only"),
    dead_code.parse_spec,
    dead_code.run_dead_code,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer="elimination",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.ELISP_CRAP,
    ("requires", "threshold", "baseline", "decision_rules"),
    elisp_crap.parse_spec,
    partial(elisp_crap.run_crap,
            measure=_elisp_complexity),
    location_coverage="complete",
    display=crap.display,
    requires_adapter="elisp_tests",
    runs_suite=True,
    layer=policy.DETAIL_LAYER,
    map_fields=_MAP_CRAP_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.SHELL_CRAP,
    ("requires", "threshold", "baseline"),
    shell_crap.parse_spec,
    partial(shell_crap.run_crap, measure=_shell_complexity),
    location_coverage="complete",
    display=crap.display,
    requires_adapter="python_tests",
    runs_suite=True,
    layer=policy.DETAIL_LAYER,
    map_fields=_MAP_CRAP_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.VERIFICATION,
    ("requires", "baseline"),
    verification.parse_spec,
    verification.run_verification,
    location_coverage="partial",
    default_direction="max",
    requires_tests=True,
    entry_direction=verification.verification_entry_direction,
    runs_suite=False,
    layer=policy.DETAIL_LAYER,
    advisory_context_adapters=(policy.AdapterName.COMMAND, policy.AdapterName.PYTHON_TESTS,
                               policy.AdapterName.ELISP_TESTS, policy.AdapterName.PYTHON_CRAP),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.MODULE_GRAPH,
    ("classes", "suites", "programs", "baseline"),
    _module_graph_spec,
    _run_module_graph,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer=policy.ARCHITECTURE_LAYER,
    map_fields=MAP_GRAPH_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.MODULE_TREE,
    ("baseline",),
    _module_tree_spec,
    _run_module_tree,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
    map_fields=MAP_GRAPH_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.TREE_EDGES,
    ("baseline",),
    partial(_tree_spec, metric_version="tree-edges/1"),
    _run_module_tree,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
    map_fields=MAP_GRAPH_FIELDS,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.SURFACE_OWNER,
    ("baseline",),
    surface_owner.parse_spec,
    partial(surface_owner.run, driver_for=_surface_driver, suites_for=_shape_suites),
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.SHARED_FILES,
    ("window", policy.MODULES_KEY, "sweep", "baseline"),
    policy.parse_shared_files,
    _run_shared_files,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.ENV_SURFACE,
    ("allow", "baseline"),
    _env_surface_spec,
    _run_env_surface,
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.UNTYPED_INTERIOR,
    ("boundary", "sources", "baseline"),
    untyped_interior.parse_spec,
    partial(untyped_interior.run, driver_for=_untyped_interior_driver),
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.COMMENTS,
    ("baseline",),
    _comments_spec,
    _run_comments,
    runs_suite=False,
    layer=policy.DETAIL_LAYER,
))
_register_adapter(AdapterDescriptor(
    "swallowed_errors",
    ("baseline",),
    _swallowed_errors_spec,
    _run_swallowed_errors,
    runs_suite=False,
    default_direction="max",
    layer=policy.DETAIL_LAYER,
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.COMPAT_SHIMS,
    ("baseline",),
    _compat_shims_spec,
    _run_compat_shims,
    runs_suite=False,
    default_direction="max",
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    "speculative_generality",
    ("baseline", "public_entry_points", "settings_files"),
    _speculative_generality_spec,
    _run_speculative_generality,
    runs_suite=False,
    default_direction="max",
    layer="shape",
))
_register_adapter(AdapterDescriptor(
    policy.AdapterName.NAMES,
    (),
    lambda *_: ParsedSpec(None, "names/1", ("static",), threshold=0),
    lambda context: names.run(
        context,
        source=comments.CommentSource(context.root, _parse_shell, remaining_budget, "emacs", 30),
        driver_for=_names_driver,
    ),
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    layer="interface",
))
_register_adapter(AdapterDescriptor(
    "domain_model",
    (),
    lambda *_: ParsedSpec(None, "domain-model/1", ("static",)),
    _run_domain_model,
    location_coverage="complete",
    runs_suite=False,
    layer="shape",
))
_register_adapter(AdapterDescriptor(
    "secrets",
    ("sha256_provenance", _DIGEST_FIELD_KEY, *_REMOVED_SECRET_KEYS),
    _secrets_spec,
    _run_secrets,
    runs_suite=False,
    layer="no_debt",
))
