"""Check that file dependencies cross module boundaries at entry points."""
from __future__ import annotations

from pathlib import Path

from . import policy
from .adapter_core import AdapterContext, AdapterDescriptor
from .gate_result import MAP_GRAPH_FIELDS, CheckResult
from .module_tree import run_module_tree, tree_spec
from .policy import ParsedSpec, RawTable


def _tree_edges_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return tree_spec(raw, root, path, key, metric_version="tree-edges/1")


def _run_tree_edges(context: AdapterContext) -> CheckResult:
    return run_module_tree(context)



ADAPTER = AdapterDescriptor(
    policy.AdapterName.TREE_EDGES,
    ("baseline",),
    _tree_edges_spec,
    _run_tree_edges,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
    map_fields=MAP_GRAPH_FIELDS,
)
