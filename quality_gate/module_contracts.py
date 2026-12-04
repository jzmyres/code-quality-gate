"""Check declared module ownership, entry points and capabilities."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import module_graph, policy
from .adapter_core import AdapterDescriptor, LanguageRegistry
from .files import InventoryClasses
from .gate_result import MAP_GRAPH_FIELDS
from .graph_evidence import DependencyEvidence, GraphCache
from .module_graph import ContractGraphInputs, extract_graph, graph_languages
from .policy import Config


def module_ownership(
    config: Config, files: list[str], classes: InventoryClasses,
) -> tuple[dict[str, str], list[module_graph.OwnershipFinding]]:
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
    language_drivers: LanguageRegistry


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
    context = ContractGraphInputs(
        root,
        config,
        inventory.classes,
        evidence.evidence_dir,
        inventory.graph_cache,
        sorted(owners),
        inventory.inventory_files,
        inventory.language_drivers,
    )
    return extract_graph(context, graph_languages(context, context.files), evidence.partial)


def module_contract_findings(
    config: Config, owners: dict[str, str], graph: module_graph.Extraction,
    tracked_code_paths: frozenset[str],
) -> list[module_graph.ContractFinding]:
    """Compare dependency edges with allowed module and capability entry points."""
    findings: list[module_graph.ContractFinding] = list(
        module_graph.interface_findings(config.modules, owners, graph.edges)
    )
    if config.capabilities:
        findings.extend(module_graph.capability_findings(config.capabilities, owners, graph.edges))
    if config.shared_base is not None:
        findings.extend(module_graph.multi_module_findings(owners, graph.edges, tracked_code_paths))
    return findings


ADAPTER = AdapterDescriptor(
    "module_contracts", (), None, None, runs_suite=False, measures="tree", layer=policy.ARCHITECTURE_LAYER,
    map_fields=(*MAP_GRAPH_FIELDS, "owners"),
)
