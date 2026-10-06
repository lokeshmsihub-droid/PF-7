"""
Enterprise Exposure Management & Security Graph Engine (Phase 7).
Unifies Asset Inventory, Canonical Exposure Normalization, Security Graph Topology,
Cross-Engine Reachability, Continuous Verification, Deterministic Risk Scoring,
Remediation Orchestration, and Compliance Evidence.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.models.canonical_finding import CanonicalFinding
from engines.exposure.models import (
    AssetType,
    EnvironmentTier,
    Exposure,
    ExposureState,
    UnifiedAsset,
    UnifiedAssetInventory,
)
from engines.exposure.discovery.enterprise_asset_finder import EnterpriseAssetFinder
from engines.exposure.exposure_normalizer import ExposureNormalizer
from engines.exposure.graph.security_graph import SecurityGraph, GraphNodeType, GraphEdgeType
from engines.exposure.attack_path.reachability_engine import ReachabilityEngine, EnterpriseAttackPath
from engines.exposure.verification.continuous_verification import (
    ContinuousVerificationEngine,
    SecurityEventType,
    VerificationTriggerResult,
)
from engines.exposure.risk.risk_engine import DeterministicRiskEngine
from engines.exposure.remediation.orchestrator import ExposureRemediationOrchestrator
from engines.exposure.compliance.evidence_engine import ComplianceEvidenceEngine, ComplianceAuditReport


class EnterpriseExposureEngine:
    def __init__(self, workspace_root: Path):
        self.workspace_root = workspace_root
        self.asset_finder = EnterpriseAssetFinder(workspace_root)
        self.inventory = UnifiedAssetInventory()
        self.normalizer: Optional[ExposureNormalizer] = None
        self.graph = SecurityGraph()
        self.reachability_engine: Optional[ReachabilityEngine] = None
        self.verification_engine: Optional[ContinuousVerificationEngine] = None
        self.risk_engine = DeterministicRiskEngine()
        self.remediation_orchestrator = ExposureRemediationOrchestrator()
        self.compliance_engine: Optional[ComplianceEvidenceEngine] = None

        self.exposures: List[Exposure] = []
        self.attack_paths: List[EnterpriseAttackPath] = []

    def prepare(self) -> None:
        """Discovers all enterprise assets and constructs the baseline security graph."""
        self.inventory = self.asset_finder.discover_enterprise_assets()
        self.normalizer = ExposureNormalizer(self.inventory)
        self.verification_engine = ContinuousVerificationEngine(self.inventory)
        self.compliance_engine = ComplianceEvidenceEngine(self.inventory)

        # Build Graph Nodes from Assets
        for asset in self.inventory.assets.values():
            node_type = GraphNodeType.ASSET
            self.graph.add_node(
                node_id=asset.asset_id,
                node_type=node_type,
                name=asset.name,
                properties={
                    "asset_type": asset.asset_type.value,
                    "criticality": asset.criticality.value,
                    "is_internet_facing": asset.is_internet_facing,
                    "environment": asset.environment.value
                }
            )

        # Build Graph Edges from Dependencies
        for asset in self.inventory.assets.values():
            for dep_id in asset.dependencies:
                if dep_id in self.inventory.assets:
                    self.graph.add_edge(
                        source_id=asset.asset_id,
                        target_id=dep_id,
                        edge_type=GraphEdgeType.CONNECTS_TO
                    )

        # Link AI Agent to Tools and MCP Servers
        for agent in self.inventory.get_assets_by_type(AssetType.AI_AGENT):
            for tool in self.inventory.get_assets_by_type(AssetType.AI_TOOL):
                self.graph.add_edge(
                    source_id=agent.asset_id,
                    target_id=tool.asset_id,
                    edge_type=GraphEdgeType.DISPATCHES_TOOL
                )
            for mcp in self.inventory.get_assets_by_type(AssetType.MCP_SERVER):
                self.graph.add_edge(
                    source_id=agent.asset_id,
                    target_id=mcp.asset_id,
                    edge_type=GraphEdgeType.INVOKES_MCP
                )

        self.reachability_engine = ReachabilityEngine(self.graph, self.inventory)

    def process_findings(self, raw_findings: List[CanonicalFinding]) -> List[Exposure]:
        """Correlates cross-engine findings, normalizes exposures, and links them to graph."""
        if self.normalizer is None:
            self.prepare()

        self.exposures = self.normalizer.normalize_findings(raw_findings)

        # Add Exposure Nodes & Edges to Graph
        for exp in self.exposures:
            exp_node_id = f"NODE-{exp.exposure_id}"
            self.graph.add_node(
                node_id=exp_node_id,
                node_type=GraphNodeType.EXPOSURE,
                name=exp.title,
                properties={"severity": exp.finding.severity.value, "risk_score": exp.risk_breakdown.composite_risk_score}
            )
            self.graph.add_edge(
                source_id=exp.asset_id,
                target_id=exp_node_id,
                edge_type=GraphEdgeType.EXPOSES
            )

        # Synthesize Attack Paths
        if self.reachability_engine:
            self.attack_paths = self.reachability_engine.synthesize_attack_paths(self.exposures)

        return self.exposures

    def evaluate_continuous_event(
        self,
        event_id: str,
        event_type: SecurityEventType,
        payload: Dict[str, Any]
    ) -> VerificationTriggerResult:
        """Processes continuous SDLC event and checks for security drift."""
        if self.verification_engine is None:
            self.prepare()
        return self.verification_engine.evaluate_event(event_id, event_type, payload)

    def generate_compliance_report(self) -> ComplianceAuditReport:
        """Generates audit-ready compliance evaluation across active and remediated exposures."""
        if self.compliance_engine is None:
            self.prepare()
        return self.compliance_engine.generate_audit_report(self.exposures)
