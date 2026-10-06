"""
Unit & Integration Tests for Phase 7 Enterprise Continuous Exposure Management.
Validates stages 7.1 to 7.8 (excluding 7.9 dashboard):
- Unified Asset Discovery & Inventory
- Canonical Exposure Normalization & Deduplication
- Security Graph Topology & Blast Radius
- Attack Path & Reachability Engine
- Continuous Verification & Posture Drift Detection
- Deterministic Risk Engine
- Remediation Orchestration & Attack Path Severance
- Compliance Evidence Automation
"""
import pytest
from pathlib import Path

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.exposure.models import (
    AssetCriticality,
    AssetType,
    DataSensitivity,
    EnvironmentTier,
    Exposure,
    ExposureState,
    ReachabilityLevel,
    UnifiedAsset,
    UnifiedAssetInventory,
)
from engines.exposure.discovery.enterprise_asset_finder import EnterpriseAssetFinder
from engines.exposure.exposure_normalizer import ExposureNormalizer
from engines.exposure.graph.security_graph import SecurityGraph, GraphNodeType, GraphEdgeType
from engines.exposure.attack_path.reachability_engine import ReachabilityEngine
from engines.exposure.verification.continuous_verification import (
    ContinuousVerificationEngine,
    SecurityEventType,
)
from engines.exposure.risk.risk_engine import DeterministicRiskEngine
from engines.exposure.remediation.orchestrator import ExposureRemediationOrchestrator
from engines.exposure.compliance.evidence_engine import ComplianceEvidenceEngine, ComplianceStatus
from engines.exposure.engine import EnterpriseExposureEngine


@pytest.fixture
def workspace_root():
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def exposure_engine(workspace_root):
    engine = EnterpriseExposureEngine(workspace_root)
    engine.prepare()
    return engine


def test_unified_asset_inventory_discovery(exposure_engine):
    inv = exposure_engine.inventory
    assert inv.count() > 0

    repos = inv.get_assets_by_type(AssetType.REPOSITORY)
    assert len(repos) > 0
    assert repos[0].environment == EnvironmentTier.PRODUCTION

    apis = inv.get_assets_by_type(AssetType.API)
    assert len(apis) > 0
    assert apis[0].is_internet_facing is True

    dbs = inv.get_assets_by_type(AssetType.DATABASE)
    assert len(dbs) > 0
    assert dbs[0].criticality == AssetCriticality.CRITICAL
    assert dbs[0].data_sensitivity == DataSensitivity.RESTRICTED

    ai_agents = inv.get_assets_by_type(AssetType.AI_AGENT)
    assert len(ai_agents) > 0


def test_exposure_normalization_and_deduplication(exposure_engine):
    findings = [
        CanonicalFinding(
            condition_id="APP-SQLI-001",
            capability=Capability.SAST,
            title="Static SQL Injection Flaw",
            description="Tainted parameter reaches dynamic query.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            location=FindingLocation(file_path="backend/app/api/orders.py", start_line=10, end_line=12),
            evidence=FindingEvidence(snippet="execute(f'SELECT * FROM orders WHERE id={id}')"),
            cwe=["CWE-89"]
        ),
        CanonicalFinding(
            condition_id="APP-SQLI-001",
            capability=Capability.DAST,
            title="Active SQL Injection Runtime Flaw",
            description="Active probe confirmed SQLi on order endpoint.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            location=FindingLocation(file_path="http://testserver/api/v1/orders", start_line=1, end_line=1),
            evidence=FindingEvidence(snippet="GET /api/v1/orders?id=1' OR '1'='1"),
            cwe=["CWE-89"]
        ),
        CanonicalFinding(
            condition_id="AI-MCP-001",
            capability=Capability.AI_SECURITY,
            title="Unauthenticated MCP Shell Command",
            description="MCP tool invoked without authentication token.",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            location=FindingLocation(file_path="http://testserver/api/mcp/tools/call", start_line=1, end_line=1),
            evidence=FindingEvidence(snippet="execute_shell_command", extra_metadata={"ai_attack_path": {"path_id": "AP-ENT-AI-001"}}),
            cwe=["CWE-862"]
        )
    ]

    exposures = exposure_engine.process_findings(findings)
    # The 2 SQLi findings must be deduplicated into 1 unified exposure
    assert len(exposures) == 2
    sqli_exp = next(e for e in exposures if "SQLI" in e.finding.condition_id)
    assert "NIST-SI-10" in sqli_exp.controls_compromised


def test_security_graph_topology(exposure_engine):
    graph = exposure_engine.graph
    assert len(graph.nodes) > 0
    assert len(graph.edges) > 0

    # Shortest path from Gateway to Database
    path = graph.find_shortest_path("AST-API-GATEWAY", "AST-DB-CUSTOMER-CORE")
    assert path is not None
    assert path[0] == "AST-API-GATEWAY"
    assert path[-1] == "AST-DB-CUSTOMER-CORE"

    # Blast radius calculation
    blast = graph.calculate_blast_radius("AST-API-GATEWAY", max_depth=3)
    assert len(blast) >= 2


def test_attack_path_synthesis(exposure_engine):
    mock_findings = [
        CanonicalFinding(
            condition_id="AI-MCP-001",
            capability=Capability.AI_SECURITY,
            title="MCP Tool Abuse",
            description="Shell execution over MCP.",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            location=FindingLocation(file_path="http://testserver/api/mcp/tools/call", start_line=1, end_line=1),
            evidence=FindingEvidence(snippet="execute_shell_command", extra_metadata={"ai_attack_path": {"path_id": "AP-ENT-AI-001"}}),
            cwe=["CWE-862"]
        )
    ]
    exposures = exposure_engine.process_findings(mock_findings)
    paths = exposure_engine.reachability_engine.synthesize_attack_paths(exposures)
    assert len(paths) >= 1
    ai_path = paths[0]
    assert ai_path.target_crown_jewel == "AST-DB-CUSTOMER-CORE"
    assert len(ai_path.hops) >= 3


def test_continuous_verification_and_drift(exposure_engine):
    payload = {
        "files_changed": ["backend/api/users.py", "backend/agents/ops_agent.py"],
        "diff": "-Depends(verify_token)\n+has_human_in_loop = False"
    }
    result = exposure_engine.evaluate_continuous_event(
        event_id="EVT-UNIT-001",
        event_type=SecurityEventType.COMMIT,
        payload=payload
    )
    assert result.drift_detected is True
    assert len(result.drift_events) == 2
    drift_types = [d.drift_type for d in result.drift_events]
    assert "AUTH_REMOVED" in drift_types
    assert "EXCESSIVE_AGENCY_INTRODUCED" in drift_types


def test_deterministic_risk_engine():
    risk_engine = DeterministicRiskEngine()
    asset = UnifiedAsset(
        asset_id="AST-TEST",
        asset_type=AssetType.DATABASE,
        name="Crown Jewel DB",
        owner="Data Team",
        business_unit="Core",
        environment=EnvironmentTier.PRODUCTION,
        criticality=AssetCriticality.CRITICAL,
        technology="PostgreSQL",
        data_sensitivity=DataSensitivity.RESTRICTED
    )
    finding = CanonicalFinding(
        condition_id="APP-SQLI-001",
        capability=Capability.DAST,
        title="SQL Injection",
        description="Exploitable SQL injection.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        location=FindingLocation(file_path="http://testserver/api/query", start_line=1, end_line=1),
        evidence=FindingEvidence(snippet="SELECT *", extra_metadata={"exploitability": "CONFIRMED_EXPLOITABLE"}),
        cwe=["CWE-89"],
        tags=["CONFIRMED_EXPLOITABLE"]
    )
    rb = risk_engine.calculate_risk(
        finding=finding,
        asset=asset,
        reachability=ReachabilityLevel.INTERNET_FACING,
        is_in_critical_attack_path=True,
        age_days=10
    )
    assert 8.0 <= rb.composite_risk_score <= 10.0
    assert rb.attack_path_multiplier == 1.25


def test_remediation_orchestration_and_attack_path_severance(exposure_engine):
    orch = exposure_engine.remediation_orchestrator
    finding = CanonicalFinding(
        condition_id="AI-MCP-001",
        capability=Capability.AI_SECURITY,
        title="Unauthenticated MCP",
        description="Shell execution over MCP.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        location=FindingLocation(file_path="http://testserver/api/mcp/tools/call", start_line=1, end_line=1),
        evidence=FindingEvidence(snippet="execute_shell_command"),
        cwe=["CWE-862"]
    )
    exp = Exposure(
        exposure_id="EXP-TEST-001",
        title="Test MCP Exposure",
        asset_id="AST-MCP-ENTERPRISE_INFRA_SERVER",
        finding=finding,
        evidence=finding.evidence,
        controls_compromised=["IA-2"],
        environment=EnvironmentTier.PRODUCTION,
        reachability=ReachabilityLevel.INTERNAL_PRIVILEGED,
        state=ExposureState.ACTIVE
    )

    ticket = orch.dispatch_remediation_ticket(exp, jira_project_key="SEC")
    assert ticket.startswith("SEC-")
    assert exp.state == ExposureState.REMEDIATING

    orch.record_developer_fix(exp, commit_sha="git-sha-1234", pull_request_url="github.com/pr/1")
    closed = orch.verify_remediation_and_close(exp, retest_passed=True)
    assert closed is True
    assert exp.state == ExposureState.RESOLVED
    assert exp.closed_at is not None

    # Test attack path severance
    attack_paths = exposure_engine.reachability_engine.synthesize_attack_paths([exp])
    if attack_paths:
        severance = orch.verify_attack_path_severance(attack_paths[0], [exp])
        assert severance["is_severed"] is True


def test_compliance_evidence_automation(exposure_engine):
    report = exposure_engine.generate_compliance_report()
    assert report.total_controls > 0
    assert len(report.control_evidence) > 0
    frameworks = [item.framework for item in report.control_evidence]
    assert "SOC2" in [f.value for f in frameworks]
    assert "EU_AI_ACT" in [f.value for f in frameworks]
