"""
Phase 7 Unified Asset & Canonical Exposure Models.
Provides enterprise-wide identity and exposure schemas unifying applications, infrastructure,
cloud assets, APIs, and AI/Agent systems into a single relational exposure model.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from app.models.canonical_finding import CanonicalFinding, FindingEvidence, Severity


class AssetType(str, Enum):
    REPOSITORY = "REPOSITORY"
    APPLICATION = "APPLICATION"
    API = "API"
    SERVICE = "SERVICE"
    CONTAINER = "CONTAINER"
    CLOUD_RESOURCE = "CLOUD_RESOURCE"
    DATABASE = "DATABASE"
    DEPENDENCY = "DEPENDENCY"
    SECRET = "SECRET"
    AI_MODEL = "AI_MODEL"
    AI_APPLICATION = "AI_APPLICATION"
    AI_AGENT = "AI_AGENT"
    AI_TOOL = "AI_TOOL"
    RAG_KNOWLEDGE_BASE = "RAG_KNOWLEDGE_BASE"
    MCP_SERVER = "MCP_SERVER"
    IDENTITY = "IDENTITY"
    ENVIRONMENT = "ENVIRONMENT"


class AssetCriticality(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EnvironmentTier(str, Enum):
    PRODUCTION = "PRODUCTION"
    STAGING = "STAGING"
    DEVELOPMENT = "DEVELOPMENT"
    TESTING = "TESTING"


class DataSensitivity(str, Enum):
    RESTRICTED = "RESTRICTED"      # e.g., PII, customer payment data, M&A docs
    CONFIDENTIAL = "CONFIDENTIAL"  # e.g., internal source code, corporate credentials
    INTERNAL = "INTERNAL"          # e.g., internal system configs, logs
    PUBLIC = "PUBLIC"              # e.g., marketing content, public docs


class ReachabilityLevel(str, Enum):
    INTERNET_FACING = "INTERNET_FACING"
    ADJACENT_NETWORK = "ADJACENT_NETWORK"
    INTERNAL_PRIVILEGED = "INTERNAL_PRIVILEGED"
    AIR_GAPPED = "AIR_GAPPED"


class ExposureState(str, Enum):
    ACTIVE = "ACTIVE"
    TRIAGED = "TRIAGED"
    REMEDIATING = "REMEDIATING"
    RETESTED_VERIFIED = "RETESTED_VERIFIED"
    RESOLVED = "RESOLVED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


@dataclass
class UnifiedAsset:
    """Enterprise Unified Asset Model."""
    asset_id: str
    asset_type: AssetType
    name: str
    owner: str
    business_unit: str
    environment: EnvironmentTier
    criticality: AssetCriticality
    technology: str
    tenant_id: str = "enterprise_tenant_default"
    repository: Optional[str] = None
    deployment: Optional[str] = None
    dependencies: List[str] = field(default_factory=list)      # Asset IDs
    identities: List[str] = field(default_factory=list)        # Identity/Principal IDs
    controls: List[str] = field(default_factory=list)          # Security Control IDs
    findings: List[str] = field(default_factory=list)          # Finding condition IDs
    compliance_scope: List[str] = field(default_factory=list)  # ["SOC2", "ISO27001", "EU_AI_ACT"]
    is_internet_facing: bool = False
    data_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["asset_type"] = self.asset_type.value
        d["criticality"] = self.criticality.value
        d["environment"] = self.environment.value
        d["data_sensitivity"] = self.data_sensitivity.value
        return d


@dataclass
class UnifiedAssetInventory:
    """In-memory or persistent registry of all enterprise assets."""
    assets: Dict[str, UnifiedAsset] = field(default_factory=dict)
    tenant_id: str = "enterprise_tenant_default"

    def register_asset(self, asset: UnifiedAsset) -> None:
        self.assets[asset.asset_id] = asset

    def get_asset(self, asset_id: str) -> Optional[UnifiedAsset]:
        return self.assets.get(asset_id)

    def get_assets_by_type(self, asset_type: AssetType) -> List[UnifiedAsset]:
        return [a for a in self.assets.values() if a.asset_type == asset_type]

    def get_assets_by_environment(self, env: EnvironmentTier) -> List[UnifiedAsset]:
        return [a for a in self.assets.values() if a.environment == env]

    def get_assets_by_owner(self, owner: str) -> List[UnifiedAsset]:
        return [a for a in self.assets.values() if a.owner.lower() == owner.lower()]

    def count(self) -> int:
        return len(self.assets)

    def to_dict_list(self) -> List[Dict[str, Any]]:
        return [a.to_dict() for a in self.assets.values()]

    def save_to_file(self, filepath: Path) -> None:
        import json
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump([a.to_dict() for a in self.assets.values()], f, indent=2)

    def load_from_file(self, filepath: Path) -> None:
        import json
        if not filepath.exists():
            return
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            for item in data:
                asset = UnifiedAsset(
                    asset_id=item["asset_id"],
                    asset_type=AssetType(item["asset_type"]),
                    name=item["name"],
                    owner=item["owner"],
                    business_unit=item["business_unit"],
                    environment=EnvironmentTier(item["environment"]),
                    criticality=AssetCriticality(item["criticality"]),
                    technology=item["technology"],
                    tenant_id=item.get("tenant_id", "enterprise_tenant_default"),
                    repository=item.get("repository"),
                    deployment=item.get("deployment"),
                    dependencies=item.get("dependencies", []),
                    identities=item.get("identities", []),
                    controls=item.get("controls", []),
                    findings=item.get("findings", []),
                    compliance_scope=item.get("compliance_scope", []),
                    is_internet_facing=item.get("is_internet_facing", False),
                    data_sensitivity=DataSensitivity(item.get("data_sensitivity", "INTERNAL")),
                    first_seen=item.get("first_seen", datetime.now(timezone.utc).isoformat()),
                    last_seen=item.get("last_seen", datetime.now(timezone.utc).isoformat()),
                    metadata=item.get("metadata", {})
                )
                self.register_asset(asset)


@dataclass
class ExposureRiskBreakdown:
    """Transparent deterministic risk factors."""
    vulnerability_score: float     # Based on Finding Severity & CVSS
    asset_criticality_factor: float # Weight: 0.2 (Low) to 1.0 (Critical)
    reachability_factor: float     # Weight: 0.4 (Internal) to 1.0 (Internet Facing)
    exploitability_factor: float   # Weight: 0.4 (Theoretical) to 1.0 (Confirmed Exploitable)
    data_sensitivity_factor: float # Weight: 0.1 (Public) to 1.0 (Restricted)
    attack_path_multiplier: float  # Multiplier if in verified attack chain to crown jewel
    age_days: int
    sla_breached: bool
    composite_risk_score: float    # 0.0 to 10.0


@dataclass
class Exposure:
    """
    Canonical Exposure Model.
    Connects Asset + Finding + Evidence + Control + Identity + Remediation into a single enterprise exposure record.
    """
    exposure_id: str
    title: str
    asset_id: str
    finding: CanonicalFinding
    evidence: FindingEvidence
    controls_compromised: List[str]
    environment: EnvironmentTier
    reachability: ReachabilityLevel
    state: ExposureState = ExposureState.ACTIVE
    identity_context: Optional[str] = None
    attack_path_ids: List[str] = field(default_factory=list)
    risk_breakdown: Optional[ExposureRiskBreakdown] = None
    remediation_ticket: Optional[str] = None
    remediation_commit_sha: Optional[str] = None
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_verified_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    closed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exposure_id": self.exposure_id,
            "title": self.title,
            "asset_id": self.asset_id,
            "finding_id": getattr(self.finding, "condition_id", getattr(self.finding, "fingerprint", "N/A")),
            "capability": self.finding.capability.value,
            "severity": self.finding.severity.value,
            "environment": self.environment.value,
            "reachability": self.reachability.value,
            "state": self.state.value,
            "identity_context": self.identity_context,
            "controls_compromised": self.controls_compromised,
            "attack_path_ids": self.attack_path_ids,
            "composite_risk_score": self.risk_breakdown.composite_risk_score if self.risk_breakdown else 0.0,
            "remediation_ticket": self.remediation_ticket,
            "remediation_commit_sha": self.remediation_commit_sha,
            "discovered_at": self.discovered_at,
            "last_verified_at": self.last_verified_at,
            "closed_at": self.closed_at
        }


@dataclass
class SecurityDriftEvent:
    """Security Posture Drift Event."""
    drift_id: str
    asset_id: str
    drift_type: str  # e.g., AUTH_REMOVED, PRIVILEGE_ESCALATED, GUARDRAIL_BYPASSED
    previous_value: Any
    current_value: Any
    severity: Severity
    detected_at: str
    details: str
