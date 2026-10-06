"""
Phase 7 Compliance Evidence Engine.
Connects unified exposures, security controls, and verified remediations into audit-ready
compliance packages for SOC 2, ISO 27001, NIST SSDF, and the EU AI Act.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from engines.exposure.models import Exposure, ExposureState, UnifiedAssetInventory


class ComplianceFramework(str, Enum):
    SOC2 = "SOC2"
    ISO27001 = "ISO27001"
    NIST_SSDF = "NIST_SSDF"
    EU_AI_ACT = "EU_AI_ACT"


class ComplianceStatus(str, Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NEEDS_REVIEW = "NEEDS_REVIEW"


@dataclass
class ControlEvidenceItem:
    control_id: str
    framework: ComplianceFramework
    title: str
    status: ComplianceStatus
    active_exposures_count: int
    resolved_exposures_count: int
    evidence_summary: str


@dataclass
class ComplianceAuditReport:
    report_id: str
    generated_at: str
    overall_status: ComplianceStatus
    frameworks_evaluated: List[ComplianceFramework]
    total_controls: int
    passing_controls: int
    failing_controls: int
    control_evidence: List[ControlEvidenceItem]
    audit_notes: str

    @property
    def posture_score(self) -> float:
        return round((self.passing_controls / max(self.total_controls, 1)) * 100.0, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at,
            "overall_status": self.overall_status.value if hasattr(self.overall_status, "value") else str(self.overall_status),
            "total_controls": self.total_controls,
            "passing_controls": self.passing_controls,
            "failing_controls": self.failing_controls,
            "posture_score": self.posture_score,
            "audit_notes": self.audit_notes,
            "frameworks_evaluated": [f.value if hasattr(f, "value") else str(f) for f in self.frameworks_evaluated],
            "control_evidence": [asdict(c) for c in self.control_evidence],
        }


class ComplianceEvidenceEngine:
    def __init__(self, inventory: UnifiedAssetInventory):
        self.inventory = inventory

    def generate_audit_report(self, exposures: List[Exposure]) -> ComplianceAuditReport:
        """
        Generates deterministic compliance evaluation across SOC 2, ISO 27001, NIST SSDF, and EU AI Act.
        """
        now = datetime.now(timezone.utc).isoformat()
        control_items: List[ControlEvidenceItem] = []

        # Group exposures by compromised controls
        control_exposures: Dict[str, List[Exposure]] = {}
        for exp in exposures:
            for c_id in exp.controls_compromised:
                if c_id not in control_exposures:
                    control_exposures[c_id] = []
                control_exposures[c_id].append(exp)

        # Standard Control Catalog to evaluate
        catalog = [
            # SOC 2
            ("AC-3", ComplianceFramework.SOC2, "Logical Access Enforcement & BOLA Defense"),
            ("SC-13", ComplianceFramework.SOC2, "Cryptographic Protection of Multi-Tenant Data"),
            ("CC7.4", ComplianceFramework.SOC2, "Timely Remediation of Technical Vulnerabilities"),
            # ISO 27001
            ("A.8.8", ComplianceFramework.ISO27001, "Management of Technical Vulnerabilities"),
            ("A.8.25", ComplianceFramework.ISO27001, "Secure Development Lifecycle Governance"),
            # NIST SSDF
            ("PW.1", ComplianceFramework.NIST_SSDF, "Prevent Injection & Dynamic Code Tampering"),
            ("RV.1", ComplianceFramework.NIST_SSDF, "Continuous Vulnerability Identification & Tracking"),
            # EU AI Act
            ("EU-AI-ACT-ART14", ComplianceFramework.EU_AI_ACT, "Human Oversight & Confirmation for High-Risk Autonomous Tools"),
            ("EU-AI-ACT-ART15", ComplianceFramework.EU_AI_ACT, "Cybersecurity & Adversarial Robustness (Prompt Injection Defense)")
        ]

        passing = 0
        failing = 0

        for c_id, fw, title in catalog:
            exps = control_exposures.get(c_id, [])
            active_count = sum(1 for e in exps if e.state == ExposureState.ACTIVE)
            resolved_count = sum(1 for e in exps if e.state == ExposureState.RESOLVED)

            if active_count > 0:
                status = ComplianceStatus.NON_COMPLIANT
                failing += 1
                summary = (
                    f"NON-COMPLIANT: Control compromised by {active_count} active exposure(s). "
                    f"Immediate remediation required."
                )
            else:
                status = ComplianceStatus.COMPLIANT
                passing += 1
                summary = (
                    f"COMPLIANT: No active exposures compromising this control. "
                    f"({resolved_count} verified remediations on record)."
                )

            control_items.append(ControlEvidenceItem(
                control_id=c_id,
                framework=fw,
                title=title,
                status=status,
                active_exposures_count=active_count,
                resolved_exposures_count=resolved_count,
                evidence_summary=summary
            ))

        overall = ComplianceStatus.COMPLIANT if failing == 0 else ComplianceStatus.NON_COMPLIANT

        return ComplianceAuditReport(
            report_id=f"AUDIT-REP-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            generated_at=now,
            overall_status=overall,
            frameworks_evaluated=[
                ComplianceFramework.SOC2,
                ComplianceFramework.ISO27001,
                ComplianceFramework.NIST_SSDF,
                ComplianceFramework.EU_AI_ACT
            ],
            total_controls=len(catalog),
            passing_controls=passing,
            failing_controls=failing,
            control_evidence=control_items,
            audit_notes="Evidence evaluated deterministically from active asset graph and continuous verification engine."
        )
