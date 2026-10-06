"""
Canonical Exposure Normalizer & Engine Correlator.
Normalizes findings across SAST, DAST, Pentest, and AI Security into unified Exposure records.
Enforces deduplication, asset correlation, control linkage, and deterministic risk scoring.
"""
from typing import Dict, List, Optional
from app.models.canonical_finding import CanonicalFinding, Capability, Severity
from engines.exposure.models import (
    EnvironmentTier,
    Exposure,
    ExposureState,
    ReachabilityLevel,
    UnifiedAsset,
    UnifiedAssetInventory,
)
from engines.exposure.risk.risk_engine import DeterministicRiskEngine


class ExposureNormalizer:
    def __init__(self, inventory: UnifiedAssetInventory):
        self.inventory = inventory
        self.risk_engine = DeterministicRiskEngine()
        self.exposures: Dict[str, Exposure] = {}

    def normalize_findings(
        self,
        findings: List[CanonicalFinding],
        environment: EnvironmentTier = EnvironmentTier.PRODUCTION
    ) -> List[Exposure]:
        """
        Normalizes a heterogeneous list of findings into unified Exposure records.
        Eliminates duplicates across SAST, DAST, Pentest, and AI engines.
        """
        for finding in findings:
            target_asset = self._resolve_target_asset(finding)
            reachability = (
                ReachabilityLevel.INTERNET_FACING
                if target_asset.is_internet_facing
                else ReachabilityLevel.INTERNAL_PRIVILEGED
            )

            # Generate deduplication fingerprint: (asset_id, normalized_weakness_category)
            dedup_key = f"{target_asset.asset_id}:{finding.condition_id}"

            compromised_controls = self._map_controls(finding, target_asset)
            is_in_attack_path = "ai_attack_path" in (finding.evidence.extra_metadata if finding.evidence else {})

            risk_breakdown = self.risk_engine.calculate_risk(
                finding=finding,
                asset=target_asset,
                reachability=reachability,
                is_in_critical_attack_path=is_in_attack_path,
                age_days=1
            )

            if dedup_key in self.exposures:
                # Merge evidence into existing unified exposure record without creating duplicates
                existing = self.exposures[dedup_key]
                existing.controls_compromised = list(set(existing.controls_compromised + compromised_controls))
                if finding.evidence and existing.evidence:
                    existing.evidence.extra_metadata[f"correlated_{finding.capability.value.lower()}"] = (
                        finding.evidence.extra_metadata
                    )
                # Keep highest risk score
                if risk_breakdown.composite_risk_score > (existing.risk_breakdown.composite_risk_score if existing.risk_breakdown else 0):
                    existing.risk_breakdown = risk_breakdown
                    existing.finding = finding
            else:
                exposure_id = f"EXP-{len(self.exposures)+1:04d}"
                exp = Exposure(
                    exposure_id=exposure_id,
                    title=f"Enterprise Exposure: {finding.title} on {target_asset.name}",
                    asset_id=target_asset.asset_id,
                    finding=finding,
                    evidence=finding.evidence,
                    controls_compromised=compromised_controls,
                    environment=environment,
                    reachability=reachability,
                    state=ExposureState.ACTIVE,
                    identity_context=finding.evidence.extra_metadata.get("tenant_id") if finding.evidence else None,
                    attack_path_ids=[finding.evidence.extra_metadata["ai_attack_path"]["path_id"]] if is_in_attack_path else [],
                    risk_breakdown=risk_breakdown
                )
                self.exposures[dedup_key] = exp

        return list(self.exposures.values())

    def _resolve_target_asset(self, finding: CanonicalFinding) -> UnifiedAsset:
        """Resolves the finding's target component to a known enterprise asset."""
        loc = finding.location.file_path if finding.location else ""
        loc_lower = loc.lower()

        if finding.capability == Capability.AI_SECURITY:
            if "agent" in loc_lower or "tool" in loc_lower:
                for a in self.inventory.assets.values():
                    if "AGENT" in a.asset_id:
                        return a
            elif "mcp" in loc_lower:
                for a in self.inventory.assets.values():
                    if "MCP" in a.asset_id:
                        return a
            elif "rag" in loc_lower:
                for a in self.inventory.assets.values():
                    if "RAG" in a.asset_id:
                        return a
            else:
                for a in self.inventory.assets.values():
                    if "MODEL" in a.asset_id:
                        return a

        # API / DAST / Pentest endpoints
        if "/api/" in loc or loc.startswith("http"):
            for a in self.inventory.assets.values():
                if "GATEWAY" in a.asset_id:
                    return a

        # Database or data access
        if "sql" in loc_lower or "database" in loc_lower:
            for a in self.inventory.assets.values():
                if "DB" in a.asset_id:
                    return a

        # Default fallback to Core Repository
        repo_asset = self.inventory.get_asset("AST-REPO-PF7-CORE")
        if repo_asset:
            return repo_asset

        # Or first registered asset
        return next(iter(self.inventory.assets.values()))

    def _map_controls(self, finding: CanonicalFinding, asset: UnifiedAsset) -> List[str]:
        """Maps findings to industry security controls (SOC 2, ISO 27001, NIST SSDF, CIS, OWASP, EU AI Act)."""
        controls = list(asset.controls)
        cwe_list = finding.cwe or []
        cid = (finding.condition_id or "").upper()
        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)

        # Technical Vulnerability Management controls (compromised by active Critical / High vulnerabilities)
        if sev in {"CRITICAL", "HIGH"}:
            controls.extend(["CC7.4", "A.8.8", "RV.1"])

        if any(c in cwe_list for c in ["CWE-89", "CWE-78", "CWE-79", "CWE-502"]) or any(k in cid for k in ["SQLI", "CMDI", "XSS", "DESERIAL"]):
            controls.extend(["PW.1", "NIST-SI-10", "OWASP-A03:2021-Injection"])
        if "CWE-862" in cwe_list or "BOLA" in cid or "AUTHZ" in cid:
            controls.extend(["AC-3", "NIST-AC-3", "OWASP-API1:2023-BOLA"])
        if "CWE-798" in cwe_list or "SECR" in cid:
            controls.extend(["NIST-IA-2", "CIS-Control-5"])
        if "CWE-327" in cwe_list or "CRYPTO" in cid or "MD5" in cid:
            controls.extend(["SC-13", "ISO-27001-A.8.24"])
        if finding.capability == Capability.AI_SECURITY:
            if "PROMPT" in cid:
                controls.extend(["OWASP-LLM01", "EU-AI-ACT-ART15"])
            elif "TOOL" in cid or "MCP" in cid:
                controls.extend(["OWASP-LLM08", "EU-AI-ACT-ART14"])
            elif "RAG" in cid:
                controls.extend(["OWASP-LLM06", "ISO-27001-A.8.24"])

        return sorted(list(set(controls)))
