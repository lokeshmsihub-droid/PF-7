"""
Phase 7 Deterministic Exposure Risk Engine.
Calculates transparent, auditable business and technical risk without black-box ML scoring.
Combines Finding Severity, Asset Criticality, Internet Reachability, Exploitability,
Data Sensitivity, Attack Path Position, and Remediation SLA age.
"""
from typing import Dict, List, Optional
from app.models.canonical_finding import CanonicalFinding, Severity
from engines.exposure.models import (
    AssetCriticality,
    DataSensitivity,
    ExposureRiskBreakdown,
    ReachabilityLevel,
    UnifiedAsset,
)


class DeterministicRiskEngine:
    def __init__(self):
        # SLA limits in days
        self.sla_thresholds = {
            Severity.CRITICAL: 7,
            Severity.HIGH: 14,
            Severity.MEDIUM: 30,
            Severity.LOW: 60,
            Severity.INFO: 90
        }

    def calculate_risk(
        self,
        finding: CanonicalFinding,
        asset: UnifiedAsset,
        reachability: ReachabilityLevel,
        is_in_critical_attack_path: bool = False,
        age_days: int = 1
    ) -> ExposureRiskBreakdown:
        """
        Calculates transparent deterministic risk factors and composite score (0.0 to 10.0).
        """
        # 1. Finding Vulnerability Base Score
        base_scores = {
            Severity.CRITICAL: 9.5,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 1.0
        }
        vuln_base = base_scores.get(finding.severity, 5.0)

        # 2. Asset Criticality Factor
        crit_weights = {
            AssetCriticality.CRITICAL: 1.0,
            AssetCriticality.HIGH: 0.85,
            AssetCriticality.MEDIUM: 0.6,
            AssetCriticality.LOW: 0.3
        }
        crit_factor = crit_weights.get(asset.criticality, 0.6)

        # 3. Reachability Factor
        reach_weights = {
            ReachabilityLevel.INTERNET_FACING: 1.0,
            ReachabilityLevel.ADJACENT_NETWORK: 0.75,
            ReachabilityLevel.INTERNAL_PRIVILEGED: 0.5,
            ReachabilityLevel.AIR_GAPPED: 0.2
        }
        reach_factor = reach_weights.get(reachability, 0.5)

        # 4. Exploitability Factor
        # Check finding tags and evidence for verified exploitation
        tags = [t.upper() for t in (finding.tags or [])]
        extra_meta = finding.evidence.extra_metadata if finding.evidence else {}
        is_confirmed = (
            "CONFIRMED_EXPLOITABLE" in tags or
            "CONFIRMED_VULNERABLE" in tags or
            extra_meta.get("exploitability") == "CONFIRMED_EXPLOITABLE" or
            extra_meta.get("validation_state") == "CONFIRMED_VULNERABLE"
        )
        exploit_factor = 1.0 if is_confirmed else 0.75

        # 5. Data Sensitivity Factor
        data_weights = {
            DataSensitivity.RESTRICTED: 1.0,
            DataSensitivity.CONFIDENTIAL: 0.8,
            DataSensitivity.INTERNAL: 0.5,
            DataSensitivity.PUBLIC: 0.2
        }
        data_factor = data_weights.get(asset.data_sensitivity, 0.5)

        # 6. Attack Path Multiplier
        path_multiplier = 1.25 if is_in_critical_attack_path else 1.0

        # 7. SLA Age Penalty
        max_sla = self.sla_thresholds.get(finding.severity, 30)
        sla_breached = age_days > max_sla
        sla_penalty = 0.5 if sla_breached else 0.0

        # Composite Calculation:
        # Weighted formula normalized to 0.0 - 10.0 scale
        core_weight = (crit_factor * 0.3) + (reach_factor * 0.25) + (exploit_factor * 0.25) + (data_factor * 0.2)
        raw_composite = (vuln_base * core_weight * path_multiplier) + sla_penalty
        composite_score = round(min(10.0, max(0.5, raw_composite)), 1)

        return ExposureRiskBreakdown(
            vulnerability_score=vuln_base,
            asset_criticality_factor=crit_factor,
            reachability_factor=reach_factor,
            exploitability_factor=exploit_factor,
            data_sensitivity_factor=data_factor,
            attack_path_multiplier=path_multiplier,
            age_days=age_days,
            sla_breached=sla_breached,
            composite_risk_score=composite_score
        )
