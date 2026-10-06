"""
Deterministic, Explainable Risk Engine.
Evaluates finding severity, confidence, exploitability, and contextual factors to produce
a normalized risk score (0 - 100) and actionable, human-readable explanatory reasons.
"""
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List
from app.models.canonical_finding import CanonicalFinding, Confidence, Severity


@dataclass
class RiskAssessment:
    score: float
    level: str
    reasons: List[str] = field(default_factory=list)
    findings_by_severity: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "reasons": self.reasons,
            "findings_by_severity": self.findings_by_severity,
        }


class RiskEngine:
    SEVERITY_BASE_WEIGHTS = {
        Severity.CRITICAL: 25.0,
        Severity.HIGH: 14.0,
        Severity.MEDIUM: 6.0,
        Severity.LOW: 1.5,
        Severity.INFO: 0.0,
    }

    CONFIDENCE_MULTIPLIERS = {
        Confidence.HIGH: 1.0,
        Confidence.MEDIUM: 0.75,
        Confidence.LOW: 0.35,
    }

    @classmethod
    def calculate_risk(
        cls,
        findings: List[CanonicalFinding],
        repo_profile: Dict[str, Any] = None,
        profile: Dict[str, Any] = None,
        **kwargs,
    ) -> RiskAssessment:
        """
        Compute deterministic risk score and return explainable reasons.
        """
        if repo_profile is None:
            repo_profile = profile or {}
        sev_counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFO.value: 0,
        }

        weighted_sum = 0.0
        high_conf_critical_count = 0
        high_conf_secret_count = 0
        test_fixture_finding_count = 0
        sast_vulnerabilities_count = 0

        crypto_count = 0
        injection_count = 0
        deserialization_count = 0
        sca_vuln_count = 0

        for f in findings:
            cls_val = getattr(f, "classification", "CONFIRMED")
            if hasattr(cls_val, "value"):
                cls_val = cls_val.value
            # False positives do not contribute to risk
            if cls_val == "FALSE_POSITIVE":
                continue

            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

            base = cls.SEVERITY_BASE_WEIGHTS.get(f.severity if isinstance(f.severity, Severity) else Severity(sev), 0.0)
            conf = f.confidence if isinstance(f.confidence, Confidence) else Confidence(f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence))
            conf_mult = cls.CONFIDENCE_MULTIPLIERS.get(conf, 0.75)

            # Contextual penalty adjustments: test fixtures receive heavy discount
            env_val = getattr(f, "environment", "PRODUCTION")
            if hasattr(env_val, "value"):
                env_val = env_val.value
            is_test = (
                cls_val == "TEST_FIXTURE" or
                env_val in {"TEST", "FIXTURE"} or
                "TEST_FIXTURE" in getattr(f, "tags", []) or
                any(t in f.location.file_path.lower() for t in ["test/", "tests/", "spec/", "__tests__", "fixture"])
            )

            context_mult = 0.05 if is_test else 1.0
            if is_test:
                test_fixture_finding_count += 1

            item_weight = base * conf_mult * context_mult
            weighted_sum += item_weight

            cap_str = f.capability.value if hasattr(f.capability, "value") else str(f.capability)
            is_secret = (cap_str == "SECRETS" or "SECRET" in f.condition_id.upper() or any("798" in str(c) for c in f.cwe))

            if sev == Severity.CRITICAL.value and conf == Confidence.HIGH and not is_test:
                if not is_secret:
                    high_conf_critical_count += 1

            if is_secret and conf == Confidence.HIGH and not is_test and cls_val in {"CONFIRMED", "VERIFIED"}:
                high_conf_secret_count += 1

            # Identify finding category for explainable reasons into unified buckets
            cat = (getattr(f, "category", "") or "").lower()
            title_l = f.title.lower()
            cwe_str = "".join(str(c) for c in f.cwe)

            # Application-layer flaws strictly scoped to SAST non-test source files
            if cap_str == "SAST" and not is_test:
                if any(k in cat or k in title_l for k in ["crypto", "hash", "md5"]) or "327" in cwe_str:
                    crypto_count += 1
                elif any(k in cat or k in title_l for k in ["injection", "taint", "sqli", "cmdi", "xss"]) or any(c in cwe_str for c in ["78", "79", "89", "95"]):
                    injection_count += 1
                elif "deserialization" in cat or "pickle" in cat or "yaml" in cat or "502" in cwe_str:
                    deserialization_count += 1
            elif cap_str == "SCA" and not is_test:
                sca_vuln_count += 1

        # Non-linear asymptotic saturation curve: Score = 100 * (1 - e^(-weighted_sum / 38))
        if weighted_sum <= 0.0:
            score = 0.0
        else:
            raw_score = 100.0 * (1.0 - math.exp(-weighted_sum / 38.0))
            score = round(min(max(raw_score, 0.0), 100.0), 1)

        # Classify risk level
        if score >= 80.0:
            level = "CRITICAL"
        elif score >= 60.0:
            level = "HIGH"
        elif score >= 30.0:
            level = "MEDIUM"
        elif score > 0.0:
            level = "LOW"
        else:
            level = "NONE"

        # Construct clear, explainable, non-duplicate reasons
        reasons: List[str] = []
        if sev_counts[Severity.CRITICAL.value] > 0:
            c_count = sev_counts[Severity.CRITICAL.value]
            reasons.append(f"{c_count} Critical severity security finding{'s' if c_count > 1 else ''} detected")

        # Credential exposure is ONLY stated when verified credentials actually exist
        if high_conf_secret_count > 0:
            reasons.append(f"{high_conf_secret_count} verified production credential leak{'s' if high_conf_secret_count > 1 else ''} detected")

        if high_conf_critical_count > 0:
            reasons.append(f"{high_conf_critical_count} high-confidence production critical vulnerability exposure in non-test source files")

        if sev_counts[Severity.HIGH.value] > 0:
            h_count = sev_counts[Severity.HIGH.value]
            reasons.append(f"{h_count} High severity finding{'s' if h_count > 1 else ''} present in application")

        # Specific category-aligned reasons without duplicate lines
        if crypto_count > 0:
            reasons.append(f"{crypto_count} weak cryptography / broken hash finding{'s' if crypto_count > 1 else ''} detected")
        if injection_count > 0:
            reasons.append(f"{injection_count} application-layer code injection / taint flaw{'s' if injection_count > 1 else ''} detected")
        if deserialization_count > 0:
            reasons.append(f"{deserialization_count} insecure deserialization flaw{'s' if deserialization_count > 1 else ''} detected")
        if sca_vuln_count > 0:
            reasons.append(f"{sca_vuln_count} third-party dependency package vulnerabilit{'ies' if sca_vuln_count > 1 else 'y'} identified")

        if test_fixture_finding_count > 0:
            reasons.append(f"{test_fixture_finding_count} finding{'s' if test_fixture_finding_count > 1 else ''} identified in test fixtures (risk-downgraded)")

        if score == 0.0:
            reasons.append("No active security vulnerabilities or leaked credentials detected")

        return RiskAssessment(
            score=score,
            level=level,
            reasons=reasons,
            findings_by_severity=sev_counts,
        )
