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
    ) -> RiskAssessment:
        """
        Compute deterministic risk score and return explainable reasons.
        """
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

        category_counts: Dict[str, int] = {}
        for f in findings:
            sev = f.severity.value
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

            base = cls.SEVERITY_BASE_WEIGHTS.get(f.severity, 0.0)
            conf_mult = cls.CONFIDENCE_MULTIPLIERS.get(f.confidence, 0.75)

            # Contextual penalty adjustments
            context_mult = 1.0
            is_test = False
            if "TEST_FIXTURE" in f.tags or any(t in f.location.file_path.lower() for t in ["test/", "tests/", "spec/", "__tests__"]):
                context_mult = 0.3
                is_test = True
                test_fixture_finding_count += 1

            item_weight = base * conf_mult * context_mult
            weighted_sum += item_weight

            if f.severity == Severity.CRITICAL and f.confidence == Confidence.HIGH and not is_test:
                high_conf_critical_count += 1

            if f.capability.value == "SECRETS" and f.confidence == Confidence.HIGH and not is_test:
                high_conf_secret_count += 1

            # Identify finding category for explainable reasons
            cat = getattr(f, "category", "") or ""
            if not cat:
                if any("327" in str(c) for c in f.cwe) or "md5" in f.title.lower() or "hash" in f.title.lower():
                    cat = "Weak Cryptography"
                elif any("78" in str(c) or "89" in str(c) or "95" in str(c) for c in f.cwe) or "injection" in f.title.lower() or "taint" in f.title.lower():
                    cat = "Code Injection"
                elif f.capability.value == "SECRETS":
                    cat = "Secrets"
                else:
                    cat = f.capability.value
            category_counts[cat] = category_counts.get(cat, 0) + 1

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

        # Construct clear, explainable reasons
        reasons: List[str] = []
        if sev_counts[Severity.CRITICAL.value] > 0:
            c_count = sev_counts[Severity.CRITICAL.value]
            reasons.append(f"{c_count} Critical severity security finding{'s' if c_count > 1 else ''} detected")

        if high_conf_critical_count > 0:
            reasons.append(f"{high_conf_critical_count} high-confidence production credential/vulnerability exposure in non-test source files")
        elif high_conf_secret_count > 0:
            reasons.append(f"{high_conf_secret_count} high-confidence secret token{'s' if high_conf_secret_count > 1 else ''} detected")

        if sev_counts[Severity.HIGH.value] > 0:
            h_count = sev_counts[Severity.HIGH.value]
            reasons.append(f"{h_count} High severity finding{'s' if h_count > 1 else ''} present in application")

        # Specific category-aligned reasons
        for cat, cnt in category_counts.items():
            cat_l = cat.lower()
            if "crypto" in cat_l or "hash" in cat_l:
                reasons.append(f"{cnt} weak cryptography / broken hash finding{'s' if cnt > 1 else ''} detected")
            elif "injection" in cat_l or "taint" in cat_l:
                reasons.append(f"{cnt} application-layer code injection / taint flaw{'s' if cnt > 1 else ''} detected")
            elif "deserialization" in cat_l:
                reasons.append(f"{cnt} insecure deserialization flaw{'s' if cnt > 1 else ''} detected")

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
