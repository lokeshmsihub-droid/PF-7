"""
Test Suite for Deterministic SCA Vulnerability Intelligence,
Knowledge Conditions, Finding Validation, and Enrichment.
Covers all Step 13 required regression cases and architectural guarantees:
- axios 1.13.5 vs affected <1.7.4 -> NOT_APPLICABLE
- cross-spawn 7.0.6 vs affected range ending below 7.0.5 -> NOT_APPLICABLE
- postcss 8.4.31 where versions before 8.4.31 are affected -> NOT_APPLICABLE
- semver 7.7.4 where affected versions are below 7.5.2 -> NOT_APPLICABLE
- sharp 0.34.5 where affected versions are below 0.32.6 -> NOT_APPLICABLE
- True positive: axios 1.6.0 vs affected <1.7.4 -> CONFIRMED
- Exact fixed boundary: axios 1.7.4 vs affected <1.7.4 -> NOT_APPLICABLE
- Multiple ranges & safe holes
- Withdrawn advisories -> WITHDRAWN
- Conflicting sources -> NEEDS_REVIEW
- Exact package identity matching across ecosystems
- Zero unvalidated vulnerability promotion
- Security Findings Intelligence Assistant explainability output
"""
import pytest
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingClassification,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from app.services.finding_validation_service import (
    FindingValidationService,
    SCAAdvisoryValidator,
)
from engines.sca.conditions.lab import ConditionValidationLab
from engines.sca.conditions.registry import SCAConditionRegistry
from engines.sca.enrichment import (
    AssistantEnrichmentContext,
    DeterministicSCAEnricher,
    SecurityFindingsIntelligenceAssistant,
)
from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.intelligence.consensus import SourceConsensusEngine
from engines.sca.intelligence.database import VulnerabilityIntelligenceDB
from engines.sca.intelligence.models import (
    AdvisorySource,
    AffectedPackage,
    AffectedRange,
    NormalizedAdvisory,
)
from engines.sca.version import VersionComparator


def make_sca_finding(
    package: str,
    installed: str,
    affected_range: str,
    fixed_version: str = "",
    cve: str = "CVE-2024-TEST",
    ecosystem: str = "npm",
    purl: str = "",
) -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=f"SCA-{cve}",
        capability=Capability.SCA,
        title=f"Vulnerable dependency {package}",
        description=f"Advisory {cve} affecting {package}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation(file_path="package-lock.json", start_line=10, end_line=10),
        evidence=FindingEvidence(
            snippet=f'"{package}": "{installed}"',
            matched_value=f"{package}@{installed}",
            extra_metadata={
                "package": package,
                "installed_version": installed,
                "affected_range": affected_range,
                "fixed_version": fixed_version,
                "ecosystem": ecosystem,
                "cve": cve,
                "purl": purl or f"pkg:{ecosystem}/{package}@{installed}",
            },
        ),
        cve=cve,
    )


# ======================================================================
# STEP 13 REQUIRED REGRESSION CASES
# ======================================================================

def test_regression_axios_1_13_5_not_applicable():
    """axios 1.13.5 vs affected <1.7.4 -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="axios",
        installed="1.13.5",
        affected_range="<1.7.4",
        fixed_version="1.7.4",
        cve="CVE-2024-28849",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification in {
        FindingClassification.NOT_APPLICABLE.value,
        FindingClassification.FALSE_POSITIVE.value,
    }
    assert validated.classification == "NOT_APPLICABLE"
    assert "outside affected range" in validated.validation_reason.lower()


def test_regression_cross_spawn_7_0_6_not_applicable():
    """cross-spawn 7.0.6 vs affected range ending below 7.0.5 -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="cross-spawn",
        installed="7.0.6",
        affected_range=">=7.0.0, <7.0.5",
        fixed_version="7.0.5",
        cve="CVE-2024-21538",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


def test_regression_postcss_8_4_31_not_applicable():
    """postcss 8.4.31 where versions before 8.4.31 are affected -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="postcss",
        installed="8.4.31",
        affected_range="<8.4.31",
        fixed_version="8.4.31",
        cve="CVE-2023-44270",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


def test_regression_semver_7_7_4_not_applicable():
    """semver 7.7.4 where affected versions are below 7.5.2 -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="semver",
        installed="7.7.4",
        affected_range="<7.5.2",
        fixed_version="7.5.2",
        cve="CVE-2022-25883",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


def test_regression_sharp_0_34_5_not_applicable():
    """sharp 0.34.5 where affected versions are below 0.32.6 -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="sharp",
        installed="0.34.5",
        affected_range="<0.32.6",
        fixed_version="0.32.6",
        cve="CVE-2023-4863",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


# ======================================================================
# TRUE POSITIVES & BOUNDARIES
# ======================================================================

def test_true_positive_axios_1_6_0_confirmed():
    """axios 1.6.0 vs affected <1.7.4 -> CONFIRMED"""
    f = make_sca_finding(
        package="axios",
        installed="1.6.0",
        affected_range="<1.7.4",
        fixed_version="1.7.4",
        cve="CVE-2024-28849",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "satisfies affected range" in validated.validation_reason.lower()


def test_fixed_version_boundary_not_applicable():
    """Exact fixed boundary: 1.7.4 vs <1.7.4 -> NOT_APPLICABLE (not vulnerable)"""
    f = make_sca_finding(
        package="axios",
        installed="1.7.4",
        affected_range="<1.7.4",
        fixed_version="1.7.4",
        cve="CVE-2024-28849",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


def test_multiple_ranges_compound_safe_hole():
    """picomatch in safe hole: 2.3.1 with range <2.3.1 || >=3.0.0 <4.0.2 -> NOT_APPLICABLE"""
    f = make_sca_finding(
        package="picomatch",
        installed="2.3.1",
        affected_range="<2.3.1 || >=3.0.0, <4.0.2",
        fixed_version="4.0.2",
        cve="CVE-2024-4069",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == "NOT_APPLICABLE"


# ======================================================================
# SOURCE CONSENSUS & WITHDRAWN
# ======================================================================

def test_withdrawn_advisory_handling():
    """Withdrawn advisory -> WITHDRAWN / NOT_APPLICABLE"""
    db = VulnerabilityIntelligenceDB.get_instance()
    adv = NormalizedAdvisory(
        canonical_id="CVE-2024-REJECTED-001",
        cve_id="CVE-2024-REJECTED-001",
        title="Rejected Advisory",
        withdrawn=True,
        packages=[
            AffectedPackage(
                ecosystem="npm",
                package_name="test-lib",
                ranges=[AffectedRange(range_type="SEMVER", raw_range="<2.0.0")],
            )
        ],
    )
    db.upsert_advisory(adv)

    f = make_sca_finding(
        package="test-lib",
        installed="1.0.0",
        affected_range="<2.0.0",
        cve="CVE-2024-REJECTED-001",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == FindingClassification.WITHDRAWN.value
    assert "withdrawn or rejected" in validated.validation_reason.lower()


def test_conflicting_sources_needs_review():
    """Advisory sources conflict on range (<1.7.4 vs <1.9.0) -> NEEDS_REVIEW"""
    adv1 = NormalizedAdvisory(
        canonical_id="CVE-2024-CONFLICT-001",
        packages=[
            AffectedPackage(
                ecosystem="npm",
                package_name="disputed-pkg",
                ranges=[AffectedRange(range_type="SEMVER", fixed="1.7.4", raw_range="<1.7.4")],
                fixed_versions=["1.7.4"],
            )
        ],
        sources=[AdvisorySource(source_name="CVE_V5", source_record_id="CVE-1", source_hash="h1", retrieved_at="2026-01-01")],
    )
    adv2 = NormalizedAdvisory(
        canonical_id="CVE-2024-CONFLICT-001",
        packages=[
            AffectedPackage(
                ecosystem="npm",
                package_name="disputed-pkg",
                ranges=[AffectedRange(range_type="SEMVER", fixed="1.9.0", raw_range="<1.9.0")],
                fixed_versions=["1.9.0"],
            )
        ],
        sources=[AdvisorySource(source_name="GITHUB_ADVISORY", source_record_id="GHSA-1", source_hash="h2", retrieved_at="2026-01-01")],
    )

    consensus = SourceConsensusEngine.evaluate([adv1, adv2], package_name="disputed-pkg", ecosystem="npm")
    assert consensus.conflict_detected is True
    assert consensus.confidence == "LOW"
    assert "conflicting fixed versions" in consensus.conflict_reason.lower()


def test_unknown_installed_version_needs_review():
    """Unresolved installed version -> NEEDS_REVIEW"""
    f = make_sca_finding(
        package="custom-dep",
        installed="unknown",
        affected_range="<2.0.0",
        cve="CVE-2024-UNKNOWN",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert "could not be resolved reliably" in validated.validation_reason.lower()


# ======================================================================
# EXACT PACKAGE IDENTITY
# ======================================================================

def test_exact_package_identity_cross_ecosystem_isolation():
    """Ensure npm express does not match pypi express"""
    npm_pkg = PackageIdentity.create("npm", "express", "4.18.2")
    pypi_pkg = PackageIdentity.create("pypi", "express", "0.0.1")

    assert npm_pkg.ecosystem == "npm"
    assert pypi_pkg.ecosystem == "pypi"
    assert npm_pkg.purl == "pkg:npm/express@4.18.2"
    assert pypi_pkg.purl == "pkg:pypi/express@0.0.1"
    assert npm_pkg.matches_advisory_package("npm", "express") is True
    assert npm_pkg.matches_advisory_package("pypi", "express") is False


# ======================================================================
# CONDITION VALIDATION LAB (100% PRECISION)
# ======================================================================

def test_condition_validation_lab_corpus():
    """Condition Validation Lab independent golden corpus tests achieve 100% precision."""
    res = ConditionValidationLab.run_lab()
    assert res["all_passed"] is True
    assert res["accuracy_percent"] == 100.0
    assert res["failed"] == 0


# ======================================================================
# ZERO UNVALIDATED VULNERABILITY PROMOTION
# ======================================================================

def test_zero_unvalidated_promotion_in_collection():
    """
    Ensure NOT_APPLICABLE and NEEDS_REVIEW are NOT promoted into confirmed_findings
    or active severity metrics.
    """
    f_confirmed = make_sca_finding("axios", "1.6.0", "<1.7.4", cve="CVE-2024-CONFIRMED")
    f_not_app = make_sca_finding("axios", "1.13.5", "<1.7.4", cve="CVE-2024-NA")
    f_review = make_sca_finding("unknown-pkg", "unknown", "<1.0.0", cve="CVE-2024-REV")

    collection = FindingValidationService.validate_findings([f_confirmed, f_not_app, f_review])

    # Confirmed findings must be exactly 1
    assert collection.confirmed_findings == 1
    assert collection.findings_by_classification.get("CONFIRMED") == 1
    assert collection.findings_by_classification.get("NOT_APPLICABLE") == 1
    assert collection.findings_by_classification.get("NEEDS_REVIEW") == 1

    # Actionable vulnerabilities do not contain NOT_APPLICABLE
    actionable_cves = [f.cve for f in collection.actionable_findings]
    assert "CVE-2024-CONFIRMED" in actionable_cves
    assert "CVE-2024-NA" not in actionable_cves


# ======================================================================
# DETERMINISTIC & ASSISTANT ENRICHMENT
# ======================================================================

def test_deterministic_and_assistant_enrichment():
    """
    Enriches confirmed finding with PURL, manifest, aliases, CAPEC,
    and post-validation AI assistant narrative.
    """
    f = make_sca_finding(
        package="axios",
        installed="1.6.0",
        affected_range="<1.7.4",
        fixed_version="1.7.4",
        cve="CVE-2024-28849",
        ecosystem="npm",
    )
    validated = SCAAdvisoryValidator.validate(f)
    assert validated.classification == FindingClassification.CONFIRMED.value

    # Deterministic Enrichment
    enriched = DeterministicSCAEnricher.enrich(validated, is_direct=True)
    meta = enriched.evidence.extra_metadata
    assert "dependency" in meta
    assert meta["dependency"]["package"] == "axios"
    assert meta["dependency"]["purl"] == "pkg:npm/axios@1.6.0"
    assert "audit" in meta
    assert meta["audit"]["validator_version"] == DeterministicSCAEnricher.VALIDATOR_VERSION

    # Assistant Enrichment (Post-Validation Explainability)
    with_assistant = SecurityFindingsIntelligenceAssistant.enrich_finding(
        enriched, code_files=["src/services/apiClient.ts"]
    )
    asst_meta = with_assistant.evidence.extra_metadata.get("assistant_enrichment", {})
    assert "summary" in asst_meta
    assert "why_detected" in asst_meta
    assert "security_impact" in asst_meta
    assert "application_usage" in asst_meta
    assert "attack_scenario" in asst_meta
    assert "remediation_guidance" in asst_meta
    assert "developer_recommendations" in asst_meta
    assert len(asst_meta["developer_recommendations"]) > 0
    assert "src/services/apiClient.ts" in asst_meta["application_usage"]
