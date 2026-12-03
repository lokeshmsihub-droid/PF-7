import pytest
from datetime import datetime, timedelta, timezone
from app.services.periodic_scan_scheduler import PeriodicScanScheduler
from app.services.finding_lifecycle_service import FindingLifecycleService
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Severity,
    Confidence,
    FindingLocation,
    FindingEvidence
)


def create_sample_finding(rule_id: str, file_path: str, line: int) -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=rule_id,
        capability=Capability.SAST,
        title=f"Sample Vulnerability {rule_id}",
        description="Testing weekly digest",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation(
            file_path=file_path,
            start_line=line,
            end_line=line,
            start_column=1,
            end_column=20
        ),
        evidence=FindingEvidence(snippet=f"code at {line}")
    )


def test_periodic_scan_scheduler_and_digest(db_session):
    repo = "acme/payment-service"
    branch = "main"

    # Configure schedule
    cfg = PeriodicScanScheduler.update_schedule_config(cadence="WEEKLY", enabled=True)
    assert cfg["cadence"] == "WEEKLY"
    assert cfg["enabled"] is True

    f1 = create_sample_finding("SEC-01", "src/pay.py", 12)
    f2 = create_sample_finding("SEC-02", "src/auth.py", 45)

    # 1. Week 1 Baseline Scan: 2 findings, risk 80
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-wk1",
        repository_id=repo,
        branch=branch,
        findings=[f1, f2],
        risk_score=80.0,
        risk_level="HIGH",
        security_gate_verdict="BLOCKED",
        tenant_id="tenant-acme",
        db=db_session
    )

    # 2. Week 2 Scan: f1 resolved, f2 persistent -> risk 40 (50% improvement)
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-wk2",
        repository_id=repo,
        branch=branch,
        findings=[f2],
        risk_score=40.0,
        risk_level="MEDIUM",
        security_gate_verdict="PASSED",
        tenant_id="tenant-acme",
        db=db_session
    )

    # Generate Weekly Digest
    digest = PeriodicScanScheduler.generate_weekly_improvement_digest(
        tenant_id="tenant-acme",
        days_window=7,
        db=db_session
    )

    assert digest["repositories_evaluated"] >= 1
    assert digest["total_remediated_flaws"] >= 1
    assert digest["overall_improvement_pct"] == 50.0
    assert digest["net_finding_reduction"] == 1

    repo_sum = next(r for r in digest["repository_summaries"] if r["repository_id"] == repo)
    assert repo_sum["improvement_pct"] == 50.0
    assert repo_sum["current_findings"] == 1
    assert repo_sum["remediated_count"] == 1
    assert repo_sum["security_gate_verdict"] == "PASSED"
