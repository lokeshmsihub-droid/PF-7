"""
Unit & Integration Tests for Stateful Finding Lifecycle & Delta Comparison Service.
Verifies line shifts, vulnerability resolution, reopenings, MTTR, and improvement percentage.
"""
import pytest
from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.models.orm import ScanRunORM, RepoFindingORM, ScanFindingSnapshotORM
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Severity,
    Confidence,
    FindingLocation,
    FindingEvidence
)
from app.services.finding_lifecycle_service import FindingLifecycleService


@pytest.fixture
def test_db():
    """In-memory SQLite database for test isolation."""
    engine = create_engine("sqlite:///:memory:", echo=False)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()


def create_mock_finding(
    condition_id: str,
    capability: Capability = Capability.SAST,
    file_path: str = "src/server.ts",
    line: int = 43,
    snippet: str = "const embed = '<iframe src=' + url;",
    severity: Severity = Severity.MEDIUM,
    cve: str = None
) -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=condition_id,
        capability=capability,
        title=f"Test Finding {condition_id}",
        description="Testing lifecycle transitions",
        severity=severity,
        confidence=Confidence.HIGH,
        location=FindingLocation(
            file_path=file_path,
            start_line=line,
            end_line=line,
            start_column=1,
            end_column=50
        ),
        evidence=FindingEvidence(
            snippet=snippet,
            matched_code=snippet,
            extra_metadata={"package": "test-pkg"} if capability == Capability.SCA else {}
        ),
        cve=cve
    )


def test_baseline_scan_creates_new_findings(test_db):
    """Test 1: Initial baseline scan marks all findings as NEW."""
    repo_id = "test-org/repo-alpha"
    f1 = create_mock_finding("web-iframe-unconfined-permissions", Capability.SAST, line=43)
    f2 = create_mock_finding("SCA-CVE-2026-1234", Capability.SCA, file_path="package-lock.json", cve="CVE-2026-1234")

    delta = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-001",
        repository_id=repo_id,
        branch="main",
        findings=[f1, f2],
        risk_score=65.0,
        risk_level="HIGH",
        db=test_db
    )

    assert delta["new_count"] == 2
    assert delta["fixed_count"] == 0
    assert delta["persistent_count"] == 0
    assert delta["reopened_count"] == 0
    assert delta["total_findings"] == 2

    # Check database persistence
    db_findings = test_db.query(RepoFindingORM).filter_by(repository_id=repo_id).all()
    assert len(db_findings) == 2
    assert all(f.status == "OPEN" for f in db_findings)

    # Check snapshots
    snaps = test_db.query(ScanFindingSnapshotORM).filter_by(scan_id="scan-001").all()
    assert len(snaps) == 2
    assert all(s.state_in_scan == "NEW" for s in snaps)


def test_line_shift_preserves_persistent_identity(test_db):
    """Test 2: Code moves by 20 lines, semantic fingerprint prevents false resolution/new finding."""
    repo_id = "test-org/repo-alpha"
    f_orig = create_mock_finding("web-iframe-unconfined-permissions", Capability.SAST, line=43)

    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-001",
        repository_id=repo_id,
        branch="main",
        findings=[f_orig],
        risk_score=50.0,
        db=test_db
    )

    # Scan 2: Line moves from 43 -> 63 due to new imports above
    f_shifted = create_mock_finding("web-iframe-unconfined-permissions", Capability.SAST, line=63)

    delta2 = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-002",
        repository_id=repo_id,
        branch="main",
        findings=[f_shifted],
        risk_score=50.0,
        db=test_db
    )

    assert delta2["new_count"] == 0, "Line shift should NOT be marked as a new finding"
    assert delta2["fixed_count"] == 0, "Line shift should NOT be marked as a fixed finding"
    assert delta2["persistent_count"] == 1, "Line shift must be recognized as persistent"

    # Line number in DB is updated to 63
    record = test_db.query(RepoFindingORM).filter_by(repository_id=repo_id).first()
    assert record.current_line == 63
    assert record.status == "OPEN"


def test_vulnerability_remediated_improves_posture_and_mttr(test_db):
    """Test 3: Finding fixed in code is marked RESOLVED, posture improvement % and MTTR calculated."""
    repo_id = "test-org/repo-alpha"
    f1 = create_mock_finding("web-iframe-unconfined-permissions", Capability.SAST, line=43)
    f2 = create_mock_finding("sec-env-leak", Capability.SECRETS, file_path=".env", line=2)

    # Scan 1: Baseline with 2 findings
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-001",
        repository_id=repo_id,
        branch="main",
        findings=[f1, f2],
        risk_score=80.0,
        db=test_db
    )

    # Simulate 3 days passing before Scan 2
    f1_record = test_db.query(RepoFindingORM).filter_by(rule_id="web-iframe-unconfined-permissions").first()
    f1_record.first_seen_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=3)
    test_db.commit()

    # Scan 2: Developer fixed f1 (iframe). Only f2 (.env) remains.
    delta2 = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-002",
        repository_id=repo_id,
        branch="main",
        findings=[f2],
        risk_score=40.0,
        db=test_db
    )

    assert delta2["fixed_count"] == 1
    assert delta2["persistent_count"] == 1
    assert delta2["new_count"] == 0
    assert delta2["net_reduction"] == 1
    assert delta2["improvement_pct"] == 50.0  # (80 - 40)/80 = 50%
    assert delta2["mttr_days"] >= 2.9  # Approximately 3 days

    # Verify f1 status in DB
    test_db.refresh(f1_record)
    assert f1_record.status == "RESOLVED"
    assert f1_record.resolved_in_scan_id == "scan-002"
    assert f1_record.resolved_at is not None


def test_reopened_vulnerability_regression(test_db):
    """Test 4: Previously resolved vulnerability that returns is marked REOPENED, not NEW."""
    repo_id = "test-org/repo-alpha"
    f1 = create_mock_finding("web-iframe-unconfined-permissions", Capability.SAST, line=43)

    # Scan 1: Introduced
    FindingLifecycleService.evaluate_and_persist_scan_delta("scan-001", repo_id, "main", [f1], 50.0, db=test_db)

    # Scan 2: Fixed (Clean scan)
    delta2 = FindingLifecycleService.evaluate_and_persist_scan_delta("scan-002", repo_id, "main", [], 0.0, db=test_db)
    assert delta2["fixed_count"] == 1

    f1_record = test_db.query(RepoFindingORM).filter_by(repository_id=repo_id).first()
    assert f1_record.status == "RESOLVED"

    # Scan 3: A regression commit re-introduces f1
    delta3 = FindingLifecycleService.evaluate_and_persist_scan_delta("scan-003", repo_id, "main", [f1], 50.0, db=test_db)

    assert delta3["reopened_count"] == 1, "Must recognize previously resolved flaw as REOPENED"
    assert delta3["new_count"] == 0, "Must NOT treat a known regression as a brand-new finding"

    test_db.refresh(f1_record)
    assert f1_record.status == "REOPENED"
    assert f1_record.resolved_at is None
    assert f1_record.last_seen_scan_id == "scan-003"


def test_sca_version_change_tracks_same_advisory(test_db):
    """Test 5: SCA finding with bumped package version tracks the same underlying advisory."""
    repo_id = "test-org/repo-alpha"

    # Scan 1: lodash 4.17.15 has CVE-2020-8203
    f_v1 = CanonicalFinding(
        condition_id="CVE-2020-8203",
        capability=Capability.SCA,
        title="Prototype Pollution in lodash",
        description="lodash flaw",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation("package-lock.json", 12, 12),
        evidence=FindingEvidence(
            snippet='"lodash": "4.17.15"',
            extra_metadata={"package": "lodash", "installed_version": "4.17.15"}
        ),
        cve="CVE-2020-8203"
    )

    FindingLifecycleService.evaluate_and_persist_scan_delta("scan-001", repo_id, "main", [f_v1], 70.0, db=test_db)

    # Scan 2: Developer bumped to lodash 4.17.19 (still vulnerable to same CVE)
    f_v2 = CanonicalFinding(
        condition_id="CVE-2020-8203",
        capability=Capability.SCA,
        title="Prototype Pollution in lodash",
        description="lodash flaw",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation("package-lock.json", 15, 15),
        evidence=FindingEvidence(
            snippet='"lodash": "4.17.19"',
            extra_metadata={"package": "lodash", "installed_version": "4.17.19"}
        ),
        cve="CVE-2020-8203"
    )

    delta2 = FindingLifecycleService.evaluate_and_persist_scan_delta("scan-002", repo_id, "main", [f_v2], 70.0, db=test_db)

    assert delta2["persistent_count"] == 1
    assert delta2["new_count"] == 0
    assert delta2["fixed_count"] == 0


def test_repository_trends_and_summary(test_db):
    """Test 6: Trends API produces chronological progression and MTTR."""
    repo_id = "test-org/repo-beta"
    f1 = create_mock_finding("rule-1", Severity.HIGH)

    FindingLifecycleService.evaluate_and_persist_scan_delta("scan-10", repo_id, "main", [f1], 75.0, db=test_db)
    FindingLifecycleService.evaluate_and_persist_scan_delta("scan-20", repo_id, "main", [], 0.0, db=test_db)

    summary = FindingLifecycleService.get_repository_lifecycle_summary(repo_id, test_db)
    assert summary["repository_id"] == repo_id
    assert summary["active_findings"] == 0
    assert summary["resolved_findings"] == 1
    assert summary["improvement_pct"] == 100.0

    trends = FindingLifecycleService.get_repository_trends(repo_id, limit=5, db=test_db)
    assert len(trends) == 2
    assert trends[0]["risk_score"] == 75.0
    assert trends[1]["risk_score"] == 0.0


def test_get_repository_findings_and_diff(test_db):
    """Verifies finding filtering and side-by-side scan diff."""
    repo = "test-org/repo-lifecycle-api"
    branch = "main"

    f1 = create_mock_finding("RULE-01", Capability.SAST, "app/main.py", 10, "eval(user_input)")
    f2 = create_mock_finding("RULE-02", Capability.SECRETS, "app/db.py", 20, "api_key = 12345")

    # Scan 1: Two findings
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-api-1",
        repository_id=repo,
        branch=branch,
        findings=[f1, f2],
        risk_score=60.0,
        risk_level="HIGH",
        security_gate_verdict="BLOCKED",
        db=test_db
    )

    # Scan 2: f1 resolved, f2 persistent, f3 new
    f3 = create_mock_finding("RULE-03", Capability.SAST, "app/auth.py", 5, "jwt_secret = 'weak'")
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-api-2",
        repository_id=repo,
        branch=branch,
        findings=[f2, f3],
        risk_score=40.0,
        risk_level="MEDIUM",
        security_gate_verdict="PASSED",
        db=test_db
    )

    # Test get_repository_findings with status filter
    resolved = FindingLifecycleService.get_repository_findings(
        repository_id=repo,
        status="RESOLVED",
        db=test_db
    )
    assert len(resolved) == 1
    assert resolved[0]["rule_id"] == "RULE-01"
    assert resolved[0]["status"] == "RESOLVED"
    assert resolved[0]["remediation_days"] is not None

    active = FindingLifecycleService.get_repository_findings(
        repository_id=repo,
        status="ACTIVE",
        db=test_db
    )
    assert len(active) == 2
    active_rules = {a["rule_id"] for a in active}
    assert active_rules == {"RULE-02", "RULE-03"}

    # Test get_scan_diff between scan-api-1 and scan-api-2
    diff = FindingLifecycleService.get_scan_diff("scan-api-1", "scan-api-2", db=test_db)
    assert diff["baseline_scan_id"] == "scan-api-1"
    assert diff["target_scan_id"] == "scan-api-2"
    assert diff["fixed_count"] == 1
    assert diff["new_count"] == 1
    assert diff["persistent_count"] == 1


def test_failed_or_partial_scan_does_not_resolve_findings(test_db):
    """Test 8: Failed or partial scans do NOT auto-resolve absent findings."""
    repo_id = "test-org/repo-resilience"
    f1 = create_mock_finding("RULE-01", Capability.SAST, "app/main.py", 10)
    f2 = create_mock_finding("RULE-02", Capability.SECRETS, "app/auth.py", 20)

    # Scan 1: Baseline with 2 findings
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-base-1",
        repository_id=repo_id,
        branch="main",
        findings=[f1, f2],
        risk_score=70.0,
        status="COMPLETED",
        is_compatible=True,
        db=test_db
    )

    db_findings = test_db.query(RepoFindingORM).filter_by(repository_id=repo_id).all()
    assert len(db_findings) == 2
    assert all(f.status == "OPEN" for f in db_findings)

    # Scan 2: Engine crashed, status is FAILED, is_compatible is False, findings is empty
    delta_failed = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-failed-2",
        repository_id=repo_id,
        branch="main",
        findings=[],
        risk_score=0.0,
        status="FAILED",
        is_compatible=False,
        engine_failures=["sast-semgrep: out of memory"],
        db=test_db
    )

    # Verify no findings were resolved by the failed scan
    assert delta_failed["fixed_count"] == 0
    assert delta_failed["persistent_count"] == 2
    db_findings_after = test_db.query(RepoFindingORM).filter_by(repository_id=repo_id).all()
    assert all(f.status == "OPEN" for f in db_findings_after), "Failed scan must NOT resolve open findings"


def test_format_mttr_sub_day():
    """Test 9: MTTR sub-day formatting produces human readable hours and minutes."""
    assert FindingLifecycleService.format_mttr(30) == "< 1m"
    assert FindingLifecycleService.format_mttr(600) == "10m"
    assert FindingLifecycleService.format_mttr(15120) == "4h 12m"
    assert FindingLifecycleService.format_mttr(90000) == "1d 1h"


def test_baseline_scan_labels_and_scan_comparison(test_db):
    """Test 10: Baseline scan displays baseline labels and scan comparison calculates 54.5% finding reduction."""
    repo_id = "test-org/repo-comparison"

    # 11 baseline findings
    baseline_findings = [
        create_mock_finding(f"RULE-{i:02d}", Capability.SAST, f"app/file_{i}.py", i * 5, severity=Severity.HIGH if i < 3 else Severity.MEDIUM)
        for i in range(1, 12)
    ]

    # Baseline scan
    delta1 = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-cmp-1",
        repository_id=repo_id,
        branch="main",
        findings=baseline_findings,
        risk_score=58.0,
        risk_level="HIGH",
        security_gate_verdict="BLOCKED",
        db=test_db
    )

    assert delta1["is_baseline"] is True
    assert delta1["delta_breakdown"] == "11 baseline"
    assert delta1["total_findings"] == 11
    assert len(delta1["blocking_reasons"]) > 0

    # Scan 2: Developer fixes 6 vulnerabilities; 5 persistent remaining
    latest_findings = baseline_findings[:5]  # first 5 remain
    delta2 = FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-cmp-2",
        repository_id=repo_id,
        branch="main",
        findings=latest_findings,
        risk_score=44.5,
        risk_level="MEDIUM",
        security_gate_verdict="BLOCKED",
        db=test_db
    )

    assert delta2["is_baseline"] is False
    assert delta2["fixed_count"] == 6
    assert delta2["persistent_count"] == 5
    assert delta2["total_findings"] == 5
    # Finding reduction: (11 - 5) / 11 = 54.545% -> 54.5%
    assert delta2["finding_reduction_pct"] == 54.5

    # Check Summary and Scan Comparison table
    summary = FindingLifecycleService.get_repository_lifecycle_summary(repo_id, test_db)
    assert summary["total_tracked_findings"] == 11
    assert summary["active_findings"] == 5
    assert summary["resolved_findings"] == 6
    assert summary["finding_reduction_pct"] == 54.5
    assert len(summary["scan_comparison"]) == 2

    base_cmp = summary["scan_comparison"][0]
    assert base_cmp["scan_type"] == "Baseline scan"
    assert base_cmp["active_findings"] == 11
    assert base_cmp["delta_breakdown"] == "11 baseline"

    latest_cmp = summary["scan_comparison"][1]
    assert latest_cmp["scan_type"] == "Latest scan"
    assert latest_cmp["active_findings"] == 5
    assert "6 fixed, 5 persistent" in latest_cmp["delta_breakdown"]

    # Check trends timeline baseline delta label
    trends = FindingLifecycleService.get_repository_trends(repo_id, db=test_db)
    assert len(trends) == 2
    assert trends[0]["is_baseline"] is True
    assert trends[0]["delta_label"] == "11 Baseline"


def test_status_new_filter_in_repository_findings(test_db):
    """Test 11: get_repository_findings supports filtering by status='NEW'."""
    repo_id = "test-org/repo-new-filter"

    f1 = create_mock_finding("RULE-01", Capability.SAST, "app/main.py", 10)
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-nf-1",
        repository_id=repo_id,
        branch="main",
        findings=[f1],
        risk_score=50.0,
        db=test_db
    )

    # Scan 2: f1 persistent, f2 new
    f2 = create_mock_finding("RULE-02", Capability.SECRETS, "app/config.py", 12)
    FindingLifecycleService.evaluate_and_persist_scan_delta(
        scan_id="scan-nf-2",
        repository_id=repo_id,
        branch="main",
        findings=[f1, f2],
        risk_score=60.0,
        db=test_db
    )

    # Filter for status='NEW' should only return f2
    new_findings = FindingLifecycleService.get_repository_findings(
        repository_id=repo_id,
        status="NEW",
        db=test_db
    )
    assert len(new_findings) == 1
    assert new_findings[0]["rule_id"] == "RULE-02"
    assert new_findings[0]["first_seen_scan_id"] == "scan-nf-2"

