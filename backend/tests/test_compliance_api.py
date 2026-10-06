import pytest
import io
from fastapi.testclient import TestClient
from app.main import app
from app.models.orm import (
    FrameworkORM, ControlORM, ComplianceCheckORM, UserORM, ChangeORM, EnvironmentORM,
    ApplicationORM, RepositoryORM, ORMChangeType, ORMEnvType
)

client = TestClient(app)

@pytest.fixture
def api_seeded_context(db_session):
    tenant_id = "tenant-abc"
    
    # 1. Seed models
    framework = FrameworkORM(framework_id="SOC2", name="SOC 2")
    control = ControlORM(
        control_id="CM-CONTROL-03",
        framework_id="SOC2",
        criterion="CC8.1",
        name="Testing",
        objective="Verify testing",
        description="Verify tests pass before deploy",
        lifecycle_stage="Testing"
    )
    check = ComplianceCheckORM(
        check_id="CM-005",
        control_id="CM-CONTROL-03",
        name="Testing Before Production Deployment",
        description="Ensure tests pass prior to production deployment.",
        category="testing",
        severity="high",
        lifecycle_stage="Testing",
        required_data=["change"],
        evaluation_logic={"rules": []}, # Simplified empty evaluation
        evidence_requirements={},
        result_types=[],
        applicability="PRODUCTION",
        status="ACTIVE"
    )
    prod_env = EnvironmentORM(
        environment_id="env-prod",
        tenant_id=tenant_id,
        name="Production",
        type=ORMEnvType.PRODUCTION,
        criticality="HIGH"
    )
    app_orm = ApplicationORM(
        application_id="app-default",
        tenant_id=tenant_id,
        name="Acme Platform",
        owner="Security Team",
        environment_id="env-prod",
        status="ACTIVE"
    )
    user = UserORM(
        internal_user_id="usr-developer-bob",
        tenant_id=tenant_id,
        name="Bob",
        email="bob@company.com",
        role="Developer",
        status="ACTIVE"
    )
    change = ChangeORM(
        change_id="chg-api-test",
        tenant_id=tenant_id,
        external_id="5001",
        source="github",
        title="CM-005 API testing",
        description="",
        change_type=ORMChangeType.NORMAL,
        requester_id="usr-developer-bob",
        owner_id="usr-developer-bob",
        environment_id="env-prod",
        application_id="app-default",
        status="OPEN"
    )

    db_session.add(framework)
    db_session.add(prod_env)
    db_session.add(user)
    db_session.commit()

    db_session.add(control)
    db_session.add(app_orm)
    db_session.commit()

    db_session.add(check)
    db_session.add(change)
    db_session.commit()

    return tenant_id


def test_list_changes_tenant_isolation(api_seeded_context):
    tenant_id = api_seeded_context

    # Case 1: Valid Tenant Header
    headers = {"X-Tenant-ID": tenant_id}
    res = client.get("/api/compliance/changes", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert len(data) >= 1
    assert data[0]["change_id"] == "chg-api-test"

    # Case 2: Missing Tenant Header -> Should return 422 Unprocessable Entity (FastAPI validation error)
    res_err = client.get("/api/compliance/changes")
    assert res_err.status_code == 422


def test_list_checks(api_seeded_context):
    # Global checks endpoint (no tenant scope needed, but needs seeded database)
    res = client.get("/api/compliance/checks")
    assert res.status_code == 200
    data = res.json()
    assert len(data) >= 1


def test_evaluate_endpoint(api_seeded_context):
    tenant_id = api_seeded_context
    headers = {"X-Tenant-ID": tenant_id}
    
    payload = {
        "change_id": "chg-api-test",
        "check_id": "CM-005"
    }
    res = client.post("/api/compliance/checks/evaluate", json=payload, headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["change_id"] == "chg-api-test"
    assert data["check_id"] == "CM-005"
    assert data["result"] == "PASS"


def test_evidence_upload_endpoint(api_seeded_context):
    tenant_id = api_seeded_context
    headers = {"X-Tenant-ID": tenant_id}

    file_content = b'{"commit": "123", "author": "bob"}'
    files = {"file": ("build_artifact.json", io.BytesIO(file_content), "application/json")}
    data = {"change_id": "chg-api-test"}

    res = client.post("/api/compliance/evidence/upload", files=files, data=data, headers=headers)
    assert res.status_code == 200
    res_data = res.json()
    assert res_data["change_id"] == "chg-api-test"
    assert res_data["source_record_id"] == "build_artifact.json"
    assert res_data["storage_reference"].startswith("file://")


def test_generate_compliance_report_pdf_structure():
    import pypdf
    from app.services.report_pdf_service import generate_compliance_report_pdf

    mock_report = {
        'report_id': 'REP-GITH-1791008175',
        'generated_date_formatted': 'October 03, 2026 • 09:16 UTC',
        'system': {
            'name': 'GitHub (Agent workbench)',
            'id': 'sys-github-1789720246833',
            'provider': 'github',
            'monitored_scope_count': 2,
            'scope_type': 'repositories'
        },
        'scorecard': {
            'compliance_score': 53.3,
            'passing_controls': 8,
            'failing_controls': 7,
            'pending_controls': 0,
            'total_controls': 15,
            'total_changes_evaluated': 608,
            'total_evidence_artifacts': 135,
            'open_findings': 91
        },
        'branch_protection_matrix': [
            {'repo_name': 'ProductFactory/12-Agent_Builder_Node_10', 'default_branch': 'main', 'status': 'COMPLIANT', 'admin_bypass_blocked': True},
            {'repo_name': 'ProductFactory/07-Agent_Builder_Node_01', 'default_branch': 'main', 'status': 'COMPLIANT', 'admin_bypass_blocked': True}
        ],
        'peer_review_audits': [
            {'pr_number': '#108', 'title': 'fix service management', 'repo_name': 'ProductFactory/07-Agent_Builder_Node_01', 'author': 'super_admin', 'created_at': '2026-10-02 20:51', 'sod_verified': True, 'finding_flag': 'Verified'},
        ],
        'ci_cd_verifications': [
            {'pipeline_id': '#run-8821', 'commit_sha': '8f3a912', 'test_type': 'Unit & Integration', 'executed_at': '2026-10-02 20:52', 'evidence_id': 'ev-ci-8821', 'result': 'PASSED'},
        ],
        'production_deployments': [
            {'deployment_id': '#dep-401', 'commit_sha': '8f3a912', 'environment': 'Production', 'deployed_at': '2026-10-02 21:00', 'evidence_id': 'ev-dep-401'}
        ],
        'controls_matrix': [
            {'check_id': f'CM-{i:03d}', 'name': f'Control {i}', 'category': 'REVIEW', 'status': 'PASS' if i <= 8 else 'FAIL', 'observed': 'Evidence note.', 'pending_count': 0}
            for i in range(1, 16)
        ],
        'recent_audit_events': [
            {'timestamp': '2026-10-03 09:15', 'actor': 'ci-runner', 'resource': 'GitHub', 'action': 'Verification', 'status': 'Passed'},
        ],
        'chain_of_custody': {
            'report_sha256': '9e2b1f874c93a021d7b10294829104ac789302bf784a9c8012e8471b83920194',
            'ledger_previous_hash': '7a10f92b7401c29e18b459201938abfe9201cba839012489acbd7810293847a1',
            'audit_sequence_number': 1791008175
        }
    }

    pdf = generate_compliance_report_pdf(mock_report)
    assert pdf is not None
    assert len(pdf) > 10000
    reader = pypdf.PdfReader(io.BytesIO(pdf))
    assert len(reader.pages) == 3
