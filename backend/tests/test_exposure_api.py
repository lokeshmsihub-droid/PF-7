"""
Enterprise API Route Tests for Phase 7 Exposure Management.
Tests all endpoints exposed by FastAPI router:
- Assets API (/api/v1/exposure/assets)
- Asset Detail API (/api/v1/exposure/assets/{id})
- Exposures API (/api/v1/exposure/exposures)
- Security Graph API (/api/v1/exposure/graph)
- Attack Paths API (/api/v1/exposure/attack-paths)
- Continuous Event Verification Webhook (/api/v1/exposure/verify-event)
- Remediation & Retesting API (/api/v1/exposure/remediate/{id})
- Compliance Audit Report API (/api/v1/exposure/compliance/report)
"""
import pytest
from starlette.testclient import TestClient
from app.main import app


@pytest.fixture
def client():
    return TestClient(app, base_url="http://testserver")


def test_api_list_assets(client):
    res = client.get("/api/v1/exposure/assets")
    assert res.status_code == 200
    data = res.json()
    assert data["total_count"] > 0
    assert len(data["assets"]) > 0

    # Filter by asset_type
    res_api = client.get("/api/v1/exposure/assets?asset_type=API")
    assert res_api.status_code == 200
    assert all(a["asset_type"] == "API" for a in res_api.json()["assets"])


def test_api_get_asset_detail(client):
    res = client.get("/api/v1/exposure/assets/AST-API-GATEWAY")
    assert res.status_code == 200
    data = res.json()
    assert data["asset"]["asset_id"] == "AST-API-GATEWAY"
    assert "blast_radius_asset_ids" in data
    assert data["blast_radius_count"] >= 1


def test_api_list_exposures(client):
    res = client.get("/api/v1/exposure/exposures")
    assert res.status_code == 200
    data = res.json()
    assert data["total_exposures"] > 0
    exposures = data["exposures"]
    assert any("SQL" in e["title"] for e in exposures)


def test_api_get_security_graph(client):
    res = client.get("/api/v1/exposure/graph")
    assert res.status_code == 200
    data = res.json()
    assert data["total_nodes"] > 0
    assert data["total_edges"] > 0
    assert "flowchart TD" in data["mermaid"]


def test_api_get_attack_paths(client):
    res = client.get("/api/v1/exposure/attack-paths")
    assert res.status_code == 200
    data = res.json()
    assert data["total_paths"] >= 1
    assert any("AST-DB-CUSTOMER-CORE" in p["target_crown_jewel"] for p in data["attack_paths"])


def test_api_continuous_verification_webhook(client):
    payload = {
        "event_id": "EVT-TEST-WEBHOOK-001",
        "event_type": "COMMIT",
        "files_changed": ["backend/api/auth.py"],
        "diff": "-Depends(verify_token)",
        "commit_sha": "git-commit-abc1234"
    }
    res = client.post("/api/v1/exposure/verify-event", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["drift_detected"] is True
    assert any(d["drift_type"] == "AUTH_REMOVED" for d in data["drift_events"])
    assert "SAST" in data["required_engine_runs"]


def test_api_remediation_orchestration(client):
    # Get active exposure ID
    res_exp = client.get("/api/v1/exposure/exposures")
    exp_id = res_exp.json()["exposures"][0]["exposure_id"]

    remediation_payload = {
        "jira_project_key": "SEC",
        "commit_sha": "fix-commit-sha-999",
        "pr_url": "https://github.com/enterprise/pf-7/pull/42",
        "simulate_retest_success": True
    }
    res = client.post(f"/api/v1/exposure/remediate/{exp_id}", json=remediation_payload)
    assert res.status_code == 200
    data = res.json()
    assert data["state"] == "RESOLVED"
    assert data["remediation_ticket"].startswith("SEC-")
    assert data["closed"] is True
    assert data["closed_at"] is not None


def test_api_compliance_report(client):
    res = client.get("/api/v1/exposure/compliance/report")
    assert res.status_code == 200
    data = res.json()
    assert data["total_controls"] > 0
    assert "SOC2" in data["frameworks_evaluated"]
    assert "EU_AI_ACT" in data["frameworks_evaluated"]
    assert len(data["control_evidence"]) > 0
