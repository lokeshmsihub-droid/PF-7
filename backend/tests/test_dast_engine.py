"""
Unit & Integration Tests for Native DAST & API Security Engine (Phase 4).
"""
import pytest
from pathlib import Path
from starlette.testclient import TestClient

from engines.dast.engine import NativeDASTEngine
from engines.dast.models import TargetConfig, RuntimeValidationState
from engines.dast.fixtures.test_app import app as test_api_app


@pytest.fixture
def dast_engine():
    config = TargetConfig(
        base_url="http://testserver",
        is_authorized=True,
        allowed_hosts=["testserver", "127.0.0.1", "localhost"],
        request_budget_max=100
    )
    engine = NativeDASTEngine(target_config=config)
    client = TestClient(test_api_app, base_url="http://testserver")
    engine.set_client(client)
    return engine


def test_dast_engine_metadata(dast_engine):
    assert dast_engine.engine_name == "NativeDASTEngine"
    assert dast_engine.capability == "DAST"
    assert dast_engine.health_check() is True


def test_dast_engine_detect_applicability(dast_engine):
    assert dast_engine.detect_applicability({"frameworks": ["fastapi"]}) is True
    assert dast_engine.detect_applicability({"frameworks": ["express"]}) is True
    assert dast_engine.detect_applicability({"has_openapi": True}) is True
    assert dast_engine.detect_applicability({"frameworks": ["none"], "languages": ["c"]}) is False


def test_dast_engine_full_lifecycle(dast_engine):
    fixtures_dir = str(Path(__file__).parent.parent / "engines" / "dast" / "fixtures")
    scan_plan = {
        "auth": {
            "valid_token": "valid_token",
            "user_a_token": "user_a_token",
            "user_b_token": "user_b_token"
        }
    }

    # 1. Prepare
    dast_engine.prepare(fixtures_dir, scan_plan)
    assert dast_engine.inventory.total_routes > 0

    # 2. Analyze
    raw_result = dast_engine.analyze(fixtures_dir, scan_plan)
    assert raw_result.status == "SUCCESS"
    assert len(raw_result.raw_findings) > 0

    # 3. Normalize
    canonical_findings = dast_engine.normalize(raw_result)
    assert len(canonical_findings) > 0
    for f in canonical_findings:
        assert f.capability.value == "DAST"
        assert f.confidence.value == "HIGH"
        assert "runtime_evidence" in f.evidence.extra_metadata
