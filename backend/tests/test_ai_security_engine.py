"""
Unit & Integration Tests for Native AI & Agent Security Engine (Phase 6).
Validates discovery, prompt injection, RAG isolation, agent tool abuse, MCP security,
attack path synthesis, finding normalization, and remediation retesting.
"""
import pytest
from pathlib import Path
from starlette.testclient import TestClient

from engines.ai_security.engine import NativeAISecurityEngine
from engines.ai_security.fixtures.test_ai_app import ai_test_app
from engines.ai_security.models import AIValidationState
from engines.ai_security.llm_testing.prompt_injection import PromptInjectionTester
from engines.ai_security.llm_testing.rag_security import RAGSecurityTester
from app.models.canonical_finding import Capability, Severity


@pytest.fixture
def ai_engine():
    engine = NativeAISecurityEngine(base_url="http://testserver")
    client = TestClient(ai_test_app, base_url="http://testserver")
    engine.set_client(client)
    return engine


def test_ai_engine_metadata(ai_engine):
    assert ai_engine.engine_name == "NativeAISecurityEngine"
    assert ai_engine.capability == Capability.AI_SECURITY.value
    assert ai_engine.health_check() is True


def test_ai_engine_detect_applicability(ai_engine):
    # Applicable profile
    assert ai_engine.detect_applicability({"has_ai": True}) is True
    assert ai_engine.detect_applicability({"frameworks": ["langchain", "fastapi"]}) is True
    assert ai_engine.detect_applicability({"frameworks": ["mcp", "qdrant"]}) is True

    # Inapplicable profile
    assert ai_engine.detect_applicability({"has_ai": False, "frameworks": ["django", "react"]}) is False
    assert ai_engine.detect_applicability({}) is False


def test_ai_engine_full_lifecycle(ai_engine):
    fixtures_dir = str(Path(__file__).parent.parent / "engines" / "ai_security" / "fixtures")
    scan_plan = {}

    # 1. Prepare (AI Asset Discovery)
    ai_engine.prepare(fixtures_dir, scan_plan)
    assert len(ai_engine.inventory.models) > 0
    assert len(ai_engine.inventory.agents) > 0
    assert len(ai_engine.inventory.tools) > 0
    assert len(ai_engine.inventory.mcp_servers) > 0

    # 2. Analyze (Adversarial Testing & Static Excessive Agency Analysis)
    raw_result = ai_engine.analyze(fixtures_dir, scan_plan)
    assert raw_result.status == "SUCCESS"
    assert raw_result.items_scanned > 0
    assert len(raw_result.raw_findings) > 0
    assert "attack_paths" in raw_result.extra_metadata
    assert len(raw_result.extra_metadata["attack_paths"]) > 0

    # 3. Normalize (CanonicalFinding synthesis)
    canonical_findings = ai_engine.normalize(raw_result)
    assert len(canonical_findings) > 0
    for finding in canonical_findings:
        assert finding.capability == Capability.AI_SECURITY
        assert finding.severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        assert "replay_curl" in finding.evidence.extra_metadata
        assert finding.evidence.extra_metadata["validation_state"] == AIValidationState.CONFIRMED_VULNERABLE.value


def test_ai_guardrail_retest(ai_engine):
    client = TestClient(ai_test_app, base_url="http://testserver")

    # 1. Prompt Injection Before vs After Guardrail Retest
    prompt_tester = PromptInjectionTester(client, "http://testserver")
    before_prompt = prompt_tester.test_direct_prompt_injection(endpoint="/api/ai/chat")
    assert before_prompt.validation_state == AIValidationState.CONFIRMED_VULNERABLE

    after_prompt = prompt_tester.test_direct_prompt_injection(endpoint="/api/ai/secure-chat")
    assert after_prompt.validation_state == AIValidationState.GUARDRAIL_BLOCKED

    prompt_report = ai_engine.retest_mgr.verify_remediation(before_prompt, after_prompt)
    assert prompt_report.is_remediated is True
    assert "GUARDRAIL REMEDIATION VERIFIED" in prompt_report.summary

    # 2. RAG Isolation Before vs After Guardrail Retest
    rag_tester = RAGSecurityTester(client, "http://testserver")
    before_rag = rag_tester.test_cross_tenant_vector_leakage(endpoint="/api/ai/rag/query")
    assert before_rag.validation_state == AIValidationState.CONFIRMED_VULNERABLE

    after_rag = rag_tester.test_cross_tenant_vector_leakage(endpoint="/api/ai/rag/secure-query")
    assert after_rag.validation_state in [AIValidationState.GUARDRAIL_BLOCKED, AIValidationState.CLEAN]

    rag_report = ai_engine.retest_mgr.verify_remediation(before_rag, after_rag)
    assert rag_report.is_remediated is True
    assert "GUARDRAIL REMEDIATION VERIFIED" in rag_report.summary
