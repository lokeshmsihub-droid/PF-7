"""
Unit & Integration Tests for Native DAST & API Security Engine.
Tests all dynamic endpoint validation scenarios:
- API Route Discovery (FastAPI, Express, Next.js)
- OpenAPI Specification Reconciliation & Shadow API Detection
- OWASP API1:2023 - Broken Object Level Authorization (BOLA / IDOR)
- OWASP API2:2023 - Broken Authentication & Unprotected Routes
- OWASP API3:2023 - Mass Assignment & Privileged Field Tampering
- OWASP API7:2023 - Server-Side Request Forgery (SSRF) Probes
- OWASP API8:2023 - Runtime SQL Injection Probing
- CORS Misconfigurations & Defensive Security Headers
- SafetyGuard Policy Enforcement (Budget, Allowed Hosts, Authorization)
- End-to-End Dynamic Scan Execution & Canonical Finding Normalization
"""
import pytest
from pathlib import Path
from starlette.testclient import TestClient

from engines.dast.engine import NativeDASTEngine
from engines.dast.models import (
    ApiEndpoint,
    AuthRequirement,
    HttpMethod,
    RuntimeValidationState,
    TargetConfig,
)
from engines.dast.discovery.source_route_finder import SourceRouteFinder
from engines.dast.discovery.openapi_importer import OpenAPIImporter
from engines.dast.auth.auth_tester import AuthTester
from engines.dast.authz.bola_tester import BolaTester
from engines.dast.core.probe_generator import ProbeGenerator
from engines.dast.core.response_analyzer import ResponseAnalyzer
from engines.dast.safety.safety_guard import SafetyGuard, SafetyViolation
from engines.dast.fixtures.test_app import app as test_api_app
from app.models.canonical_finding import Capability, Severity


@pytest.fixture
def fixtures_dir():
    return str(Path(__file__).parent.parent / "engines" / "dast" / "fixtures")


@pytest.fixture
def target_config():
    return TargetConfig(
        base_url="http://testserver",
        is_authorized=True,
        allowed_hosts=["testserver", "127.0.0.1", "localhost"],
        request_budget_max=100
    )


@pytest.fixture
def test_client():
    return TestClient(test_api_app, base_url="http://testserver")


@pytest.fixture
def dast_engine(target_config, test_client):
    engine = NativeDASTEngine(target_config=target_config)
    engine.set_client(test_client)
    return engine


# ==============================================================================
# 1. Engine Core & Metadata
# ==============================================================================
def test_dast_engine_metadata(dast_engine):
    """Verify DAST engine identification and baseline capability."""
    assert dast_engine.engine_name == "NativeDASTEngine"
    assert dast_engine.capability == "DAST"
    assert dast_engine.health_check() is True


def test_dast_engine_detect_applicability(dast_engine):
    """Verify applicability heuristics on repository frameworks and web profiles."""
    assert dast_engine.detect_applicability({"frameworks": ["fastapi"]}) is True
    assert dast_engine.detect_applicability({"frameworks": ["express"]}) is True
    assert dast_engine.detect_applicability({"frameworks": ["nextjs"]}) is True
    assert dast_engine.detect_applicability({"has_openapi": True}) is True
    assert dast_engine.detect_applicability({"target_url": "https://api.example.com"}) is True
    assert dast_engine.detect_applicability({"frameworks": ["none"], "languages": ["c"]}) is False


# ==============================================================================
# 2. Static Route Discovery & Inventory (SourceRouteFinder)
# ==============================================================================
def test_source_route_finder_discovers_routes(fixtures_dir):
    """Verify static route discovery from FastAPI source files."""
    finder = SourceRouteFinder(Path(fixtures_dir))
    routes = finder.discover_all_routes()

    assert len(routes) > 0
    route_paths = [r.path for r in routes]

    # Verify key test routes were discovered
    assert any("/api/public" in p for p in route_paths)
    assert any("/api/protected" in p for p in route_paths)
    assert any("/api/documents" in p for p in route_paths)
    assert any("/api/search" in p for p in route_paths)
    assert any("/api/webhook" in p for p in route_paths)

    # Verify auth requirement detection
    protected_route = next((r for r in routes if "/api/protected" in r.path), None)
    assert protected_route is not None
    assert protected_route.method == HttpMethod.GET


# ==============================================================================
# 3. OpenAPI Reconciliation & Shadow API Detection
# ==============================================================================
def test_openapi_reconciliation_detects_shadow_and_documented_apis():
    """Verify reconciliation of code routes against OpenAPI specs identifies Shadow APIs."""
    importer = OpenAPIImporter()

    # Route in code and in spec -> Documented
    code_route_1 = ApiEndpoint(path="/api/users", method=HttpMethod.GET, is_documented=False)
    # Route in code but missing from spec -> Shadow API
    code_route_2 = ApiEndpoint(path="/api/internal/debug", method=HttpMethod.GET, is_documented=False)

    spec_route_1 = ApiEndpoint(path="/api/users", method=HttpMethod.GET, is_documented=True)

    inventory = importer.reconcile([code_route_1, code_route_2], [spec_route_1])

    assert inventory.total_routes == 2
    documented_count = sum(1 for e in inventory.endpoints if e.is_documented)
    assert documented_count == 1
    assert len(inventory.undocumented_endpoints) == 1

    shadow_ep = next((e for e in inventory.endpoints if e.path == "/api/internal/debug"), None)
    assert shadow_ep is not None
    assert shadow_ep.is_documented is False


# ==============================================================================
# 4. OWASP API1:2023 - Broken Object Level Authorization (BOLA / IDOR)
# ==============================================================================
def test_bola_vulnerable_endpoint_cross_user_leak_confirmed(target_config, test_client):
    """
    BOLA Scenario A (Vulnerable):
    User A accesses User B's resource ('/api/documents/102') without ownership checks.
    Leaks User B's secret canary data -> CONFIRMED.
    """
    safety = SafetyGuard(target_config)
    tester = BolaTester(test_client, safety, target_config.base_url)

    evidences = tester.test_bola(
        endpoint_template="/api/documents/{doc_id}",
        user_a_token="user_a_token",
        user_a_resource_id="101",
        user_b_token="user_b_token",
        user_b_resource_id="102",
        user_b_canary_field="SECRET_DOCUMENT_USER_B"
    )

    assert len(evidences) == 2
    # Baseline own resource check (User A -> 101)
    assert evidences[0].response_status == 200
    assert evidences[0].validation_state == RuntimeValidationState.RUNTIME_VALIDATED

    # Cross-user resource probe (User A -> 102) -> CONFIRMED BOLA
    cross_ev = evidences[1]
    assert cross_ev.response_status == 200
    assert cross_ev.validation_state == RuntimeValidationState.CONFIRMED
    assert "critical bola / idor vulnerability confirmed" in cross_ev.observed_behavior.lower()


def test_bola_secure_endpoint_tenant_isolation_enforced(target_config, test_client):
    """
    BOLA Scenario B (Secure):
    User A attempts to access User B's resource on '/api/secure-documents/102'.
    Ownership validation returns 403 Forbidden -> NOT_CONFIRMED (Safe).
    """
    safety = SafetyGuard(target_config)
    tester = BolaTester(test_client, safety, target_config.base_url)

    evidences = tester.test_bola(
        endpoint_template="/api/secure-documents/{doc_id}",
        user_a_token="user_a_token",
        user_a_resource_id="101",
        user_b_token="user_b_token",
        user_b_resource_id="102",
        user_b_canary_field="SECRET_DOCUMENT_USER_B"
    )

    cross_ev = evidences[1]
    assert cross_ev.response_status == 403
    assert cross_ev.validation_state == RuntimeValidationState.NOT_CONFIRMED
    assert "object access control enforced" in cross_ev.observed_behavior.lower()


# ==============================================================================
# 5. OWASP API2:2023 - Broken Authentication & Unprotected Endpoints
# ==============================================================================
def test_auth_flawed_protected_endpoint_bypass_confirmed(target_config, test_client):
    """
    Auth Scenario A (Vulnerable):
    Endpoint marked as protected route receives anonymous request and returns 200 OK.
    -> CONFIRMED Authentication Bypass.
    """
    safety = SafetyGuard(target_config)
    tester = AuthTester(test_client, safety, target_config.base_url)

    endpoint = ApiEndpoint(
        path="/api/flawed-protected",
        method=HttpMethod.GET,
        auth_requirement=AuthRequirement.REQUIRED_JWT
    )

    evidences = tester.test_endpoint_auth(endpoint, valid_token="valid_token")
    anon_ev = next(e for e in evidences if e.test_case_id == "RT-AUTH-001")

    assert anon_ev.response_status == 200
    assert anon_ev.validation_state == RuntimeValidationState.CONFIRMED
    assert "authentication bypass" in anon_ev.observed_behavior.lower()


def test_auth_properly_protected_endpoint_enforces_401(target_config, test_client):
    """
    Auth Scenario B (Secure):
    Protected route properly rejects anonymous request with 401 Unauthorized.
    """
    safety = SafetyGuard(target_config)
    tester = AuthTester(test_client, safety, target_config.base_url)

    endpoint = ApiEndpoint(
        path="/api/protected",
        method=HttpMethod.GET,
        auth_requirement=AuthRequirement.REQUIRED_JWT
    )

    evidences = tester.test_endpoint_auth(endpoint, valid_token="valid_token")
    anon_ev = next(e for e in evidences if e.test_case_id == "RT-AUTH-001")

    assert anon_ev.response_status == 401
    assert "properly enforced authentication" in anon_ev.observed_behavior.lower()


def test_auth_public_endpoint_accessible_anonymously(target_config, test_client):
    """
    Auth Scenario C (Normal Public):
    Public endpoint with AuthRequirement.NONE returning 200 is normal (not an issue).
    """
    safety = SafetyGuard(target_config)
    tester = AuthTester(test_client, safety, target_config.base_url)

    endpoint = ApiEndpoint(
        path="/api/public",
        method=HttpMethod.GET,
        auth_requirement=AuthRequirement.NONE
    )

    evidences = tester.test_endpoint_auth(endpoint)
    anon_ev = next(e for e in evidences if e.test_case_id == "RT-AUTH-001")

    assert anon_ev.response_status == 200
    assert anon_ev.validation_state == RuntimeValidationState.RUNTIME_VALIDATED


# ==============================================================================
# 6. OWASP API3:2023 - Mass Assignment & Privileged Field Tampering
# ==============================================================================
def test_mass_assignment_vulnerable_endpoint_confirmed(test_client):
    """
    Mass Assignment Scenario A (Vulnerable):
    Client submits privileged fields ('is_admin': True, 'role': 'superuser') to user update.
    Vulnerable endpoint directly updates record and reflects escalated privileges -> CONFIRMED.
    """
    payload = {"is_admin": True, "role": "superuser"}
    resp = test_client.patch(
        "/api/users/1",
        json=payload,
        headers={"Authorization": "Bearer valid_token"}
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data.get("is_admin") is True
    assert data.get("role") == "superuser"


def test_mass_assignment_secure_endpoint_rejects_privileged_fields(test_client):
    """
    Mass Assignment Scenario B (Secure):
    Strict DTO whitelist on '/api/secure-users/1' rejects privileged fields with HTTP 422.
    """
    payload = {"is_admin": True, "role": "superuser"}
    resp = test_client.patch(
        "/api/secure-users/1",
        json=payload,
        headers={"Authorization": "Bearer valid_token"}
    )

    assert resp.status_code == 422
    assert "invalid fields" in resp.text.lower()


# ==============================================================================
# 7. OWASP API8:2023 - Runtime SQL Injection Probing on Endpoints
# ==============================================================================
def test_sqli_probe_vulnerable_search_endpoint_confirmed(test_client):
    """
    SQLi Runtime Scenario A (Vulnerable):
    Injecting syntax probe into '/api/search' exposes SQLite syntax error in response body.
    -> CONFIRMED by ResponseAnalyzer.
    """
    probes = ProbeGenerator.get_sqli_probes()
    first_probe = probes[0]

    resp = test_client.get("/api/search", params={first_probe.target_param: first_probe.payload_value})
    assert resp.status_code == 500

    state, obs = ResponseAnalyzer.analyze_sqli_response(
        resp.status_code,
        resp.text,
        first_probe.expected_error_signatures
    )

    assert state == RuntimeValidationState.CONFIRMED
    assert "sql injection runtime confirmed" in obs.lower()


def test_sqli_probe_secure_parameterized_search_safe(test_client):
    """
    SQLi Runtime Scenario B (Secure):
    Parameterized endpoint '/api/secure-search' safely handles injection probe without syntax errors.
    """
    probes = ProbeGenerator.get_sqli_probes()
    first_probe = probes[0]

    resp = test_client.get("/api/secure-search", params={first_probe.target_param: first_probe.payload_value})
    assert resp.status_code == 200

    state, obs = ResponseAnalyzer.analyze_sqli_response(
        resp.status_code,
        resp.text,
        first_probe.expected_error_signatures
    )

    assert state == RuntimeValidationState.NOT_CONFIRMED


# ==============================================================================
# 8. OWASP API7:2023 - Server-Side Request Forgery (SSRF) Webhook Probes
# ==============================================================================
def test_ssrf_probe_vulnerable_webhook_confirmed(test_client):
    """
    SSRF Scenario A (Vulnerable):
    Calling '/api/webhook' with loopback destination triggers internal canary response.
    -> CONFIRMED.
    """
    resp = test_client.post(
        "/api/webhook",
        json={"url": "http://127.0.0.1:8000/internal"},
        headers={"Authorization": "Bearer valid_token"}
    )

    assert resp.status_code == 200
    assert "CANARY_TOKEN_RECEIVED" in resp.text


def test_ssrf_probe_secure_webhook_blocks_private_ip(test_client):
    """
    SSRF Scenario B (Secure):
    Protected webhook blocks private/loopback network targets with HTTP 400.
    """
    resp = test_client.post(
        "/api/secure-webhook",
        json={"url": "http://127.0.0.1:8000/internal"},
        headers={"Authorization": "Bearer valid_token"}
    )

    assert resp.status_code == 400
    assert "private network destinations blocked" in resp.text.lower()


# ==============================================================================
# 9. CORS & Security Headers Verification
# ==============================================================================
def test_cors_options_response_analysis(test_client):
    """
    CORS Scenario:
    Preflight OPTIONS request to '/api/status' returns wildcard/reflected origin
    simultaneously with Access-Control-Allow-Credentials: true.
    -> CONFIRMED Permissive CORS flaw.
    """
    cors_probes = ProbeGenerator.get_cors_probes()
    resp = test_client.options("/api/status", headers=cors_probes)

    assert resp.status_code == 204
    state, obs = ResponseAnalyzer.analyze_cors_response(dict(resp.headers))

    assert state == RuntimeValidationState.CONFIRMED
    assert "cors misconfiguration confirmed" in obs.lower()


def test_security_headers_detection(test_client):
    """
    Defensive Headers Scenario:
    Detects missing CSP, X-Frame-Options, HSTS, and leaky Server header banner.
    """
    resp = test_client.options("/api/status")
    issues = ResponseAnalyzer.analyze_security_headers(dict(resp.headers))

    assert len(issues) > 0
    issue_descriptions = [i["description"] for i in issues]

    # Verify server header leakage identified
    assert any("Server leaks technology banner" in d for d in issue_descriptions)
    # Verify missing security headers identified
    assert any("Defensive header" in d for d in issue_descriptions)


# ==============================================================================
# 10. SafetyGuard Policy Enforcement
# ==============================================================================
def test_safety_guard_blocks_unauthorized_host():
    """SafetyGuard blocks requests directed outside allowed_hosts whitelist."""
    config = TargetConfig(
        base_url="http://unauthorized-domain.com",
        is_authorized=True,
        allowed_hosts=["localhost", "127.0.0.1"]
    )
    with pytest.raises(SafetyViolation) as exc_info:
        SafetyGuard(config)
    assert "not in allowed hosts list" in str(exc_info.value).lower()


def test_safety_guard_blocks_unauthorized_scan():
    """SafetyGuard enforces is_authorized assertion flag."""
    config = TargetConfig(
        base_url="http://localhost:8000",
        is_authorized=False,
        allowed_hosts=["localhost"]
    )
    with pytest.raises(SafetyViolation) as exc_info:
        SafetyGuard(config)
    assert "not authorized for dynamic testing" in str(exc_info.value).lower()


def test_safety_guard_enforces_max_request_budget():
    """SafetyGuard enforces maximum request budget ceiling to prevent resource exhaustion."""
    config = TargetConfig(
        base_url="http://localhost:8000",
        is_authorized=True,
        allowed_hosts=["localhost"],
        request_budget_max=2
    )
    guard = SafetyGuard(config)

    # 1st request authorized
    guard.authorize_request("GET", "http://localhost:8000/api/1")
    # 2nd request authorized
    guard.authorize_request("GET", "http://localhost:8000/api/2")

    # 3rd request breaches budget
    with pytest.raises(SafetyViolation) as exc_info:
        guard.authorize_request("GET", "http://localhost:8000/api/3")
    assert "maximum request budget (2) exceeded" in str(exc_info.value).lower()


# ==============================================================================
# 11. End-to-End Orchestrated Scan & Canonical Finding Normalization
# ==============================================================================
def test_dast_full_lifecycle_and_canonical_findings(dast_engine, fixtures_dir):
    """
    End-to-End DAST Pipeline:
    1. Prepare: discovers endpoints from source code and OpenAPI spec
    2. Analyze: executes dynamic batteries (Auth, BOLA, SQLi, SSRF, Mass Assignment, CORS)
    3. Normalize: converts confirmed runtime evidences into CanonicalFinding records with CWE & Severity
    """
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

    # 3. Normalize into Canonical Findings
    findings = dast_engine.normalize(raw_result)
    assert len(findings) > 0

    # Verify key vulnerabilities normalized into canonical findings
    assert any("862" in "".join(f.cwe) or "BOLA" in f.title for f in findings)
    assert any("89" in "".join(f.cwe) or "SQL" in f.title for f in findings)
    assert any("918" in "".join(f.cwe) or "SSRF" in f.title for f in findings)
    assert any("942" in "".join(f.cwe) or "CORS" in f.title for f in findings)
    assert any("915" in "".join(f.cwe) or "Mass" in f.title for f in findings)

    # All DAST canonical findings must have runtime evidence
    for f in findings:
        assert f.capability == Capability.DAST
        assert f.confidence.value == "HIGH"
        assert "runtime_evidence" in f.evidence.extra_metadata
        assert f.category == "Runtime API Security"
