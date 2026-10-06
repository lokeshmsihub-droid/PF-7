#!/usr/bin/env python3
"""
Phase 4 API Security + DAST / Runtime Validation Engine Benchmark Runner.
Executes end-to-end acceptance tests across:
1. API Discovery & OpenAPI Spec Reconciliation (Shadow & Orphaned API detection)
2. Runtime Authentication & Session Testing (Unauthenticated, Invalid token, Valid token, Bypass detection)
3. Authorization & BOLA / IDOR Runtime Testing (Cross-identity data leakage validation)
4. Dynamic Injection & Abuse Testing (Safe SQLi, SSRF, Mass Assignment, CORS, Defensive Headers)
5. Safety Guard Enforcement (Target authorization, budget, non-destructive payload assertions)
6. SAST + DAST Finding Correlation (Confidence promotion & dual static+runtime evidence)
7. Retest & Remediation Verification (Closing the remediation loop)
"""
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure backend root is in sys.path
BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from starlette.testclient import TestClient

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.dast.engine import NativeDASTEngine
from engines.dast.models import (
    ApiEndpoint,
    AuthRequirement,
    HttpMethod,
    RuntimeEvidence,
    RuntimeValidationState,
    TargetConfig,
)
from engines.dast.discovery.source_route_finder import SourceRouteFinder
from engines.dast.discovery.openapi_importer import OpenAPIImporter
from engines.dast.auth.auth_tester import AuthTester
from engines.dast.authz.bola_tester import BolaTester
from engines.dast.safety.safety_guard import SafetyGuard, SafetyViolation
from engines.dast.core.probe_generator import ProbeGenerator
from engines.dast.core.response_analyzer import ResponseAnalyzer
from engines.dast.correlation.finding_correlator import FindingCorrelator
from engines.dast.retest.retest_manager import RetestManager
from engines.dast.fixtures.test_app import app as test_api_app


class Phase4DASTBenchmarkHarness:
    def __init__(self):
        self.fixtures_dir = BACKEND_ROOT / "engines" / "dast" / "fixtures"
        self.client = TestClient(test_api_app, base_url="http://testserver")
        self.config = TargetConfig(
            base_url="http://testserver",
            is_authorized=True,
            allowed_hosts=["testserver", "127.0.0.1", "localhost"],
            rate_limit_per_second=100,
            request_budget_max=500
        )
        self.safety_guard = SafetyGuard(self.config)
        self.results: List[Dict[str, Any]] = []

    def log_result(self, category: str, test_name: str, passed: bool, details: str):
        self.results.append({
            "category": category,
            "test_name": test_name,
            "passed": passed,
            "details": details
        })
        mark = "[✔] PASS" if passed else "[✘] FAIL"
        print(f"  {mark}: {category} -> {test_name}: {details}")

    def run_all_benchmarks(self) -> bool:
        print("=================================================================")
        print("  PHASE 4 API SECURITY & DAST RUNTIME VALIDATION BENCHMARK")
        print("=================================================================")
        print(f"[*] Base URL:           {self.config.base_url}")
        print(f"[*] Target Authorized:  {self.config.is_authorized}")
        print(f"[*] Safety Budget Max:  {self.config.request_budget_max} requests\n")

        # -------------------------------------------------------------
        # 1. API Discovery & OpenAPI Spec Reconciliation
        # -------------------------------------------------------------
        print("--- [1] API Discovery & OpenAPI Reconciliation ---")
        finder = SourceRouteFinder(self.fixtures_dir)
        source_routes = finder.discover_all_routes()
        self.log_result(
            "API Discovery",
            "Source Route Extraction",
            len(source_routes) >= 6,
            f"Discovered {len(source_routes)} endpoints across Python/FastAPI fixture."
        )

        importer = OpenAPIImporter()
        spec_path = self.fixtures_dir / "openapi.json"
        spec_routes = importer.parse_spec_file(spec_path)
        self.log_result(
            "OpenAPI Importer",
            "Spec Parsing",
            len(spec_routes) == 5,
            f"Parsed {len(spec_routes)} endpoints from openapi.json."
        )

        inventory = importer.reconcile(source_routes, spec_routes)
        has_shadow = any(d.get("type") == "UNDOCUMENTED_SHADOW_ENDPOINT" for d in inventory.spec_discrepancies)
        has_orphaned = any(d.get("type") == "ORPHANED_SPEC_ENDPOINT" for d in inventory.spec_discrepancies)
        self.log_result(
            "API Inventory",
            "Shadow & Orphaned API Detection",
            has_shadow and has_orphaned,
            f"Reconciled inventory: {inventory.total_routes} total, {len(inventory.undocumented_endpoints)} shadow, {len(inventory.spec_discrepancies)} discrepancies."
        )

        # -------------------------------------------------------------
        # 2. Runtime Authentication & Session Testing
        # -------------------------------------------------------------
        print("\n--- [2] Runtime Authentication & Session Testing ---")
        auth_tester = AuthTester(self.client, self.safety_guard, "http://testserver")

        # Test Protected endpoint
        ep_protected = ApiEndpoint(
            path="/api/protected",
            method=HttpMethod.GET,
            auth_requirement=AuthRequirement.REQUIRED_JWT
        )
        ev_protected = auth_tester.test_endpoint_auth(ep_protected, valid_token="valid_token")
        anon_blocked = any(ev.test_case_id == "RT-AUTH-001" and ev.response_status == 401 for ev in ev_protected)
        invalid_blocked = any(ev.test_case_id == "RT-AUTH-002" and ev.response_status == 401 for ev in ev_protected)
        valid_passed = any(ev.test_case_id == "RT-AUTH-003" and ev.response_status == 200 for ev in ev_protected)
        self.log_result(
            "Authentication",
            "Protected Route 3-Tier Battery",
            anon_blocked and invalid_blocked and valid_passed,
            "401 on Anonymous, 401 on Invalid Token, 200 on Valid Token properly validated."
        )

        # Test Flawed (Missing Auth) Protected endpoint
        ep_flawed = ApiEndpoint(
            path="/api/flawed-protected",
            method=HttpMethod.GET,
            auth_requirement=AuthRequirement.REQUIRED_JWT
        )
        ev_flawed = auth_tester.test_endpoint_auth(ep_flawed)
        bypass_confirmed = any(ev.validation_state == RuntimeValidationState.CONFIRMED and "BYPASS" in ev.observed_behavior for ev in ev_flawed)
        self.log_result(
            "Authentication",
            "Auth Bypass Detection",
            bypass_confirmed,
            "Flagged HTTP 200 without credentials on route marked as protected."
        )

        # -------------------------------------------------------------
        # 3. Authorization & BOLA / IDOR Testing
        # -------------------------------------------------------------
        print("\n--- [3] Authorization & BOLA / IDOR Testing ---")
        bola_tester = BolaTester(self.client, self.safety_guard, "http://testserver")

        # Vulnerable BOLA Endpoint
        ev_bola_vuln = bola_tester.test_bola(
            endpoint_template="/api/documents/{id}",
            user_a_token="user_a_token",
            user_a_resource_id="101",
            user_b_token="user_b_token",
            user_b_resource_id="102",
            user_b_canary_field="SECRET_DOCUMENT_USER_B"
        )
        vuln_confirmed = any(ev.validation_state == RuntimeValidationState.CONFIRMED for ev in ev_bola_vuln)
        self.log_result(
            "Authorization",
            "BOLA / IDOR Vulnerability Confirmation",
            vuln_confirmed,
            "User A successfully accessed User B's resource (HTTP 200, canary matched) -> BOLA CONFIRMED!"
        )

        # Secure Authorization Endpoint
        ev_bola_secure = bola_tester.test_bola(
            endpoint_template="/api/secure-documents/{id}",
            user_a_token="user_a_token",
            user_a_resource_id="101",
            user_b_token="user_b_token",
            user_b_resource_id="102",
            user_b_canary_field="SECRET_DOCUMENT_USER_B"
        )
        secure_blocked = any(ev.response_status == 403 and ev.validation_state == RuntimeValidationState.NOT_CONFIRMED for ev in ev_bola_secure)
        self.log_result(
            "Authorization",
            "Secure Route Authorization Enforcement",
            secure_blocked,
            "User A rejected with HTTP 403 Forbidden when accessing User B's resource."
        )

        # -------------------------------------------------------------
        # 4. Dynamic Injection & Abuse Testing (SQLi, SSRF, Mass Assignment, CORS, Headers)
        # -------------------------------------------------------------
        print("\n--- [4] Dynamic Injection & Abuse Testing ---")

        # 4a. Safe SQL Injection probe
        sqli_probes = ProbeGenerator.get_sqli_probes()
        resp_sqli_vuln = self.client.get("/api/search", params={"q": sqli_probes[0].payload_value})
        sqli_state, sqli_obs = ResponseAnalyzer.analyze_sqli_response(
            resp_sqli_vuln.status_code,
            resp_sqli_vuln.text,
            sqli_probes[0].expected_error_signatures
        )
        self.log_result(
            "SQL Injection",
            "Safe SQLi Syntax Error Probe",
            sqli_state == RuntimeValidationState.CONFIRMED,
            sqli_obs
        )

        resp_sqli_sec = self.client.get("/api/secure-search", params={"q": sqli_probes[0].payload_value})
        sqli_sec_state, _ = ResponseAnalyzer.analyze_sqli_response(
            resp_sqli_sec.status_code,
            resp_sqli_sec.text,
            sqli_probes[0].expected_error_signatures
        )
        self.log_result(
            "SQL Injection",
            "Parameterized Query Safety",
            sqli_sec_state == RuntimeValidationState.NOT_CONFIRMED,
            "Secure search query executed safely without syntax error leakage."
        )

        # 4b. SSRF Canary probe
        resp_ssrf_vuln = self.client.post(
            "/api/webhook",
            json={"url": "http://127.0.0.1:80/internal-status"},
            headers={"Authorization": "Bearer valid_token"}
        )
        ssrf_hit = "CANARY_TOKEN_RECEIVED" in resp_ssrf_vuln.text
        self.log_result(
            "SSRF",
            "Controlled Loopback Canary Probe",
            ssrf_hit,
            "Loopback access to 127.0.0.1 verified via canary response."
        )

        resp_ssrf_sec = self.client.post(
            "/api/secure-webhook",
            json={"url": "http://127.0.0.1:80/internal-status"},
            headers={"Authorization": "Bearer valid_token"}
        )
        self.log_result(
            "SSRF",
            "SSRF Guard Defense Enforcement",
            resp_ssrf_sec.status_code == 400,
            "Private IP destination blocked with HTTP 400."
        )

        # 4c. Mass Assignment probe
        resp_mass_vuln = self.client.patch(
            "/api/users/1",
            json={"is_admin": True, "role": "superuser"},
            headers={"Authorization": "Bearer valid_token"}
        )
        mass_hit = resp_mass_vuln.status_code == 200 and resp_mass_vuln.json().get("role") == "superuser"
        self.log_result(
            "Mass Assignment",
            "Privileged Field Tampering Probe",
            mass_hit,
            "Privileged role 'superuser' persisted and reflected."
        )

        resp_mass_sec = self.client.patch(
            "/api/secure-users/1",
            json={"is_admin": True, "role": "superuser"},
            headers={"Authorization": "Bearer valid_token"}
        )
        self.log_result(
            "Mass Assignment",
            "Strict DTO Whitelist Enforcement",
            resp_mass_sec.status_code == 422,
            "Unauthorized field rejected with HTTP 422."
        )

        # 4d. CORS & Defensive Headers
        cors_headers = ProbeGenerator.get_cors_probes()
        resp_cors = self.client.options("/api/status", headers=cors_headers)
        cors_state, cors_obs = ResponseAnalyzer.analyze_cors_response(dict(resp_cors.headers))
        self.log_result(
            "CORS",
            "Permissive CORS Origin Reflection",
            cors_state == RuntimeValidationState.CONFIRMED,
            cors_obs
        )

        header_issues = ResponseAnalyzer.analyze_security_headers(dict(resp_cors.headers))
        has_missing = any(i["type"] == "MISSING_SECURITY_HEADER" for i in header_issues)
        has_banner = any(i["type"] == "SERVER_BANNER_LEAKAGE" for i in header_issues)
        self.log_result(
            "Headers",
            "Defensive Headers & Banner Leakage",
            has_missing and has_banner,
            f"Detected {len(header_issues)} header issues (missing CSP/XFO, Server banner leakage)."
        )

        # -------------------------------------------------------------
        # 5. Safety Guard & Audit Logging
        # -------------------------------------------------------------
        print("\n--- [5] Safety Guard & Authorization Enforcement ---")
        # 5a. Destructive payload rejection test
        destructive_blocked = False
        try:
            self.safety_guard.authorize_request("POST", "http://testserver/api/query", payload="DROP TABLE users;")
        except SafetyViolation as sv:
            destructive_blocked = True
        self.log_result(
            "Safety Guard",
            "Destructive Payload Interception",
            destructive_blocked,
            "Blocked destructive 'DROP TABLE' query with SafetyViolation."
        )

        # 5b. Unauthorized target rejection test
        unauth_blocked = False
        try:
            unauth_config = TargetConfig(base_url="https://external-evil.com", is_authorized=False)
            SafetyGuard(unauth_config)
        except SafetyViolation:
            unauth_blocked = True
        self.log_result(
            "Safety Guard",
            "Unauthorized Target Interception",
            unauth_blocked,
            "Refused testing on unverified external target."
        )

        # -------------------------------------------------------------
        # 6. Finding Correlation (SAST + DAST)
        # -------------------------------------------------------------
        print("\n--- [6] SAST + DAST Finding Correlation ---")
        mock_sast_finding = CanonicalFinding(
            condition_id="APP-SQLI-001",
            capability=Capability.SAST,
            title="Potential SQL Injection in Search Route",
            description="Static taint analysis identified untrusted query parameter flowing to SQL execution.",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            location=FindingLocation(
                file_path="backend/engines/dast/fixtures/test_app.py",
                start_line=75,
                end_line=85
            ),
            evidence=FindingEvidence(
                snippet="cursor.execute(query)",
                matched_code="SELECT * FROM products WHERE name LIKE '%{q}%'",
                taint_path=["q", "query", "cursor.execute"]
            ),
            cwe=["CWE-89"]
        )

        runtime_sqli_evidence = RuntimeEvidence(
            endpoint="/api/search",
            http_method="GET",
            test_case_id="RT-SQLI-001",
            request_url="http://testserver/api/search?q=safe_test%27+OR+%271%27%3D%271",
            auth_context="anonymous",
            response_status=500,
            observed_behavior="SQL INJECTION RUNTIME CONFIRMED: Database error signature detected in response: 'sqlite3.OperationalError'",
            validation_state=RuntimeValidationState.CONFIRMED
        )

        correlator = FindingCorrelator()
        correlated = correlator.correlate(
            sast_findings=[mock_sast_finding],
            runtime_evidence_records=[runtime_sqli_evidence],
            endpoints=source_routes
        )

        corr_fnd = correlated[0]
        has_dual_evidence = (
            corr_fnd.confidence == Confidence.HIGH and
            "DAST_CONFIRMED" in corr_fnd.tags and
            "runtime_evidence" in corr_fnd.evidence.extra_metadata and
            len(corr_fnd.evidence.taint_path) > 0
        )
        self.log_result(
            "Finding Correlation",
            "SAST + DAST Unified Promotion",
            has_dual_evidence,
            f"Confidence promoted to HIGH, tags: {corr_fnd.tags}, dual static+runtime evidence unified!"
        )

        # -------------------------------------------------------------
        # 7. Retest & Remediation Verification
        # -------------------------------------------------------------
        print("\n--- [7] Retest & Remediation Verification ---")
        retest_mgr = RetestManager()
        prev_vuln_ev = ev_bola_vuln[-1]  # Confirmed BOLA
        post_fix_ev = ev_bola_secure[-1]  # Secure 403 Forbidden

        retest_res = retest_mgr.verify_remediation(prev_vuln_ev, post_fix_ev)
        self.log_result(
            "Retest Manager",
            "Remediation Closure Verification",
            retest_res.is_remediated,
            retest_res.summary
        )

        # -------------------------------------------------------------
        # Summary & Scorecard
        # -------------------------------------------------------------
        total = len(self.results)
        passed = sum(1 for r in self.results if r["passed"])
        failed = total - passed

        print("\n=================================================================")
        print(f"  PHASE 4 DAST BENCHMARK SCORECARD: {passed}/{total} PASSED ({(passed/total)*100:.1f}%)")
        print("=================================================================")
        for r in self.results:
            status_str = "PASS" if r["passed"] else "FAIL"
            print(f"[{status_str:4}] {r['category']:20} | {r['test_name']:35} | {r['details']}")

        print("\n" + "="*65)
        if failed == 0:
            print("  ✔ ALL PHASE 4 ACCEPTANCE CRITERIA SATISFIED WITH 100% PASS RATE!")
            print("=================================================================\n")
            return True
        else:
            print(f"  ✘ {failed} TESTS FAILED IN BENCHMARK.")
            print("=================================================================\n")
            return False


if __name__ == "__main__":
    harness = Phase4DASTBenchmarkHarness()
    success = harness.run_all_benchmarks()
    sys.exit(0 if success else 1)
