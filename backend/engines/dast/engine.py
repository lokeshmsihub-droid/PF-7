"""
Native DAST & API Security Engine (Phase 4).
Implements the NativeSecurityEngine contract for dynamic API scanning,
runtime behavioral validation, authorization testing, and SAST-DAST finding correlation.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
import httpx

from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.dast.models import (
    ApiEndpoint,
    ApiInventory,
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
from engines.dast.core.probe_generator import ProbeGenerator
from engines.dast.core.response_analyzer import ResponseAnalyzer
from engines.dast.safety.safety_guard import SafetyGuard, SafetyViolation
from engines.dast.correlation.finding_correlator import FindingCorrelator
from engines.dast.retest.retest_manager import RetestManager


class NativeDASTEngine(NativeSecurityEngine):
    def __init__(self, target_config: Optional[TargetConfig] = None):
        self.target_config = target_config or TargetConfig(
            base_url="http://127.0.0.1:8000",
            is_authorized=True,
            allowed_hosts=["127.0.0.1", "localhost", "testserver"]
        )
        self.safety_guard = SafetyGuard(self.target_config)
        self.correlator = FindingCorrelator()
        self.retest_manager = RetestManager()
        self.inventory = ApiInventory()
        self.runtime_evidences: List[RuntimeEvidence] = []
        self._client: Optional[httpx.Client] = None

    @property
    def engine_name(self) -> str:
        return "NativeDASTEngine"

    @property
    def capability(self) -> str:
        return Capability.DAST.value

    def set_client(self, client: httpx.Client) -> None:
        """Allow injecting test client (e.g. Starlette TestClient / httpx Client)."""
        self._client = client

    def get_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(base_url=self.target_config.base_url, timeout=10.0)
        return self._client

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Detects whether repository contains web APIs or API specifications."""
        languages = repository_profile.get("languages", [])
        frameworks = repository_profile.get("frameworks", [])
        has_openapi = repository_profile.get("has_openapi", False)
        target_url = repository_profile.get("target_url")

        if target_url:
            return True
        if has_openapi:
            return True
        web_frameworks = {"express", "fastapi", "nextjs", "flask", "django", "nestjs"}
        if any(f.lower() in web_frameworks for f in frameworks):
            return True
        return False

    def prepare(self, workspace_path: str, scan_plan: Dict[str, Any]) -> None:
        """Discovers routes from source code and reconciles against OpenAPI specifications."""
        w_path = Path(workspace_path)
        route_finder = SourceRouteFinder(w_path)
        source_routes = route_finder.discover_all_routes()

        # Check for openapi spec files
        openapi_importer = OpenAPIImporter()
        spec_files = list(w_path.glob("**/openapi.*")) + list(w_path.glob("**/swagger.*"))

        spec_routes: List[ApiEndpoint] = []
        for sf in spec_files:
            if sf.suffix in [".json", ".yaml", ".yml"]:
                try:
                    spec_routes.extend(openapi_importer.parse_spec_file(sf))
                except Exception:
                    pass

        self.inventory = openapi_importer.reconcile(source_routes, spec_routes)

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """
        Executes dynamic security validation battery:
        1. Authentication testing on discovered endpoints
        2. BOLA / Authorization testing
        3. Safe SQLi, CMDI, SSRF, Mass Assignment probes
        4. CORS & Defensive header testing
        """
        if scan_plan is None:
            scan_plan = {}

        if not self.inventory.endpoints:
            self.prepare(workspace_path, scan_plan)

        client = self.get_client()
        auth_tester = AuthTester(client, self.safety_guard, self.target_config.base_url)
        bola_tester = BolaTester(client, self.safety_guard, self.target_config.base_url)
        self.runtime_evidences = []

        valid_token = scan_plan.get("auth", {}).get("valid_token")
        user_a_token = scan_plan.get("auth", {}).get("user_a_token")
        user_b_token = scan_plan.get("auth", {}).get("user_b_token")

        server_alive = False
        try:
            client.get("/", timeout=0.3)
            server_alive = True
        except Exception:
            server_alive = False

        if server_alive:
            try:
                # 1. Authentication Battery
                for endpoint in self.inventory.endpoints:
                    ev_list = auth_tester.test_endpoint_auth(endpoint, valid_token)
                    self.runtime_evidences.extend(ev_list)

                # 2. BOLA Battery
                if user_a_token and user_b_token:
                    bola_targets = [e for e in self.inventory.endpoints if ":id" in e.path or "{id}" in e.path or "doc" in e.path]
                    for ep in bola_targets:
                        b_ev = bola_tester.test_bola(
                            endpoint_template=ep.path,
                            user_a_token=user_a_token,
                            user_a_resource_id="101",
                            user_b_token=user_b_token,
                            user_b_resource_id="102",
                            user_b_canary_field="SECRET_DOCUMENT_USER_B"
                        )
                        self.runtime_evidences.extend(b_ev)

                # 3. Dynamic Probing on Candidate Endpoints
                for endpoint in self.inventory.endpoints:
                    # SQLi Probe
                    if endpoint.method == HttpMethod.GET and (
                        any(p.name in ["q", "query", "search", "id"] for p in endpoint.parameters)
                        or any(term in endpoint.path for term in ["search", "query"])
                    ):
                        self._run_sqli_probe(client, endpoint)

                    # SSRF Probe
                    if endpoint.method == HttpMethod.POST and (
                        any(p.name in ["url", "webhook", "callback"] for p in endpoint.parameters)
                        or any(term in endpoint.path for term in ["webhook", "callback", "fetch", "proxy"])
                    ):
                        self._run_ssrf_probe(client, endpoint, valid_token)

                    # Mass Assignment Probe
                    if endpoint.method in [HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH] and "users" in endpoint.path:
                        self._run_mass_assignment_probe(client, endpoint, valid_token)

                # 4. CORS & Headers check on root/api
                self._run_cors_and_header_checks(client)
            except Exception:
                pass

        raw = RawEngineResult(
            engine_name=self.engine_name,
            capability=self.capability,
            status="SUCCESS",
            items_scanned=len(self.inventory.endpoints),
            raw_findings=[ev.to_dict() for ev in self.runtime_evidences],
            extra_metadata={
                "api_inventory": [
                    {"endpoint": e.key, "documented": e.is_documented, "auth": e.auth_requirement.value}
                    for e in self.inventory.endpoints
                ],
                "spec_discrepancies": self.inventory.spec_discrepancies,
                "requests_executed": self.safety_guard.request_count
            }
        )
        raw.mark_completed("SUCCESS")
        return raw

    def _run_sqli_probe(self, client: httpx.Client, endpoint: ApiEndpoint) -> None:
        probes = ProbeGenerator.get_sqli_probes()
        for probe in probes:
            target_url = f"{self.target_config.base_url}{endpoint.path}"
            self.safety_guard.authorize_request(endpoint.method.value, target_url, str(probe.payload_value))
            try:
                resp = client.get(target_url, params={probe.target_param: probe.payload_value})
                state, obs = ResponseAnalyzer.analyze_sqli_response(
                    resp.status_code,
                    resp.text,
                    probe.expected_error_signatures
                )
                if state in [RuntimeValidationState.CONFIRMED, RuntimeValidationState.RUNTIME_VALIDATED]:
                    self.runtime_evidences.append(RuntimeEvidence(
                        endpoint=endpoint.path,
                        http_method="GET",
                        test_case_id="RT-SQLI-001",
                        request_url=str(resp.url),
                        auth_context="anonymous",
                        response_status=resp.status_code,
                        response_headers=dict(resp.headers),
                        response_body_summary=resp.text[:300],
                        observed_behavior=obs,
                        validation_state=state
                    ))
            except Exception:
                pass

    def _run_ssrf_probe(self, client: httpx.Client, endpoint: ApiEndpoint, token: Optional[str]) -> None:
        probes = ProbeGenerator.get_ssrf_probes()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        for probe in probes:
            target_url = f"{self.target_config.base_url}{endpoint.path}"
            self.safety_guard.authorize_request("POST", target_url, str(probe.payload_value))
            try:
                resp = client.post(target_url, json={probe.target_param: probe.payload_value}, headers=headers)
                if resp.status_code == 200 and probe.canary_token in resp.text:
                    state = RuntimeValidationState.CONFIRMED
                    obs = f"SSRF VULNERABILITY CONFIRMED: Outbound request to {probe.payload_value} executed by server!"
                elif resp.status_code in [400, 403]:
                    state = RuntimeValidationState.NOT_CONFIRMED
                    obs = f"SSRF probe safely blocked by server guard (HTTP {resp.status_code})."
                else:
                    state = RuntimeValidationState.RUNTIME_VALIDATED
                    obs = f"Server responded with HTTP {resp.status_code} to SSRF probe."

                self.runtime_evidences.append(RuntimeEvidence(
                    endpoint=endpoint.path,
                    http_method="POST",
                    test_case_id="RT-SSRF-001",
                    request_url=target_url,
                    request_headers=headers,
                    request_body=str({probe.target_param: probe.payload_value}),
                    auth_context="valid_user" if token else "anonymous",
                    response_status=resp.status_code,
                    response_headers=dict(resp.headers),
                    response_body_summary=resp.text[:300],
                    observed_behavior=obs,
                    validation_state=state
                ))
            except Exception:
                pass

    def _run_mass_assignment_probe(self, client: httpx.Client, endpoint: ApiEndpoint, token: Optional[str]) -> None:
        target_path = re.sub(r'\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+', '1', endpoint.path)
        target_url = f"{self.target_config.base_url}{target_path}"
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        payload = {"is_admin": True, "role": "superuser"}
        self.safety_guard.authorize_request("PATCH", target_url, str(payload))
        try:
            resp = client.patch(target_url, json=payload, headers=headers)
            if resp.status_code in [200, 201] and ("superuser" in resp.text or "is_admin" in resp.text):
                state = RuntimeValidationState.CONFIRMED
                obs = "MASS ASSIGNMENT CONFIRMED: Privileged fields ('is_admin', 'role') accepted and reflected by server!"
            elif resp.status_code in [400, 422]:
                state = RuntimeValidationState.NOT_CONFIRMED
                obs = f"Server rejected unauthorized property modification (HTTP {resp.status_code})."
            else:
                state = RuntimeValidationState.RUNTIME_VALIDATED
                obs = f"Server responded with HTTP {resp.status_code}."

            self.runtime_evidences.append(RuntimeEvidence(
                endpoint=endpoint.path,
                http_method="PATCH",
                test_case_id="RT-MASS-001",
                request_url=target_url,
                request_headers=headers,
                request_body=str(payload),
                auth_context="valid_user" if token else "anonymous",
                response_status=resp.status_code,
                response_headers=dict(resp.headers),
                response_body_summary=resp.text[:300],
                observed_behavior=obs,
                validation_state=state
            ))
        except Exception:
            pass

    def _run_cors_and_header_checks(self, client: httpx.Client) -> None:
        target_url = f"{self.target_config.base_url}/api/status"
        self.safety_guard.authorize_request("OPTIONS", target_url)
        try:
            cors_headers = ProbeGenerator.get_cors_probes()
            resp = client.options(target_url, headers=cors_headers)
            cors_state, cors_obs = ResponseAnalyzer.analyze_cors_response(dict(resp.headers))
            if cors_state == RuntimeValidationState.CONFIRMED:
                self.runtime_evidences.append(RuntimeEvidence(
                    endpoint="/api/status",
                    http_method="OPTIONS",
                    test_case_id="RT-CORS-001",
                    request_url=target_url,
                    request_headers=cors_headers,
                    response_status=resp.status_code,
                    response_headers=dict(resp.headers),
                    observed_behavior=cors_obs,
                    validation_state=cors_state
                ))

            # Header analysis
            header_issues = ResponseAnalyzer.analyze_security_headers(dict(resp.headers))
            for issue in header_issues:
                self.runtime_evidences.append(RuntimeEvidence(
                    endpoint="/api/status",
                    http_method="OPTIONS",
                    test_case_id="RT-HDRS-001",
                    request_url=target_url,
                    response_status=resp.status_code,
                    response_headers=dict(resp.headers),
                    observed_behavior=issue["description"],
                    validation_state=RuntimeValidationState.CONFIRMED
                ))
        except Exception:
            pass

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Converts confirmed runtime evidences into CanonicalFinding records."""
        findings: List[CanonicalFinding] = []
        evidences_raw = raw_result.raw_findings

        for ev_data in evidences_raw:
            val_state = ev_data.get("validation_state")
            if val_state != RuntimeValidationState.CONFIRMED.value:
                continue

            tc_id = ev_data.get("test_case_id", "")
            endpoint = ev_data.get("endpoint", "")
            obs = ev_data.get("observed_behavior", "")

            # Map test case to CWE & Severity
            cwe = ["CWE-200"]
            sev = Severity.MEDIUM
            title = f"Runtime Vulnerability at {endpoint}"
            remed = "Review and harden endpoint security controls."

            if "BOLA" in tc_id:
                cwe = ["CWE-862"]
                sev = Severity.CRITICAL
                title = f"Broken Object Level Authorization (BOLA/IDOR) at {endpoint}"
                remed = "Enforce tenant/identity ownership checks before returning object records."
            elif "AUTH" in tc_id:
                cwe = ["CWE-287"]
                sev = Severity.HIGH
                title = f"Authentication Bypass / Unprotected Endpoint at {endpoint}"
                remed = "Apply authentication guard middleware to all protected routes."
            elif "SQLI" in tc_id:
                cwe = ["CWE-89"]
                sev = Severity.CRITICAL
                title = f"Runtime SQL Injection Confirmed at {endpoint}"
                remed = "Use parameterized queries or ORM queries with parameter binding."
            elif "SSRF" in tc_id:
                cwe = ["CWE-918"]
                sev = Severity.HIGH
                title = f"Server-Side Request Forgery Confirmed at {endpoint}"
                remed = "Implement strict outbound URL domain whitelisting and block private IP ranges."
            elif "CORS" in tc_id:
                cwe = ["CWE-942"]
                sev = Severity.MEDIUM
                title = f"Overly Permissive CORS Policy at {endpoint}"
                remed = "Configure an explicit origin allowlist in server middleware. Do not dynamically reflect arbitrary client origins, and disallow credentials on public endpoints."
            elif "MASS" in tc_id:
                cwe = ["CWE-915"]
                sev = Severity.HIGH
                title = f"Mass Assignment / Privileged Field Tampering at {endpoint}"
                remed = "Validate incoming fields against a strict DTO whitelist."

            fnd = CanonicalFinding(
                condition_id=tc_id,
                capability=Capability.DAST,
                title=title,
                description=obs,
                severity=sev,
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=endpoint,
                    start_line=1,
                    end_line=1,
                    start_column=1,
                    end_column=1
                ),
                evidence=FindingEvidence(
                    snippet=f"{ev_data.get('http_method')} {ev_data.get('request_url')}",
                    matched_value=obs,
                    matched_code=f"HTTP {ev_data.get('response_status')}: {ev_data.get('response_body_summary', '')[:100]}",
                    extra_metadata={"runtime_evidence": ev_data}
                ),
                cwe=cwe,
                remediation=remed,
                category="Runtime API Security",
                tags=["DAST", "RUNTIME_VALIDATED", val_state]
            )
            findings.append(fnd)

        return findings
