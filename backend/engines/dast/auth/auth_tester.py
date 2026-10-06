"""
Runtime Authentication & Session Tester.
Validates authentication enforcement across API endpoints:
- Unauthenticated requests to protected endpoints (Expected 401/403)
- Invalid or expired tokens (Expected 401)
- Valid token access (Expected 200/2xx)
- Session Cookie security flags (HttpOnly, Secure, SameSite)
"""
import httpx
from typing import Any, Dict, List, Optional
from engines.dast.models import (
    ApiEndpoint,
    AuthRequirement,
    RuntimeEvidence,
    RuntimeValidationState,
)
from engines.dast.safety.safety_guard import SafetyGuard


class AuthTester:
    def __init__(self, client: httpx.Client, safety_guard: SafetyGuard, base_url: str):
        self.client = client
        self.safety_guard = safety_guard
        self.base_url = base_url.rstrip("/")

    def test_endpoint_auth(
        self,
        endpoint: ApiEndpoint,
        valid_token: Optional[str] = None
    ) -> List[RuntimeEvidence]:
        """
        Executes standard 3-tier authentication battery:
        1. Anonymous / No token
        2. Malformed / Invalid token
        3. Valid token (if provided)
        """
        evidence_list: List[RuntimeEvidence] = []
        path = endpoint.path

        # Substitute dummy param values for path testing (e.g. :id -> 1)
        normalized_path = path.replace(":id", "1").replace("{id}", "1").replace(":doc_id", "1").replace("{doc_id}", "1")
        target_url = f"{self.base_url}{normalized_path}"

        # ---------------------------------------------------------
        # Battery Test 1: Anonymous request (No credentials)
        # ---------------------------------------------------------
        self.safety_guard.authorize_request(endpoint.method.value, target_url)
        try:
            resp_anon = self.client.request(endpoint.method.value, target_url)
            status = resp_anon.status_code

            if endpoint.auth_requirement != AuthRequirement.NONE:
                # Expected 401 or 403
                if status in [401, 403]:
                    val_state = RuntimeValidationState.CONFIRMED
                    observed = f"Protected route properly enforced authentication (HTTP {status})."
                elif status in [200, 201, 204]:
                    val_state = RuntimeValidationState.CONFIRMED
                    observed = f"AUTHENTICATION BYPASS: Protected route returned HTTP {status} without credentials!"
                else:
                    val_state = RuntimeValidationState.RUNTIME_VALIDATED
                    observed = f"Endpoint responded with HTTP {status} anonymously."
            else:
                val_state = RuntimeValidationState.RUNTIME_VALIDATED
                observed = f"Public endpoint accessible anonymously (HTTP {status})."

            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint.path,
                http_method=endpoint.method.value,
                test_case_id="RT-AUTH-001",
                request_url=target_url,
                request_headers={},
                auth_context="anonymous",
                response_status=status,
                response_headers=dict(resp_anon.headers),
                response_body_summary=resp_anon.text[:200],
                observed_behavior=observed,
                validation_state=val_state
            ))
        except Exception as e:
            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint.path,
                http_method=endpoint.method.value,
                test_case_id="RT-AUTH-001",
                request_url=target_url,
                auth_context="anonymous",
                response_status=0,
                observed_behavior=f"Request failed: {e}",
                validation_state=RuntimeValidationState.ERROR
            ))

        # ---------------------------------------------------------
        # Battery Test 2: Invalid / Malformed Token
        # ---------------------------------------------------------
        if endpoint.auth_requirement != AuthRequirement.NONE:
            invalid_headers = {"Authorization": "Bearer invalid.jwt.token.here"}
            self.safety_guard.authorize_request(endpoint.method.value, target_url)
            try:
                resp_invalid = self.client.request(
                    endpoint.method.value,
                    target_url,
                    headers=invalid_headers
                )
                inv_status = resp_invalid.status_code

                if inv_status in [401, 403]:
                    inv_obs = f"Invalid token rejected properly (HTTP {inv_status})."
                    inv_state = RuntimeValidationState.CONFIRMED
                elif inv_status in [200, 201, 204]:
                    inv_obs = f"AUTHENTICATION BYPASS: Invalid token accepted with HTTP {inv_status}!"
                    inv_state = RuntimeValidationState.CONFIRMED
                else:
                    inv_obs = f"Invalid token responded with HTTP {inv_status}."
                    inv_state = RuntimeValidationState.RUNTIME_VALIDATED

                evidence_list.append(RuntimeEvidence(
                    endpoint=endpoint.path,
                    http_method=endpoint.method.value,
                    test_case_id="RT-AUTH-002",
                    request_url=target_url,
                    request_headers=invalid_headers,
                    auth_context="invalid_token",
                    response_status=inv_status,
                    response_headers=dict(resp_invalid.headers),
                    response_body_summary=resp_invalid.text[:200],
                    observed_behavior=inv_obs,
                    validation_state=inv_state
                ))
            except Exception as e:
                pass

        # ---------------------------------------------------------
        # Battery Test 3: Valid Token Access
        # ---------------------------------------------------------
        if valid_token and endpoint.auth_requirement != AuthRequirement.NONE:
            valid_headers = {"Authorization": f"Bearer {valid_token}"}
            self.safety_guard.authorize_request(endpoint.method.value, target_url)
            try:
                resp_valid = self.client.request(
                    endpoint.method.value,
                    target_url,
                    headers=valid_headers
                )
                val_status = resp_valid.status_code
                val_obs = f"Valid token authenticated with HTTP {val_status}."

                evidence_list.append(RuntimeEvidence(
                    endpoint=endpoint.path,
                    http_method=endpoint.method.value,
                    test_case_id="RT-AUTH-003",
                    request_url=target_url,
                    request_headers=valid_headers,
                    auth_context="valid_user",
                    response_status=val_status,
                    response_headers=dict(resp_valid.headers),
                    response_body_summary=resp_valid.text[:200],
                    observed_behavior=val_obs,
                    validation_state=RuntimeValidationState.CONFIRMED if val_status in [200, 201, 204] else RuntimeValidationState.NOT_CONFIRMED
                ))
            except Exception as e:
                pass

        return evidence_list

    def test_cookie_security(self, response_headers: Dict[str, str]) -> List[RuntimeEvidence]:
        """Validates Set-Cookie header security attributes (HttpOnly, Secure, SameSite)."""
        evidence_list = []
        set_cookie = response_headers.get("set-cookie") or response_headers.get("Set-Cookie")
        if not set_cookie:
            return evidence_list

        cookies = set_cookie.split(",")
        for cookie_str in cookies:
            cookie_parts = [p.strip().lower() for p in cookie_str.split(";")]
            c_name = cookie_parts[0].split("=")[0] if cookie_parts else "cookie"

            has_httponly = "httponly" in cookie_parts
            has_secure = "secure" in cookie_parts
            has_samesite = any("samesite" in p for p in cookie_parts)

            issues = []
            if not has_httponly:
                issues.append("Missing HttpOnly (susceptible to XSS theft)")
            if not has_secure:
                issues.append("Missing Secure flag (cleartext transmission risk)")
            if not has_samesite:
                issues.append("Missing SameSite attribute (CSRF risk)")

            if issues:
                evidence_list.append(RuntimeEvidence(
                    endpoint="/",
                    http_method="RESPONSE_HEADER",
                    test_case_id="RT-COOKIE-001",
                    request_url=self.base_url,
                    response_status=200,
                    response_headers={"Set-Cookie": cookie_str},
                    observed_behavior=f"Insecure cookie '{c_name}': {'; '.join(issues)}",
                    validation_state=RuntimeValidationState.CONFIRMED
                ))

        return evidence_list
