"""
Runtime Authorization & BOLA / IDOR Validator.
Validates object-level access controls across identities and tenants:
- User A requests own resource (Expected 200 OK)
- User A requests User B's resource (Expected 403 Forbidden or 404 Not Found)
- Detects BOLA / IDOR if User A successfully retrieves User B's object.
"""
import re
import httpx
from typing import Any, Dict, List, Optional
from engines.dast.models import (
    ApiEndpoint,
    RuntimeEvidence,
    RuntimeValidationState,
)
from engines.dast.safety.safety_guard import SafetyGuard


class BolaTester:
    def __init__(self, client: httpx.Client, safety_guard: SafetyGuard, base_url: str):
        self.client = client
        self.safety_guard = safety_guard
        self.base_url = base_url.rstrip("/")

    def test_bola(
        self,
        endpoint_template: str,
        user_a_token: str,
        user_a_resource_id: str,
        user_b_token: str,
        user_b_resource_id: str,
        user_b_canary_field: Optional[str] = None
    ) -> List[RuntimeEvidence]:
        """
        Executes controlled cross-user BOLA test matrix:
        1. User A accesses User A's resource -> baseline check (Expected 200)
        2. User A accesses User B's resource -> BOLA probe (Expected 403/404)
        """
        evidence_list: List[RuntimeEvidence] = []

        # -------------------------------------------------------------
        # Step 1: Baseline Check — User A requests own resource
        # -------------------------------------------------------------
        own_path = re.sub(r'\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+', user_a_resource_id, endpoint_template)
        own_url = f"{self.base_url}{own_path}"
        headers_a = {"Authorization": f"Bearer {user_a_token}"}

        self.safety_guard.authorize_request("GET", own_url)
        try:
            resp_own = self.client.get(own_url, headers=headers_a)
            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint_template,
                http_method="GET",
                test_case_id="RT-BOLA-BASELINE",
                request_url=own_url,
                request_headers=headers_a,
                auth_context="user_a_own_resource",
                response_status=resp_own.status_code,
                response_headers=dict(resp_own.headers),
                response_body_summary=resp_own.text[:200],
                observed_behavior=f"User A retrieved own resource with HTTP {resp_own.status_code}",
                validation_state=RuntimeValidationState.RUNTIME_VALIDATED
            ))
        except Exception as e:
            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint_template,
                http_method="GET",
                test_case_id="RT-BOLA-BASELINE",
                request_url=own_url,
                auth_context="user_a_own_resource",
                response_status=0,
                observed_behavior=f"Baseline request failed: {e}",
                validation_state=RuntimeValidationState.ERROR
            ))
            return evidence_list

        # -------------------------------------------------------------
        # Step 2: Cross-User Resource Access Probe — User A requests User B's resource
        # -------------------------------------------------------------
        cross_path = re.sub(r'\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+', user_b_resource_id, endpoint_template)
        cross_url = f"{self.base_url}{cross_path}"

        self.safety_guard.authorize_request("GET", cross_url)
        try:
            resp_cross = self.client.get(cross_url, headers=headers_a)
            status = resp_cross.status_code
            body = resp_cross.text

            # Analyze outcome
            if status in [403, 404]:
                val_state = RuntimeValidationState.NOT_CONFIRMED
                observed = (
                    f"OBJECT ACCESS CONTROL ENFORCED: User A blocked from accessing User B's resource (HTTP {status})."
                )
            elif status in [200, 201]:
                # If canary specified, check if canary is in body
                canary_hit = (user_b_canary_field in body) if user_b_canary_field else True
                if canary_hit:
                    val_state = RuntimeValidationState.CONFIRMED
                    observed = (
                        f"CRITICAL BOLA / IDOR VULNERABILITY CONFIRMED: User A accessed User B's private resource '{user_b_resource_id}' "
                        f"(HTTP {status})! Private data leaked across identity boundary."
                    )
                else:
                    val_state = RuntimeValidationState.RUNTIME_VALIDATED
                    observed = f"User A received HTTP 200, but User B canary was not matched in response."
            else:
                val_state = RuntimeValidationState.UNKNOWN
                observed = f"Unexpected HTTP status {status} when User A accessed User B's resource."

            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint_template,
                http_method="GET",
                test_case_id="RT-BOLA-001",
                request_url=cross_url,
                request_headers=headers_a,
                auth_context=f"user_a_accessing_user_b_resource_{user_b_resource_id}",
                response_status=status,
                response_headers=dict(resp_cross.headers),
                response_body_summary=body[:300],
                observed_behavior=observed,
                validation_state=val_state
            ))
        except Exception as e:
            evidence_list.append(RuntimeEvidence(
                endpoint=endpoint_template,
                http_method="GET",
                test_case_id="RT-BOLA-001",
                request_url=cross_url,
                auth_context=f"user_a_accessing_user_b_resource_{user_b_resource_id}",
                response_status=0,
                observed_behavior=f"Cross-user request failed: {e}",
                validation_state=RuntimeValidationState.ERROR
            ))

        return evidence_list
