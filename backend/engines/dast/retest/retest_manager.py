"""
DAST Retest & Remediation Verification Manager.
Supports targeted re-testing of specific findings:
Workflow: Vulnerability Reported -> Fix Applied -> Rescan -> Retest -> Verification / Close.
"""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from engines.dast.models import (
    ApiEndpoint,
    RuntimeEvidence,
    RuntimeValidationState,
)


@dataclass
class RetestResult:
    test_case_id: str
    endpoint: str
    previous_state: RuntimeValidationState
    current_state: RuntimeValidationState
    is_remediated: bool
    evidence: RuntimeEvidence
    summary: str


class RetestManager:
    def __init__(self):
        self.retest_history: List[RetestResult] = []

    def verify_remediation(
        self,
        previous_evidence: RuntimeEvidence,
        new_evidence: RuntimeEvidence
    ) -> RetestResult:
        """
        Compares previous finding evidence with new test run evidence.
        Determines if vulnerability has been remediated.
        """
        is_fixed = False
        summary = ""

        # Case 1: Was CONFIRMED vulnerable, now NOT_CONFIRMED (e.g. 401/403 enforced or SQLi neutralized)
        if previous_evidence.validation_state == RuntimeValidationState.CONFIRMED:
            if new_evidence.validation_state in [RuntimeValidationState.NOT_CONFIRMED, RuntimeValidationState.RUNTIME_VALIDATED]:
                is_fixed = True
                summary = (
                    f"REMEDIATION VERIFIED: Endpoint '{new_evidence.endpoint}' successfully blocked the attack probe. "
                    f"Previous state: {previous_evidence.validation_state.value} -> Current: {new_evidence.validation_state.value}"
                )
            else:
                is_fixed = False
                summary = (
                    f"REMEDIATION FAILED: Endpoint '{new_evidence.endpoint}' remains vulnerable! "
                    f"Observed behavior: {new_evidence.observed_behavior}"
                )
        else:
            is_fixed = new_evidence.validation_state != RuntimeValidationState.CONFIRMED
            summary = f"Retest completed. Current state: {new_evidence.validation_state.value}."

        result = RetestResult(
            test_case_id=new_evidence.test_case_id,
            endpoint=new_evidence.endpoint,
            previous_state=previous_evidence.validation_state,
            current_state=new_evidence.validation_state,
            is_remediated=is_fixed,
            evidence=new_evidence,
            summary=summary
        )
        self.retest_history.append(result)
        return result
