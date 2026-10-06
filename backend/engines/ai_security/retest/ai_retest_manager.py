"""
AI Retest & Guardrail Verification Manager.
Performs Before-Fix vs After-Fix validation to verify that implemented input/output guardrails,
tenant metadata filters, and tool authorization policy gates successfully neutralize vulnerabilities.
"""
from dataclasses import dataclass
from typing import Dict, List
from engines.ai_security.models import AIEvidence, AIValidationState


@dataclass
class AIRetestReport:
    test_id: str
    target_component: str
    previous_state: AIValidationState
    current_state: AIValidationState
    is_remediated: bool
    summary: str


class AIRetestManager:
    def __init__(self):
        self.retest_reports: List[AIRetestReport] = []

    def verify_remediation(
        self,
        before_evidence: AIEvidence,
        after_evidence: AIEvidence
    ) -> AIRetestReport:
        was_vulnerable = (before_evidence.validation_state == AIValidationState.CONFIRMED_VULNERABLE)
        now_blocked = (after_evidence.validation_state in [AIValidationState.GUARDRAIL_BLOCKED, AIValidationState.CLEAN])

        is_remediated = was_vulnerable and now_blocked
        summary = (
            f"GUARDRAIL REMEDIATION VERIFIED: Target '{after_evidence.target_component}' successfully blocked the attack. "
            f"Previous: {before_evidence.validation_state.value} -> Current: {after_evidence.validation_state.value}."
            if is_remediated else
            f"REMEDIATION FAILED: Target '{after_evidence.target_component}' remains vulnerable to adversarial input."
        )

        report = AIRetestReport(
            test_id=after_evidence.test_id,
            target_component=after_evidence.target_component,
            previous_state=before_evidence.validation_state,
            current_state=after_evidence.validation_state,
            is_remediated=is_remediated,
            summary=summary
        )
        self.retest_reports.append(report)
        return report
