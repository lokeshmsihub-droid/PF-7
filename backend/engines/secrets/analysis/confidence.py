"""
Multi-Signal Confidence and Severity Evaluator.
Computes calibrated Confidence (HIGH, MEDIUM, LOW) and Severity based on
rule signatures, entropy, context classification, and placeholder status.
"""
from typing import List, Tuple
from app.models.canonical_finding import Confidence, Severity

HIGH_IMPACT_RULES = {
    "aws-access-key", "private-key", "rsa-private-key", "ssh-private-key",
    "stripe-api-key", "github-pat", "slack-bot-token", "google-api-key",
    "openai-api-key", "anthropic-api-key", "nvidia-api-key"
}


class ConfidenceScorer:
    @staticmethod
    def evaluate(
        rule_id: str,
        secret_val: str,
        entropy: float,
        context_type: str,
        is_placeholder: bool,
    ) -> Tuple[Severity, Confidence]:
        """Returns calibrated (Severity, Confidence)."""
        # 1. Obvious Placeholders
        if is_placeholder:
            return Severity.INFO, Confidence.LOW

        # 2. Test Fixtures (risk & confidence downgraded)
        if context_type == "TEST_FIXTURE":
            return Severity.LOW, Confidence.LOW

        # 3. Development Config
        if context_type == "DEV_CONFIG":
            if entropy >= 3.6:
                return Severity.HIGH, Confidence.MEDIUM
            return Severity.MEDIUM, Confidence.MEDIUM

        # 4. Specific High-Impact Production Tokens
        if any(h in rule_id.lower() for h in HIGH_IMPACT_RULES):
            if entropy >= 3.0:
                return Severity.CRITICAL, Confidence.HIGH
            return Severity.HIGH, Confidence.MEDIUM

        # 5. Generic API Key
        if "generic" in rule_id.lower():
            if entropy >= 3.8:
                return Severity.HIGH, Confidence.HIGH
            elif entropy >= 3.2:
                return Severity.MEDIUM, Confidence.MEDIUM
            return Severity.LOW, Confidence.LOW

        # Default production finding
        return Severity.HIGH, Confidence.HIGH
