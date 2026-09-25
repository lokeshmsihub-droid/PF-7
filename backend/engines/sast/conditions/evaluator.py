"""
SAST Rule Condition Evaluation Engine.
Evaluates contextual, semantic, and metavariable conditions before confirming findings.
Distinguishes benign protocol requirements (e.g. HaveIBeenPwned k-anonymity SHA-1, ETags, checksums)
from true security vulnerabilities (e.g. insecure password storage, hardcoded secrets).
"""
import re
from typing import Any, Dict, List, Optional, Tuple


class SASTConditionEvaluator:
    """
    Evaluates rule-specific conditions, context filters, and semantic intents.
    Returns (should_keep: bool, adjusted_severity: Optional[str], adjusted_confidence: Optional[str], reason: str)
    """

    @classmethod
    def evaluate_finding(
        cls,
        rule_id: str,
        file_path: str,
        line_number: int,
        matched_code: str,
        snippet: str,
        context_lines: List[str],
        metavariables: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, Optional[str], Optional[str], str]:
        """
        Evaluate conditions for a candidate finding.
        Returns:
            should_keep: False if condition proves finding is a false positive / benign usage.
            adjusted_severity: Modified severity if condition indicates reduced impact.
            adjusted_confidence: Modified confidence.
            reason: Explanation of evaluation decision.
        """
        path_lower = file_path.lower()
        snippet_lower = snippet.lower()
        context_blob = "\n".join(context_lines).lower()

        # ------------------------------------------------------------------
        # Condition 1: Weak Cryptographic Hash (MD5 / SHA-1)
        # ------------------------------------------------------------------
        if "weak-hash" in rule_id or "md5" in rule_id or "sha1" in rule_id:
            # Check 1.1: HaveIBeenPwned / Breach Check Protocol Integration
            # The HaveIBeenPwned Pwned Passwords API explicitly requires SHA-1 k-anonymity:
            # First 5 characters sent to api.pwnedpasswords.com/range/{prefix}.
            breach_markers = (
                "breach", "pwned", "haveibeenpwned", "passwordbreach",
                "k-anonymity", "range_api", "sha-1 hash of the password"
            )
            has_breach_context = any(m in path_lower for m in breach_markers) or any(m in context_blob for m in breach_markers)
            has_prefix_suffix = ("substring(0, 5)" in context_blob or "substring(5)" in context_blob or "prefix" in context_blob)

            if has_breach_context or has_prefix_suffix:
                # This is standard k-anonymity breach verification protocol, not insecure storage
                return False, None, None, "Suppressed: HaveIBeenPwned k-anonymity protocol standard requirement"

            # Check 1.2: Non-security checksums, ETags, cache keys, or deduplication
            non_sec_hash_markers = (
                "etag", "checksum", "cache_key", "dedup", "fingerprint",
                "gravatar", "file_hash", "asset_hash", "content_hash"
            )
            if any(m in path_lower or m in context_blob for m in non_sec_hash_markers):
                return True, "LOW", "LOW", "Downgraded: Hash used for non-security checksum/caching"

            # Check 1.3: Git commit / Object identification
            if "git" in path_lower or "commit" in context_blob or "tree" in context_blob:
                return False, None, None, "Suppressed: Git SHA-1 object identification"

        # ------------------------------------------------------------------
        # Condition 2: CORS Wildcard Header
        # ------------------------------------------------------------------
        if "cors-wildcard" in rule_id:
            # Check 2.1: Conditional fallback pattern
            # e.g.: if (requestOrigin) setHeader(origin) else setHeader('*')
            if "requestorigin" in context_blob or "allowedorigins" in context_blob or "origin" in context_blob:
                if "else" in context_blob:
                    return True, "LOW", "LOW", "Downgraded: CORS wildcard is fallback for unauthenticated/non-browser requests"

            # Check 2.2: Public webhook endpoints (Stripe, GitHub, Zoho webhooks are external POSTs without Origin)
            if "webhook" in path_lower or "callback" in path_lower:
                return True, "LOW", "LOW", "Downgraded: Public webhook receiver endpoint"

        # ------------------------------------------------------------------
        # Condition 3: Test Fixture & Mock Suppression
        # ------------------------------------------------------------------
        test_indicators = (
            "test/", "tests/", "__tests__/", ".test.", ".spec.", "_test.", "mock", "fixture"
        )
        if any(ind in path_lower for ind in test_indicators):
            return True, "LOW", "LOW", "Downgraded: Finding inside test suite / mock fixture"

        # Default: Condition passed, keep original finding
        return True, None, None, "Condition passed"
