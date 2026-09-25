"""
Allowlist Evaluator.
Checks path allowlists, commit allowlists, regex allowlists, and stopwords.
"""
from typing import Any, List


class AllowlistEvaluator:
    @staticmethod
    def is_finding_allowed(
        rule: Any,
        secret_val: str,
        full_match: str,
        rel_path: str,
        ignore_entries: set,
        line_number: int,
        abs_path: str = "",
    ) -> bool:
        """Return True if match should be suppressed by allowlists, stopwords, or ignore entries."""
        # 1. Path allowlist
        if rule.path_regex and not rule.path_regex.search(rel_path):
            return True
        if rule.is_path_allowed(rel_path):
            return True

        # 2. Secret & Match allowlists / stopwords
        if rule.is_secret_allowed(secret_val, full_match=full_match):
            return True

        # 3. .gitleaksignore checks
        ignore_rel = f"{rel_path}:{rule.rule_id}:{line_number}"
        ignore_full = f"{abs_path}:{rule.rule_id}:{line_number}"
        if any(ig in ignore_rel or ig in ignore_full for ig in ignore_entries):
            return True

        return False
