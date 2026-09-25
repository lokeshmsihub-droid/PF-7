"""
Hybrid Rule Evaluation Engine.
Combines fast AST structural pattern matching with deep semantic dataflow verification.
Filters false positives and enriches confirmed findings with complete dataflow paths.
"""
from typing import List, Optional
from ..models import CanonicalNode, PatternMatch
from ..rules.schema import RuleMode, SASTRule
from ..semantic.taint import SemanticFinding


class HybridAnalyzer:
    """Evaluates hybrid rules combining structural candidate detection with semantic taint verification."""

    @classmethod
    def evaluate(
        cls,
        structural_matches: List[PatternMatch],
        semantic_findings: List[SemanticFinding],
        rules: List[SASTRule],
    ) -> List[PatternMatch]:
        """
        Cross-checks structural candidates against semantic taint flows.
        If a structural match has a corresponding semantic finding on the same line/sink,
        it enriches the structural match with the taint trace and elevates confidence.
        """
        enriched_matches: List[PatternMatch] = []
        rule_map = {r.id: r for r in rules}

        for match in structural_matches:
            rule = rule_map.get(match.rule_id)
            if not rule:
                enriched_matches.append(match)
                continue

            # Check if this rule is in HYBRID mode or if matching a semantic finding exists
            matching_semantic = None
            for sf in semantic_findings:
                if sf.file_path == match.range.file_path and (
                    sf.start_line == match.range.start_line
                    or (match.range.start_line <= sf.start_line <= match.range.end_line)
                ):
                    matching_semantic = sf
                    break

            if rule.mode == RuleMode.HYBRID:
                # In hybrid mode, taint confirmation is required
                if matching_semantic:
                    match.confidence = "HIGH"
                    match.trace = matching_semantic.trace
                    enriched_matches.append(match)
                else:
                    # Not tainted, candidate suppressed or kept at LOW confidence
                    pass
            else:
                if matching_semantic and not match.trace:
                    match.trace = matching_semantic.trace
                enriched_matches.append(match)

        return enriched_matches
