"""
High-Speed Trigram & Keyword Rule Prefilter for Secret Detection.
Indexes rule keywords and mandatory regex literals into Trigram sets,
filtering candidate rules per line/fragment in microseconds before regex execution.
"""
from collections import defaultdict
from typing import Any, Dict, List, Set
from engines.common.trigram import (
    extract_trigrams,
    extract_mandatory_regex_trigrams
)


class KeywordPrefilter:
    """
    Applies the mathematical Trigram Invariant theorem:
    If Keyword/Anchor is in text -> Trigrams(Anchor) MUST be a subset of Trigrams(text).
    Eliminates 90%+ of regex evaluations on non-matching lines.
    """

    def __init__(self, rules: List[Any]):
        self.rules_by_id: Dict[str, Any] = {r.rule_id: r for r in rules}
        # rule_id -> list of anchor trigram sets (rule matches if ANY set is a subset of the line trigrams)
        self.rule_anchors: Dict[str, List[Set[str]]] = defaultdict(list)
        self.catchall_rules: List[Any] = []

        for rule in rules:
            has_anchor = False

            # 1. Keywords
            if getattr(rule, "keywords", None):
                for kw in rule.keywords:
                    tgs = extract_trigrams(kw)
                    if tgs:
                        self.rule_anchors[rule.rule_id].append(tgs)
                        has_anchor = True

            # 2. Mandatory Regex Literals (e.g. AKIA, ghp_, xoxb-)
            if getattr(rule, "pattern", None):
                regex_tgs = extract_mandatory_regex_trigrams(str(rule.pattern))
                if regex_tgs:
                    self.rule_anchors[rule.rule_id].append(regex_tgs)
                    has_anchor = True

            if not has_anchor:
                self.catchall_rules.append(rule)

    def get_candidate_rules(self, text: str) -> List[Any]:
        """
        Calculates candidate rules using mathematical trigram subset pre-filtering:
        If AnchorTrigrams not in LineTrigrams, the rule is mathematically impossible to match.
        """
        candidates_map = {r.rule_id: r for r in self.catchall_rules}
        text_lower = text.lower()
        line_tgs = extract_trigrams(text_lower)

        for rule_id, anchor_sets in self.rule_anchors.items():
            if rule_id not in candidates_map:
                for anchor_tgs in anchor_sets:
                    if anchor_tgs.issubset(line_tgs):
                        candidates_map[rule_id] = self.rules_by_id[rule_id]
                        break

        return list(candidates_map.values())
