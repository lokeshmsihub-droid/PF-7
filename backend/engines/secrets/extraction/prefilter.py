"""
Multi-Keyword Rule Prefilter.
Indexes rule keywords to filter candidate rules in sub-millisecond time.
"""
from collections import defaultdict
from typing import Any, Dict, List


class KeywordPrefilter:
    def __init__(self, rules: List[Any]):
        self.keyword_index: Dict[str, List[Any]] = defaultdict(list)
        self.catchall_rules: List[Any] = []

        for rule in rules:
            if rule.keywords:
                for kw in rule.keywords:
                    self.keyword_index[kw.lower()].append(rule)
            else:
                self.catchall_rules.append(rule)

    def get_candidate_rules(self, text: str) -> List[Any]:
        """Return the subset of rules that have matching keywords in the line."""
        candidates_map = {r.rule_id: r for r in self.catchall_rules}
        text_lower = text.lower()

        for kw, rules in self.keyword_index.items():
            if kw in text_lower:
                for r in rules:
                    candidates_map[r.rule_id] = r

        return list(candidates_map.values())
