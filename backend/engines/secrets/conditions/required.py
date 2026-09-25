"""
Composite Required Conditions Evaluator.
Evaluates auxiliary required rules and proximity constraints.
"""
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern


@dataclass
class RequiredCondition:
    rule_id: str
    target_regex: Pattern
    proximity_lines: int = 5


class CompositeRuleEvaluator:
    @staticmethod
    def check_proximity(
        required_rule_ids: List[str],
        current_line_idx: int,
        all_lines: List[str],
        rule_registry: Dict[str, Any],
        proximity_lines: int = 5,
    ) -> bool:
        """
        Verify that each required rule pattern appears within +/- proximity_lines
        of current_line_idx.
        """
        if not required_rule_ids:
            return True

        start = max(0, current_line_idx - proximity_lines - 1)
        end = min(len(all_lines), current_line_idx + proximity_lines)
        window_text = "\n".join(all_lines[start:end])

        for req_id in required_rule_ids:
            req_rule = rule_registry.get(req_id)
            if not req_rule:
                continue
            if not req_rule.regex.search(window_text):
                return False

        return True
