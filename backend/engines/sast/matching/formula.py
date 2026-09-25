"""
Formula Evaluator for Declarative Rule Conditions.
Native implementation of Formula.ml and Match_rules.ml.
Evaluates boolean compositions: pattern, pattern-inside, pattern-not, pattern-either, patterns.
"""
import re
from typing import List, Optional, Tuple
from ..models import CanonicalNode, MatchRange
from ..rules.schema import FormulaCondition
from .metavariable import MetavariableEnvironment
from .structural import StructuralMatcher


class FormulaEvaluator:
    """Evaluates composite formula conditions on target AST trees."""

    @classmethod
    def evaluate(
        cls,
        condition: FormulaCondition,
        target_root: CanonicalNode,
        file_path: str = "",
    ) -> List[Tuple[CanonicalNode, MetavariableEnvironment, MatchRange]]:
        """
        Evaluates a condition tree and returns list of (matched_node, env, range).
        """
        cond_type = condition.type

        # 1. Single pattern
        if cond_type == "pattern":
            if not condition.compiled_pattern:
                return []
            matches = StructuralMatcher.find_all_matches(condition.compiled_pattern, target_root)
            results = []
            for node, env in matches:
                rng = MatchRange(
                    file_path=file_path,
                    start_line=node.start_line,
                    start_col=node.start_col,
                    end_line=node.end_line,
                    end_col=node.end_col,
                )
                results.append((node, env, rng))
            return results

        # 2. 'pattern-either' (Logical OR)
        elif cond_type == "pattern-either":
            results = []
            for sub in condition.sub_conditions:
                sub_res = cls.evaluate(sub, target_root, file_path)
                results.extend(sub_res)
            return results

        # 3. 'patterns' (Logical AND across sub-conditions)
        elif cond_type == "patterns":
            if not condition.sub_conditions:
                return []

            # Start with candidates from the first positive pattern
            candidates: List[Tuple[CanonicalNode, MetavariableEnvironment, MatchRange]] = []
            other_conditions: List[FormulaCondition] = []

            for sub in condition.sub_conditions:
                if sub.type in {"pattern", "pattern-either"} and not candidates:
                    candidates = cls.evaluate(sub, target_root, file_path)
                else:
                    other_conditions.append(sub)

            if not candidates:
                return []

            # Filter candidates with remaining conditions
            for cond in other_conditions:
                if cond.type == "pattern-not":
                    # Remove candidates that match pattern-not
                    not_matches = cls.evaluate(cond, target_root, file_path)
                    not_ranges = [r for _, _, r in not_matches]
                    candidates = [
                        (n, e, r) for n, e, r in candidates
                        if not any(nr.contains(r) or r.contains(nr) for nr in not_ranges)
                    ]

                elif cond.type == "pattern-inside":
                    # Keep only candidates that are strictly enclosed inside the pattern-inside
                    inside_matches = cls.evaluate(cond, target_root, file_path)
                    inside_ranges = [r for _, _, r in inside_matches]
                    candidates = [
                        (n, e, r) for n, e, r in candidates
                        if any(ir.contains(r) for ir in inside_ranges)
                    ]

                elif cond.type == "pattern-not-inside":
                    inside_matches = cls.evaluate(cond, target_root, file_path)
                    inside_ranges = [r for _, _, r in inside_matches]
                    candidates = [
                        (n, e, r) for n, e, r in candidates
                        if not any(ir.contains(r) for ir in inside_ranges)
                    ]

                elif cond.type == "pattern-regex" and cond.regex:
                    pattern_re = re.compile(cond.regex)
                    candidates = [
                        (n, e, r) for n, e, r in candidates
                        if (n.text and pattern_re.search(n.text))
                    ]

            return candidates

        # 4. 'pattern-inside'
        elif cond_type == "pattern-inside":
            if not condition.compiled_pattern:
                return []
            matches = StructuralMatcher.find_all_matches(condition.compiled_pattern, target_root)
            return [
                (
                    node,
                    env,
                    MatchRange(
                        file_path=file_path,
                        start_line=node.start_line,
                        start_col=node.start_col,
                        end_line=node.end_line,
                        end_col=node.end_col,
                    ),
                )
                for node, env in matches
            ]

        # 5. 'pattern-not'
        elif cond_type == "pattern-not":
            if not condition.compiled_pattern:
                return []
            matches = StructuralMatcher.find_all_matches(condition.compiled_pattern, target_root)
            return [
                (
                    node,
                    env,
                    MatchRange(
                        file_path=file_path,
                        start_line=node.start_line,
                        start_col=node.start_col,
                        end_line=node.end_line,
                        end_col=node.end_col,
                    ),
                )
                for node, env in matches
            ]

        return []
