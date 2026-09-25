"""
Ellipsis Matching for Sequences.
Native implementation of Matching_generic.ml.
Matches zero-or-more elements in parameter lists, arguments, and statements.
"""
from typing import Callable, List, Optional
from ..models import CanonicalNode
from .metavariable import MetavariableEnvironment


class EllipsisMatcher:
    """Matches pattern sequences containing ellipsis '...' against target sequences."""

    @classmethod
    def match_sequences(
        cls,
        pattern_list: List[CanonicalNode],
        target_list: List[CanonicalNode],
        env: MetavariableEnvironment,
        node_matcher: Callable[[CanonicalNode, CanonicalNode, MetavariableEnvironment], bool],
    ) -> bool:
        """
        Backtracking sequence matcher handling '...' which matches 0 or more elements.
        """
        p_len = len(pattern_list)
        t_len = len(target_list)

        def helper(p_idx: int, t_idx: int, current_env: MetavariableEnvironment) -> bool:
            if p_idx == p_len and t_idx == t_len:
                return True
            if p_idx == p_len:
                return False

            p_elem = pattern_list[p_idx]

            # Check if this is an ellipsis or an ellipsis metavariable like $...ARGS
            if p_elem.is_ellipsis or (p_elem.is_metavariable and p_elem.get_attr("is_ellipsis")):
                # Case 1: Ellipsis matches 0 elements
                env1 = current_env.clone()
                if helper(p_idx + 1, t_idx, env1):
                    current_env.bindings.update(env1.bindings)
                    return True

                # Case 2: Ellipsis matches 1 or more elements
                if t_idx < t_len:
                    env2 = current_env.clone()
                    if helper(p_idx, t_idx + 1, env2):
                        current_env.bindings.update(env2.bindings)
                        return True
                    env3 = current_env.clone()
                    if helper(p_idx + 1, t_idx + 1, env3):
                        current_env.bindings.update(env3.bindings)
                        return True
                return False

            # Normal element matching
            if t_idx >= t_len:
                return False

            t_elem = target_list[t_idx]
            new_env = current_env.clone()
            if node_matcher(p_elem, t_elem, new_env):
                if helper(p_idx + 1, t_idx + 1, new_env):
                    current_env.bindings.update(new_env.bindings)
                    return True

            return False

        return helper(0, 0, env)
