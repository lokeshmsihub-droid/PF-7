"""
Structural Pattern Matcher.
Native implementation of Pattern_vs_code.ml.
Compares a pattern AST against target AST nodes with metavariables and ellipsis support.
"""
from typing import List, Optional, Tuple
from ..models import CanonicalNode
from .metavariable import MetavariableEnvironment
from .ellipsis import EllipsisMatcher


class StructuralMatcher:
    """Matches a pattern CanonicalNode against target CanonicalNode trees."""

    @classmethod
    def match(
        cls,
        pattern: CanonicalNode,
        target: CanonicalNode,
        env: Optional[MetavariableEnvironment] = None,
    ) -> bool:
        if env is None:
            env = MetavariableEnvironment()

        return cls._match_node(pattern, target, env)

    @classmethod
    def find_all_matches(
        cls,
        pattern: CanonicalNode,
        target_root: CanonicalNode,
    ) -> List[Tuple[CanonicalNode, MetavariableEnvironment]]:
        """Walks the entire target AST and returns all matching subtrees with bindings."""
        matches: List[Tuple[CanonicalNode, MetavariableEnvironment]] = []

        for node in target_root.walk():
            env = MetavariableEnvironment()
            if cls.match(pattern, node, env):
                matches.append((node, env))

        return matches

    @classmethod
    def _match_node(
        cls,
        p: CanonicalNode,
        t: CanonicalNode,
        env: MetavariableEnvironment,
    ) -> bool:
        # 1. Ellipsis always matches
        if p.is_ellipsis:
            return True

        # 2. Metavariable binding ($X)
        if p.is_metavariable:
            var_name = p.text or "$X"
            return env.bind(var_name, t)

        # 3. Call Expressions (e.g. eval($X), subprocess.Popen(...), hashlib.md5(...))
        if p.kind == "Call":
            if t.kind != "Call" or not t.children or not p.children:
                return False

            # Match function target (child 0)
            p_func = p.children[0]
            t_func = t.children[0]
            if not cls._match_node(p_func, t_func, env):
                return False

            # Match arguments with ellipsis support
            p_args = p.children[1:]
            t_args = t.children[1:]
            return EllipsisMatcher.match_sequences(p_args, t_args, env, cls._match_node)

        # 4. Attribute Access (a.b)
        if p.kind == "Attribute":
            if t.kind != "Attribute":
                return False
            # Check attribute name
            if p.text != t.text:
                return False
            # Match base expression (child 0)
            if p.children and t.children:
                return cls._match_node(p.children[0], t.children[0], env)
            return True

        # 5. Identifier / Name
        if p.kind == "Name":
            if t.kind == "Name":
                return p.text == t.text
            return False

        # 6. Literal constants
        if p.kind == "Literal":
            if t.kind == "Literal":
                p_val = p.get_attr("value")
                t_val = t.get_attr("value")
                if p_val is not None and t_val is not None:
                    return p_val == t_val
                return p.text == t.text
            return False

        # 7. Keyword Arguments (key=val)
        if p.kind == "KeywordArg":
            if t.kind != "KeywordArg" or p.text != t.text:
                return False
            if p.children and t.children:
                return cls._match_node(p.children[0], t.children[0], env)
            return True

        # 8. Variable Assignment (target = val)
        if p.kind == "Assign":
            if t.kind != "Assign" or len(p.children) < 2 or len(t.children) < 2:
                return False
            return cls._match_node(p.children[0], t.children[0], env) and cls._match_node(
                p.children[1], t.children[1], env
            )

        # Default fallback kind match
        if p.kind == t.kind and p.text == t.text:
            if len(p.children) == len(t.children):
                return all(
                    cls._match_node(pc, tc, env)
                    for pc, tc in zip(p.children, t.children)
                )

        return False
