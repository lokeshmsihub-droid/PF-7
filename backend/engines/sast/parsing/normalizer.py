"""
AST Normalizer.
Native implementation of Normalize_generic.ml.
Normalizes syntactic representations so pattern ASTs and target code ASTs have compatible shapes.
"""
from typing import Optional
from ..models import CanonicalNode


class ASTNormalizer:
    """Normalizes statement vs expression wrappers and identifier representations."""

    @classmethod
    def normalize(cls, node: Optional[CanonicalNode]) -> Optional[CanonicalNode]:
        if node is None:
            return None

        # Unwrap ExprStmt containing a single child (e.g. Call inside ExprStmt)
        if node.kind == "ExprStmt" and len(node.children) == 1:
            child = node.children[0]
            # Inherit positions if child lacks them
            if child.start_line == 1 and child.start_col == 1:
                child.start_line = node.start_line
                child.start_col = node.start_col
                child.end_line = node.end_line
                child.end_col = node.end_col
            return cls.normalize(child)

        # Recursively normalize children
        for i in range(len(node.children)):
            node.children[i] = cls.normalize(node.children[i])

        return node
