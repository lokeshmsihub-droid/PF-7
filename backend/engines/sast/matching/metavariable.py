"""
Metavariable Binding Environment.
Native implementation of Match_env.ml and Mvar.ml.
Manages $X bindings and enforces variable consistency across patterns.
"""
from typing import Dict, List, Optional
from ..models import CanonicalNode, MetavariableBinding


class MetavariableEnvironment:
    """Stores and validates variable bindings during pattern matching."""

    def __init__(self, bindings: Optional[Dict[str, MetavariableBinding]] = None):
        self.bindings: Dict[str, MetavariableBinding] = dict(bindings) if bindings else {}

    def clone(self) -> "MetavariableEnvironment":
        return MetavariableEnvironment(self.bindings)

    def bind(self, name: str, node: CanonicalNode) -> bool:
        """
        Binds a metavariable (e.g. $X) to an AST node.
        If already bound, validates that the node has equivalent text or structure.
        """
        text = node.text or ""

        if name in self.bindings:
            existing = self.bindings[name]
            # Verify consistency
            if existing.text != text:
                return False
            return True

        self.bindings[name] = MetavariableBinding(
            name=name,
            node=node,
            text=text,
            start_line=node.start_line,
            start_col=node.start_col,
            end_line=node.end_line,
            end_col=node.end_col,
        )
        return True

    def get(self, name: str) -> Optional[MetavariableBinding]:
        return self.bindings.get(name)

    def to_dict(self) -> Dict[str, str]:
        return {k: v.text for k, v in self.bindings.items()}
