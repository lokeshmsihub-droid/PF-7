"""
Canonical AST Node Factory and Utilities.
Native implementation of Ast_generic.ml.
"""
from typing import Any, List, Optional
from ..models import CanonicalNode


class ASTBuilder:
    """Builder methods for constructing canonical AST nodes."""

    @staticmethod
    def call(func: CanonicalNode, args: Optional[List[CanonicalNode]] = None, **kwargs) -> CanonicalNode:
        node = CanonicalNode(kind="Call", **kwargs)
        node.add_child(func)
        for arg in (args or []):
            node.add_child(arg)
        return node

    @staticmethod
    def name(ident: str, **kwargs) -> CanonicalNode:
        return CanonicalNode(kind="Name", text=ident, **kwargs)

    @staticmethod
    def attribute(value: CanonicalNode, attr: str, **kwargs) -> CanonicalNode:
        node = CanonicalNode(kind="Attribute", text=attr, **kwargs)
        node.add_child(value)
        return node

    @staticmethod
    def literal(val: Any, raw_text: Optional[str] = None, **kwargs) -> CanonicalNode:
        txt = raw_text if raw_text is not None else str(val)
        return CanonicalNode(kind="Literal", text=txt, attributes={"value": val}, **kwargs)

    @staticmethod
    def assign(target: CanonicalNode, value: CanonicalNode, **kwargs) -> CanonicalNode:
        node = CanonicalNode(kind="Assign", **kwargs)
        node.add_child(target)
        node.add_child(value)
        return node

    @staticmethod
    def metavariable(name: str, **kwargs) -> CanonicalNode:
        return CanonicalNode(kind="Metavariable", text=name, **kwargs)

    @staticmethod
    def ellipsis(**kwargs) -> CanonicalNode:
        return CanonicalNode(kind="Ellipsis", text="...", **kwargs)
