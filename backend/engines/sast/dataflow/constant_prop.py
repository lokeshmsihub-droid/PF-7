"""
Constant Propagation Engine.
Native implementation of Constant_propagation.ml.
Tracks literal constants assigned to identifiers.
"""
from typing import Any, Dict, Optional
from ..models import CanonicalNode


class ConstantPropagator:
    """Tracks known constant values assigned to variable names."""

    def __init__(self):
        self.constants: Dict[str, Any] = {}

    def record_assignment(self, target_node: CanonicalNode, value_node: CanonicalNode):
        """Records an assignment if target is an identifier and value is a literal."""
        if target_node.kind == "Name" and target_node.text:
            var_name = target_node.text
            if value_node.kind == "Literal":
                val = value_node.get_attr("value")
                if val is not None:
                    self.constants[var_name] = val
            elif value_node.kind == "Name" and value_node.text in self.constants:
                self.constants[var_name] = self.constants[value_node.text]

    def get_constant_value(self, var_name: str) -> Optional[Any]:
        return self.constants.get(var_name)

    def is_constant(self, var_name: str) -> bool:
        return var_name in self.constants
