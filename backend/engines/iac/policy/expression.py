"""
IaC Policy Expression Trees.
Supports composite boolean logic (AND, OR, NOT), leaf attribute conditions, and resource solvers.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union
from .condition import LeafCondition


@dataclass
class ConditionNode:
    """A node in a policy condition expression tree."""
    operator: str = "leaf"  # 'and', 'or', 'not', 'leaf', 'resource'
    leaf: Optional[LeafCondition] = None
    children: List["ConditionNode"] = field(default_factory=list)
    resource_type: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConditionNode":
        """Parses declarative dictionary into ConditionNode expression tree."""
        if not data:
            return cls(operator="leaf", leaf=LeafCondition(field="", operator="exists"))

        # Composite AND
        if "and" in data and isinstance(data["and"], list):
            return cls(
                operator="and",
                children=[cls.from_dict(child) for child in data["and"]],
            )

        # Composite OR
        if "or" in data and isinstance(data["or"], list):
            return cls(
                operator="or",
                children=[cls.from_dict(child) for child in data["or"]],
            )

        # Composite NOT
        if "not" in data:
            not_val = data["not"]
            child = cls.from_dict(not_val) if isinstance(not_val, dict) else cls(operator="leaf")
            return cls(operator="not", children=[child])

        # Resource Existence Check
        if data.get("type") == "resource":
            return cls(
                operator="resource",
                resource_type=data.get("resource_type"),
                leaf=LeafCondition(
                    field="id",
                    operator=data.get("operator", "exists"),
                    value=data.get("value"),
                ),
            )

        # Leaf Attribute Condition (supports both 'field' and 'attribute' keys)
        field_name = data.get("field") or data.get("attribute", "")
        op = data.get("operator", "equals")
        val = data.get("value")
        fail_if = data.get("fail_if", False)

        return cls(
            operator="leaf",
            leaf=LeafCondition(
                field=field_name,
                operator=op,
                value=val,
                fail_if=fail_if,
            ),
        )
