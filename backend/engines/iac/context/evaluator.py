"""
IaC Context and Reference Evaluator.
Native implementation of Terraform context and declarative variable evaluation.
Resolves variable values, locals, and cross-resource attribute references.
Captures unresolved dynamic references as UnknownValue to prevent false compliance failures.
"""
from typing import Any, Dict, List, Optional, Set
from ..models import Resource
from ..policy.condition import UnknownValue


class ContextEvaluator:
    """Manages evaluation context and resolves variables/references across resources."""

    def __init__(self):
        self.variables: Dict[str, Any] = {}
        self.locals: Dict[str, Any] = {}
        self.resource_outputs: Dict[str, Dict[str, Any]] = {}
        self.unknown_values: Set[str] = set()

    def set_variable(self, name: str, value: Any):
        self.variables[name] = value

    def set_local(self, name: str, value: Any):
        self.locals[name] = value

    def register_resource(self, res: Resource):
        self.resource_outputs[res.id] = dict(res.attributes)

    def resolve_value(self, raw_val: Any) -> Any:
        """Resolves variable and local references e.g. 'var.public' or 'local.encryption'."""
        if not isinstance(raw_val, str):
            return raw_val

        # var.<name>
        if raw_val.startswith("var."):
            var_name = raw_val[4:]
            if var_name in self.variables:
                return self.variables[var_name]
            self.unknown_values.add(raw_val)
            return UnknownValue(expression=raw_val, reason=f"Unresolved variable '{var_name}'")

        # local.<name>
        if raw_val.startswith("local."):
            local_name = raw_val[6:]
            if local_name in self.locals:
                return self.locals[local_name]
            self.unknown_values.add(raw_val)
            return UnknownValue(expression=raw_val, reason=f"Unresolved local '{local_name}'")

        return raw_val

    def resolve_resource_attributes(self, resource: Resource) -> Resource:
        """Substitutes resolved variable values into resource attributes."""
        resolved_attrs: Dict[str, Any] = {}
        for k, v in resource.attributes.items():
            resolved_attrs[k] = self.resolve_value(v)
        resource.attributes = resolved_attrs
        return resource
