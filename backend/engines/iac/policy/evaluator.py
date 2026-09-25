"""
Structured IaC Policy Evaluator.
Executes declarative condition trees against normalized Resource objects with native solver parity.
Explicitly manages PASS, FAIL, UNKNOWN, and SKIPPED states.
"""
from typing import Any, Dict, List, Optional, Tuple

from ..models import Resource
from .condition import EvaluationResult, EvaluationState, EvaluationTrace, LeafCondition, UnknownValue
from .expression import ConditionNode
from .operator import IaCOperator


class PolicyEvaluator:
    """Evaluates declarative condition trees on normalized resources."""

    @classmethod
    def evaluate_resource(
        cls,
        condition_data: Dict[str, Any],
        resource: Resource,
    ) -> EvaluationResult:
        """Evaluates condition data dict on resource and returns EvaluationResult."""
        node = ConditionNode.from_dict(condition_data)
        return cls._eval_node(node, resource)

    @classmethod
    def _eval_node(cls, node: ConditionNode, resource: Resource) -> EvaluationResult:
        if node.operator == "and":
            return cls._eval_and(node.children, resource)
        elif node.operator == "or":
            return cls._eval_or(node.children, resource)
        elif node.operator == "not":
            return cls._eval_not(node.children, resource)
        elif node.operator == "leaf" and node.leaf:
            return cls._eval_leaf(node.leaf, resource)
        elif node.operator == "resource":
            return cls._eval_resource_condition(node, resource)

        return EvaluationResult(state=EvaluationState.PASS)

    @classmethod
    def _eval_and(cls, children: List[ConditionNode], resource: Resource) -> EvaluationResult:
        has_unknown = False
        unknown_reason = ""
        causes = []

        for child in children:
            res = cls._eval_node(child, resource)
            if res.state == EvaluationState.FAIL:
                return res
            if res.state == EvaluationState.UNKNOWN:
                has_unknown = True
                unknown_reason = res.unresolved_reason
            if res.cause:
                causes.append(res.cause)

        if has_unknown:
            return EvaluationResult(
                state=EvaluationState.UNKNOWN,
                unresolved_reason=unknown_reason,
            )

        return EvaluationResult(state=EvaluationState.PASS, cause="; ".join(causes))

    @classmethod
    def _eval_or(cls, children: List[ConditionNode], resource: Resource) -> EvaluationResult:
        has_unknown = False
        unknown_reason = ""
        failed_causes = []

        for child in children:
            res = cls._eval_node(child, resource)
            if res.state == EvaluationState.PASS:
                return res
            if res.state == EvaluationState.UNKNOWN:
                has_unknown = True
                unknown_reason = res.unresolved_reason
            if res.cause:
                failed_causes.append(res.cause)

        if has_unknown:
            return EvaluationResult(
                state=EvaluationState.UNKNOWN,
                unresolved_reason=unknown_reason,
            )

        return EvaluationResult(
            state=EvaluationState.FAIL,
            cause="None of the OR conditions were satisfied: " + "; ".join(failed_causes),
        )

    @classmethod
    def _eval_not(cls, children: List[ConditionNode], resource: Resource) -> EvaluationResult:
        if not children:
            return EvaluationResult(state=EvaluationState.PASS)
        child_res = cls._eval_node(children[0], resource)
        if child_res.state == EvaluationState.UNKNOWN:
            return child_res
        if child_res.state == EvaluationState.PASS:
            return EvaluationResult(state=EvaluationState.FAIL, cause=f"NOT condition failed: {child_res.cause}")
        return EvaluationResult(state=EvaluationState.PASS)

    @classmethod
    def _eval_leaf(cls, leaf: LeafCondition, resource: Resource) -> EvaluationResult:
        field_path = leaf.field
        actual_val = resource.get_attribute(field_path)

        # Check for unresolved dynamic variables
        if isinstance(actual_val, UnknownValue):
            return EvaluationResult(
                state=EvaluationState.UNKNOWN,
                unresolved_reason=f"Value depends on unresolved variable or expression '{actual_val.expression}'",
                trace=EvaluationTrace(
                    expression=actual_val.expression,
                    resolved_value=str(actual_val),
                    origin_file=resource.file_path,
                    origin_line=resource.start_line,
                ),
            )

        condition_matched = IaCOperator.evaluate(leaf.operator, actual_val, leaf.value)

        # fail_if=True: condition match means FAILURE
        # fail_if=False: condition match means SUCCESS
        if leaf.fail_if:
            passed = not condition_matched
        else:
            passed = condition_matched

        if passed:
            return EvaluationResult(state=EvaluationState.PASS)

        # Render failure cause
        cause = cls._render_cause(field_path, actual_val, leaf.operator, leaf.value)
        return EvaluationResult(state=EvaluationState.FAIL, cause=cause)

    @classmethod
    def _eval_resource_condition(cls, node: ConditionNode, resource: Resource) -> EvaluationResult:
        # Evaluates existence on resource itself
        if node.resource_type and node.resource_type != "*" and resource.type != node.resource_type:
            return EvaluationResult(state=EvaluationState.NOT_APPLICABLE)
        return EvaluationResult(state=EvaluationState.PASS)

    @staticmethod
    def _render_cause(field_path: str, actual: Any, operator: str, expected: Any) -> str:
        if actual is None:
            return f"Missing required property: '{field_path}'"
        return f"{field_path} = {repr(actual)}"
