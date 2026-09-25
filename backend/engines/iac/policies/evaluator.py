"""
IaC Policy Evaluator Bridge.
Bridges legacy evaluate(rule, resource) call signature to the unified PolicyEvaluator engine.
Provides full backward compatibility while using the new operator and condition trees.
"""
from typing import Tuple
from ..models import Resource
from ..policy.condition import EvaluationState
from ..policy.evaluator import PolicyEvaluator as UnifiedPolicyEvaluator
from .schema import IaCRule


class PolicyEvaluator:
    """Bridges policy evaluation to the unified IaC policy evaluator."""

    @classmethod
    def evaluate(cls, rule: IaCRule, resource: Resource) -> Tuple[bool, str]:
        """
        Evaluates rule condition on the given resource.
        Returns: (passed: bool, rendered_cause: str).
        """
        # Format and resource type filtering
        if resource.format not in rule.applicable_formats:
            return True, ""
        if rule.resource_type != "*" and resource.type != rule.resource_type:
            return True, ""

        if not rule.condition:
            return True, ""

        result = UnifiedPolicyEvaluator.evaluate_resource(rule.condition, resource)

        if result.state == EvaluationState.PASS or result.state == EvaluationState.NOT_APPLICABLE:
            return True, ""

        if result.state == EvaluationState.UNKNOWN:
            # Per specification: UNKNOWN should not be treated as a false positive failure
            # For backward compatibility with binary pass/fail consumers, return True (suppressed from failure count)
            return True, ""

        return False, result.cause
