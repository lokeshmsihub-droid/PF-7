"""
IaC Policy Solver Operators.
Native implementation of solver architecture.
Provides declarative operator execution for attribute, collection, regex, and network conditions.
"""
import ipaddress
import re
from typing import Any, List, Set, Union


class IaCOperator:
    """Registry and executor of declarative condition operators."""

    @classmethod
    def evaluate(cls, operator: str, actual: Any, expected: Any) -> bool:
        op = operator.lower().strip()
        method_name = f"_op_{op}"
        handler = getattr(cls, method_name, None)
        if handler:
            return handler(actual, expected)
        # Default fallback to equality
        return actual == expected

    # --- Equality Operators ---

    @staticmethod
    def _op_equals(actual: Any, expected: Any) -> bool:
        return actual == expected

    @staticmethod
    def _op_not_equals(actual: Any, expected: Any) -> bool:
        return actual != expected

    @staticmethod
    def _op_equals_ignore_case(actual: Any, expected: Any) -> bool:
        if actual is None or expected is None:
            return actual == expected
        return str(actual).lower() == str(expected).lower()

    @staticmethod
    def _op_not_equals_ignore_case(actual: Any, expected: Any) -> bool:
        if actual is None or expected is None:
            return actual != expected
        return str(actual).lower() != str(expected).lower()

    # --- Pattern & String Operators ---

    @staticmethod
    def _op_contains(actual: Any, expected: Any) -> bool:
        if actual is None:
            return False
        if isinstance(actual, (list, set, tuple)):
            return expected in actual
        return str(expected) in str(actual)

    @staticmethod
    def _op_not_contains(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_contains(actual, expected)

    @staticmethod
    def _op_starts_with(actual: Any, expected: Any) -> bool:
        if actual is None or expected is None:
            return False
        return str(actual).startswith(str(expected))

    @staticmethod
    def _op_not_starts_with(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_starts_with(actual, expected)

    @staticmethod
    def _op_ends_with(actual: Any, expected: Any) -> bool:
        if actual is None or expected is None:
            return False
        return str(actual).endswith(str(expected))

    @staticmethod
    def _op_not_ends_with(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_ends_with(actual, expected)

    @staticmethod
    def _op_regex_match(actual: Any, expected: Any) -> bool:
        if actual is None or not expected:
            return False
        try:
            return bool(re.search(str(expected), str(actual)))
        except re.error:
            return False

    @staticmethod
    def _op_not_regex_match(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_regex_match(actual, expected)

    # Alias for backward compatibility
    _op_regex = _op_regex_match

    # --- Existence & Nullability Operators ---

    @staticmethod
    def _op_exists(actual: Any, expected: Any = None) -> bool:
        return actual is not None

    @staticmethod
    def _op_not_exists(actual: Any, expected: Any = None) -> bool:
        return actual is None

    @staticmethod
    def _op_is_empty(actual: Any, expected: Any = None) -> bool:
        if actual is None:
            return True
        if isinstance(actual, (str, list, dict, set, tuple)):
            return len(actual) == 0
        return False

    @staticmethod
    def _op_is_not_empty(actual: Any, expected: Any = None) -> bool:
        return not IaCOperator._op_is_empty(actual, expected)

    @staticmethod
    def _op_is_true(actual: Any, expected: Any = None) -> bool:
        if isinstance(actual, bool):
            return actual is True
        return str(actual).lower() in ("true", "1", "yes")

    @staticmethod
    def _op_is_false(actual: Any, expected: Any = None) -> bool:
        if isinstance(actual, bool):
            return actual is False
        return str(actual).lower() in ("false", "0", "no")

    # --- Comparison & Numeric Operators ---

    @staticmethod
    def _to_float(val: Any) -> Union[float, None]:
        try:
            return float(val)
        except (ValueError, TypeError):
            return None

    @classmethod
    def _op_greater_than(cls, actual: Any, expected: Any) -> bool:
        a, e = cls._to_float(actual), cls._to_float(expected)
        return (a is not None and e is not None) and (a > e)

    @classmethod
    def _op_greater_than_or_equal(cls, actual: Any, expected: Any) -> bool:
        a, e = cls._to_float(actual), cls._to_float(expected)
        return (a is not None and e is not None) and (a >= e)

    @classmethod
    def _op_less_than(cls, actual: Any, expected: Any) -> bool:
        a, e = cls._to_float(actual), cls._to_float(expected)
        return (a is not None and e is not None) and (a < e)

    @classmethod
    def _op_less_than_or_equal(cls, actual: Any, expected: Any) -> bool:
        a, e = cls._to_float(actual), cls._to_float(expected)
        return (a is not None and e is not None) and (a <= e)

    # --- Collection & Range Operators ---

    @staticmethod
    def _op_in(actual: Any, expected: Any) -> bool:
        if isinstance(expected, (list, set, tuple)):
            return actual in expected
        if isinstance(expected, str):
            return str(actual) in expected
        return False

    @staticmethod
    def _op_not_in(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_in(actual, expected)

    # Aliases
    _op_within = _op_in
    _op_not_within = _op_not_in

    @staticmethod
    def _op_subset(actual: Any, expected: Any) -> bool:
        if not isinstance(actual, (list, set, tuple)) or not isinstance(expected, (list, set, tuple)):
            return False
        return set(actual).issubset(set(expected))

    @staticmethod
    def _op_not_subset(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_subset(actual, expected)

    @staticmethod
    def _op_intersects(actual: Any, expected: Any) -> bool:
        if not isinstance(actual, (list, set, tuple)) or not isinstance(expected, (list, set, tuple)):
            return False
        return bool(set(actual).intersection(set(expected)))

    @staticmethod
    def _op_not_intersects(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_intersects(actual, expected)

    @staticmethod
    def _op_range_includes(actual: Any, expected: Any) -> bool:
        """Checks if numeric actual is within [low, high] specified by expected."""
        try:
            val = float(actual)
            if isinstance(expected, (list, tuple)) and len(expected) == 2:
                return float(expected[0]) <= val <= float(expected[1])
        except (ValueError, TypeError):
            pass
        return False

    @staticmethod
    def _op_range_not_includes(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_range_includes(actual, expected)

    # --- Length Operators ---

    @staticmethod
    def _op_length_equals(actual: Any, expected: Any) -> bool:
        try:
            return len(actual) == int(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _op_length_not_equals(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_length_equals(actual, expected)

    @staticmethod
    def _op_length_greater_than(actual: Any, expected: Any) -> bool:
        try:
            return len(actual) > int(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _op_length_greater_than_or_equal(actual: Any, expected: Any) -> bool:
        try:
            return len(actual) >= int(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _op_length_less_than(actual: Any, expected: Any) -> bool:
        try:
            return len(actual) < int(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _op_length_less_than_or_equal(actual: Any, expected: Any) -> bool:
        try:
            return len(actual) <= int(expected)
        except (TypeError, ValueError):
            return False

    # --- Network / CIDR Operators ---

    @staticmethod
    def _op_cidr_range_subset(actual: Any, expected: Any) -> bool:
        """Checks if actual CIDR (e.g. '10.0.1.0/24') is a subnet of expected ('10.0.0.0/16')."""
        try:
            act_net = ipaddress.ip_network(str(actual), strict=False)
            exp_net = ipaddress.ip_network(str(expected), strict=False)
            return act_net.subnet_of(exp_net)
        except (ValueError, AttributeError):
            return False

    @staticmethod
    def _op_cidr_range_not_subset(actual: Any, expected: Any) -> bool:
        return not IaCOperator._op_cidr_range_subset(actual, expected)
