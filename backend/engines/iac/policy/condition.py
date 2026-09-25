"""
IaC Policy Evaluation States, Trace, and Condition Models.
Defines compliance evaluation outcomes, breadcrumb traces, and unresolved variable models.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class EvaluationState(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class UnknownValue:
    """Represents a value that could not be statically resolved (e.g. dynamic variable)."""
    expression: str
    reason: str = "Unresolved variable or dynamic reference"

    def __str__(self) -> str:
        return f"<UNKNOWN: {self.expression}>"


@dataclass
class EvaluationTrace:
    """Step-by-step derivation breadcrumbs for IaC attribute resolution."""
    expression: str
    resolved_value: Any
    origin_file: str = ""
    origin_line: int = 0
    derivation_steps: List[str] = field(default_factory=list)


@dataclass
class EvaluationResult:
    """Structured outcome of an IaC policy evaluation."""
    state: EvaluationState
    cause: str = ""
    unresolved_reason: str = ""
    trace: Optional[EvaluationTrace] = None
    related_resources: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.state == EvaluationState.PASS

    @property
    def failed(self) -> bool:
        return self.state == EvaluationState.FAIL

    @property
    def is_unknown(self) -> bool:
        return self.state == EvaluationState.UNKNOWN


@dataclass
class LeafCondition:
    """Single attribute condition."""
    field: str
    operator: str = "equals"
    value: Any = None
    fail_if: bool = False
