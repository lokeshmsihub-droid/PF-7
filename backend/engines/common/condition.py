"""
Unified Condition System Base.
Every capability condition inherits from BaseCondition and validates its input schema.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from app.models.canonical_finding import Severity, Confidence, Capability


@dataclass
class BaseCondition(ABC):
    condition_id: str
    title: str
    description: str
    capability: Capability
    severity: Severity = Severity.HIGH
    confidence: Confidence = Confidence.HIGH
    cwe: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    remediation: str = ""

    @abstractmethod
    def evaluate(self, context: Any) -> List[Dict[str, Any]]:
        """Evaluate condition against context and return raw detection hits."""
        pass
