"""
Machine-Readable Security Applicability Condition Models.
Defines explicit, versioned criteria required for an SCA candidate finding
to be confirmed as a genuine vulnerability.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class SCAConditionRequirement(str, Enum):
    PACKAGE_IDENTITY_MATCH = "PACKAGE_IDENTITY_MATCH"
    ECOSYSTEM_MATCH = "ECOSYSTEM_MATCH"
    VERSION_RANGE_MATCH = "VERSION_RANGE_MATCH"
    WITHDRAWN_CHECK = "WITHDRAWN_CHECK"
    SOURCE_CONSISTENCY_CHECK = "SOURCE_CONSISTENCY_CHECK"
    PLATFORM_MATCH = "PLATFORM_MATCH"
    FUNCTION_SYMBOL_MATCH = "FUNCTION_SYMBOL_MATCH"


class ConditionStatus(str, Enum):
    DRAFT = "DRAFT"
    VALIDATING = "VALIDATING"
    APPROVED = "APPROVED"
    DEPRECATED = "DEPRECATED"


@dataclass
class SCACondition:
    """A versioned, machine-readable vulnerability applicability condition."""
    condition_id: str
    name: str
    version: str
    condition_type: str
    requirements: List[SCAConditionRequirement]
    unknown_behavior: str = "NEEDS_REVIEW"
    status: ConditionStatus = ConditionStatus.DRAFT
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_active(self) -> bool:
        return self.status == ConditionStatus.APPROVED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "condition_id": self.condition_id,
            "name": self.name,
            "version": self.version,
            "condition_type": self.condition_type,
            "requirements": [r.value for r in self.requirements],
            "unknown_behavior": self.unknown_behavior,
            "status": self.status.value,
            "description": self.description,
            "metadata": self.metadata,
        }
