"""
Security Condition Registry.
Maintains versioned, approved machine-readable SCA conditions.
"""
from typing import Dict, List, Optional
from engines.sca.conditions.models import ConditionStatus, SCACondition, SCAConditionRequirement


class SCAConditionRegistry:
    """Registry for managing and retrieving approved SCA conditions."""

    _conditions: Dict[str, SCACondition] = {}

    @classmethod
    def register(cls, condition: SCACondition) -> None:
        cls._conditions[condition.condition_id] = condition

    @classmethod
    def get(cls, condition_id: str) -> Optional[SCACondition]:
        return cls._conditions.get(condition_id)

    @classmethod
    def list_approved(cls) -> List[SCACondition]:
        return [c for c in cls._conditions.values() if c.status == ConditionStatus.APPROVED]

    @classmethod
    def initialize_defaults(cls) -> None:
        """Register the platform baseline conditions."""
        defaults = [
            SCACondition(
                condition_id="SCA-COND-PKG-IDENTITY-001",
                name="Exact Package Identity Match",
                version="1.0.0",
                condition_type="PACKAGE_IDENTITY",
                requirements=[
                    SCAConditionRequirement.ECOSYSTEM_MATCH,
                    SCAConditionRequirement.PACKAGE_IDENTITY_MATCH,
                ],
                unknown_behavior="NEEDS_REVIEW",
                status=ConditionStatus.APPROVED,
                description="Validates ecosystem and package name match canonical package identity.",
            ),
            SCACondition(
                condition_id="SCA-COND-RANGE-001",
                name="Authoritative Affected Range Match",
                version="1.0.0",
                condition_type="VERSION_RANGE",
                requirements=[
                    SCAConditionRequirement.ECOSYSTEM_MATCH,
                    SCAConditionRequirement.PACKAGE_IDENTITY_MATCH,
                    SCAConditionRequirement.VERSION_RANGE_MATCH,
                ],
                unknown_behavior="NEEDS_REVIEW",
                status=ConditionStatus.APPROVED,
                description="Validates installed package version strictly satisfies authoritative affected range.",
            ),
            SCACondition(
                condition_id="SCA-COND-WITHDRAWN-001",
                name="Advisory Withdrawn / Rejected Check",
                version="1.0.0",
                condition_type="ADVISORY_STATUS",
                requirements=[
                    SCAConditionRequirement.WITHDRAWN_CHECK,
                ],
                unknown_behavior="NEEDS_REVIEW",
                status=ConditionStatus.APPROVED,
                description="Verifies the advisory is not rejected, withdrawn, or superseded.",
            ),
            SCACondition(
                condition_id="SCA-COND-CONSENSUS-001",
                name="Multi-Source Range Consistency Check",
                version="1.0.0",
                condition_type="SOURCE_CONSISTENCY",
                requirements=[
                    SCAConditionRequirement.SOURCE_CONSISTENCY_CHECK,
                ],
                unknown_behavior="NEEDS_REVIEW",
                status=ConditionStatus.APPROVED,
                description="Verifies authoritative sources (CVE, OSV, GHSA) do not contradict affected ranges.",
            ),
        ]
        for cond in defaults:
            cls.register(cond)


# Initialize default conditions on load
SCAConditionRegistry.initialize_defaults()
