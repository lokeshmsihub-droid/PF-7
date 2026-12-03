"""
Version Comparison Engine for SCA.
Implements ecosystem-aware version comparison and constraint evaluation
delegating to specialized ecosystem evaluators (npm SemVer, Python PEP 440,
Go modules, Maven, Cargo, etc.) while maintaining backward compatibility.
"""
from typing import List, Optional, Tuple

from engines.sca.version_evaluators import get_version_evaluator


class VersionComparator:
    """
    Ecosystem-aware version comparator.
    Delegates comparison and constraint satisfaction to ecosystem-specific evaluators.
    """

    @staticmethod
    def compare_versions(v1: str, v2: str, ecosystem: str = "generic") -> int:
        """
        Compare two versions in given ecosystem.
        Returns:
            -1 if v1 < v2
             0 if v1 == v2
             1 if v1 > v2
        """
        evaluator = get_version_evaluator(ecosystem)
        return evaluator.compare(v1, v2)

    @staticmethod
    def satisfies_constraint(version: str, constraint: str, ecosystem: str = "generic") -> bool:
        """Check if version satisfies a constraint expression in given ecosystem."""
        evaluator = get_version_evaluator(ecosystem)
        return evaluator.satisfies(version, constraint)

    @staticmethod
    def is_in_range(
        version: str,
        introduced: Optional[str] = None,
        fixed: Optional[str] = None,
        last_affected: Optional[str] = None,
        ecosystem: str = "generic",
    ) -> bool:
        """Evaluate if version falls within introduced <= version < fixed or <= last_affected."""
        evaluator = get_version_evaluator(ecosystem)
        return evaluator.is_in_range(version, introduced=introduced, fixed=fixed, last_affected=last_affected)

    @staticmethod
    def is_vulnerable(
        current_version: str,
        vulnerable_constraints: List[str],
        patched_constraints: Optional[List[str]] = None,
        ecosystem: str = "generic",
    ) -> bool:
        """
        Resolution logic:
        Vulnerable if matches any vulnerable_constraint AND does not match any patched_constraint.
        """
        evaluator = get_version_evaluator(ecosystem)

        # 1. Check if patched
        if patched_constraints:
            for patch in patched_constraints:
                if evaluator.satisfies(current_version, patch):
                    return False

        # 2. Check if vulnerable
        for vuln in vulnerable_constraints:
            if evaluator.satisfies(current_version, vuln):
                return True

        return False
