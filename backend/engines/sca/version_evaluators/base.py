"""
Abstract base class for ecosystem-specific version evaluators.
"""
from abc import ABC, abstractmethod
from typing import List, Optional


class BaseVersionEvaluator(ABC):
    """Base interface for all ecosystem version comparators."""

    @abstractmethod
    def compare(self, v1: str, v2: str) -> int:
        """
        Compare two versions in this ecosystem.
        Returns:
            -1 if v1 < v2
             0 if v1 == v2
             1 if v1 > v2
        """
        pass

    @abstractmethod
    def satisfies(self, version: str, constraint: str) -> bool:
        """
        Check if a version satisfies a constraint expression in this ecosystem.
        (e.g., '<1.7.4', '>=1.0.0, <2.0.0', '^1.2.3', '~1.2.0')
        """
        pass

    def is_in_range(
        self,
        version: str,
        introduced: Optional[str] = None,
        fixed: Optional[str] = None,
        last_affected: Optional[str] = None,
    ) -> bool:
        """
        Evaluate if version is within the range:
        introduced <= version < fixed (or version <= last_affected).
        """
        if not version or version.strip() in {"", "*", "latest", "unknown", "undefined"}:
            return False

        # 1. Lower bound (introduced)
        if introduced and introduced.strip() not in {"", "0", "0.0.0"}:
            if self.compare(version, introduced.strip()) < 0:
                return False

        # 2. Upper bound (fixed - exclusive)
        if fixed and fixed.strip():
            if self.compare(version, fixed.strip()) >= 0:
                return False

        # 3. Upper bound (last_affected - inclusive)
        if last_affected and last_affected.strip():
            if self.compare(version, last_affected.strip()) > 0:
                return False

        return True
