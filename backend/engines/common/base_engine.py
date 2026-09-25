"""
Base Native Security Engine Contract.
All 7 native capabilities implement this common lifecycle.
"""
from abc import ABC, abstractmethod
from typing import Any, Dict, List
from app.models.canonical_finding import CanonicalFinding
from engines.common.result import RawEngineResult


class NativeSecurityEngine(ABC):
    @property
    @abstractmethod
    def engine_name(self) -> str:
        """Name of the engine (e.g. NativeSecretEngine, NativeSASTEngine)."""
        pass

    @property
    @abstractmethod
    def capability(self) -> str:
        """Capability type: SAST, SCA, SECRETS, IAC, CONTAINER, SBOM, DAST."""
        pass

    def initialize(self) -> None:
        """Initialize engine resources and condition registries."""
        pass

    def validate(self) -> bool:
        """Validate engine rules and internal dependencies."""
        return True

    @abstractmethod
    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Decide whether this engine applies to the profiled repository."""
        pass

    def prepare(self, workspace_path: str, scan_plan: Dict[str, Any]) -> None:
        """Prepare analysis targets in the workspace."""
        pass

    @abstractmethod
    def analyze(self, workspace_path: str, scan_plan: Dict[str, Any]) -> RawEngineResult:
        """Execute native security analysis and return raw results."""
        pass

    @abstractmethod
    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert engine-specific raw results into canonical security findings."""
        pass

    def cleanup(self) -> None:
        """Release any engine-held memory or caches."""
        pass

    def health_check(self) -> bool:
        """Engine readiness health check."""
        return True
