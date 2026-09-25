"""
Base Cataloger Interface and Results.
Native base package cataloger.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Protocol, runtime_checkable
from ..components.models import CanonicalComponent, ComponentRelationship
from ..source.resolver import FileResolver


@dataclass
class CatalogError:
    cataloger_name: str
    file_path: str
    message: str


@dataclass
class CatalogResult:
    """Outcome of a single cataloger run."""
    components: List[CanonicalComponent] = field(default_factory=list)
    relationships: List[ComponentRelationship] = field(default_factory=list)
    errors: List[CatalogError] = field(default_factory=list)


@runtime_checkable
class Cataloger(Protocol):
    """Protocol for an ecosystem-specific package cataloger."""
    name: str
    ecosystems: List[str]

    def applicable(self, resolver: FileResolver) -> bool:
        """Determines if this cataloger has relevant files in the target source."""
        ...

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        """Discovers components and dependency relationships from the source."""
        ...
