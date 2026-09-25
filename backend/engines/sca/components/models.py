"""
Canonical Software Component and Relationship Models.
Native software component and artifact model architecture.
Provides normalized component representation, locations, licenses, and relationships across all ecosystems.
"""
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional
import hashlib


@dataclass
class PackageLocation:
    """Represents a specific file or layer location where a component was identified."""
    file_path: str
    line_number: int = 1
    layer_id: Optional[str] = None
    access_path: Optional[str] = None
    annotations: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CanonicalComponent:
    """
    Platform-owned canonical software component.
    Native normalized package model; includes PURL, CPEs, multi-location evidence, and licenses.
    """
    name: str
    version: str
    ecosystem: str  # pypi, npm, golang, maven, debian, alpine, rpm
    package_type: str = "library"  # library, application, os, binary
    purl: str = ""
    cpes: List[str] = field(default_factory=list)
    locations: List[PackageLocation] = field(default_factory=list)
    direct: bool = True
    transitive: bool = False
    licenses: List[str] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    found_by: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    id: str = ""
    fingerprint: str = ""

    def __post_init__(self):
        if not self.id:
            raw_id = f"{self.ecosystem}:{self.name.lower()}:{self.version}"
            self.id = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]
        if not self.fingerprint:
            raw_fp = f"{self.ecosystem}:{self.name.lower()}:{self.version}:{self.purl}"
            self.fingerprint = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["locations"] = [loc.to_dict() if isinstance(loc, PackageLocation) else loc for loc in self.locations]
        return d


@dataclass
class ComponentRelationship:
    """Represents a directed link between two software components or between a component and a file."""
    source_id: str
    target_id: str
    relationship_type: str = "depends-on"  # depends-on, contains, evident-by, owned-by
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
