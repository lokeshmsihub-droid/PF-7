"""
SBOM Component and Graph Model.
Standardized software bill of materials data model compliant with CycloneDX & SPDX conventions.
"""
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


@dataclass
class SBOMComponent:
    name: str
    version: str
    ecosystem: str  # pypi, npm, golang, etc.
    purl: str = ""
    cpe: Optional[str] = None
    direct: bool = True
    locations: List[str] = field(default_factory=list)
    licenses: List[str] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.purl:
            self.purl = f"pkg:{self.ecosystem}/{self.name}@{self.version}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SBOM:
    bom_format: str = "CycloneDX"
    spec_version: str = "1.5"
    components: List[SBOMComponent] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bomFormat": self.bom_format,
            "specVersion": self.spec_version,
            "components": [c.to_dict() for c in self.components],
            "metadata": self.metadata,
        }
