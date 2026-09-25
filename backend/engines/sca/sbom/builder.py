"""
SBOM Builder and Assembly Service.
Builds standardized software bills of materials in CycloneDX, SPDX, and native formats.
"""
from typing import Any, Dict, List
from ..components.models import CanonicalComponent, ComponentRelationship
from .cyclonedx import CycloneDXSerializer
from .spdx import SPDXSerializer


class SBOMBuilder:
    """Assembles and formats SBOMs from canonical components."""

    @classmethod
    def build_cyclonedx(
        cls,
        components: List[CanonicalComponent],
        relationships: List[ComponentRelationship] = None,
        target_name: str = "workspace",
    ) -> Dict[str, Any]:
        return CycloneDXSerializer.serialize(components, relationships, target_name)

    @classmethod
    def build_spdx(
        cls,
        components: List[CanonicalComponent],
        relationships: List[ComponentRelationship] = None,
        document_name: str = "workspace",
    ) -> Dict[str, Any]:
        return SPDXSerializer.serialize(components, relationships, document_name)
