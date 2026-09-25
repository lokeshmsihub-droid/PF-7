"""
CycloneDX SBOM Serializer.
Produces valid CycloneDX 1.5/1.6 JSON specification documents from canonical components.
"""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from ..components.models import CanonicalComponent, ComponentRelationship


class CycloneDXSerializer:
    """Serializes canonical components and relationships into CycloneDX JSON format."""

    @classmethod
    def serialize(
        cls,
        components: List[CanonicalComponent],
        relationships: List[ComponentRelationship] = None,
        target_name: str = "application",
    ) -> Dict[str, Any]:
        relationships = relationships or []
        bom_serial = f"urn:uuid:{uuid.uuid4()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        cdx_components = []
        for comp in components:
            c_entry = {
                "type": comp.package_type if comp.package_type in ("library", "application", "operating-system") else "library",
                "bom-ref": comp.id,
                "name": comp.name,
                "version": comp.version,
                "purl": comp.purl,
            }
            if comp.cpes:
                c_entry["cpe"] = comp.cpes[0]
            if comp.licenses:
                c_entry["licenses"] = [{"license": {"name": lic}} for lic in comp.licenses]

            cdx_components.append(c_entry)

        # Build dependencies block
        dependencies = []
        # Group dependencies by source
        deps_by_source: Dict[str, List[str]] = {}
        for rel in relationships:
            if rel.relationship_type == "depends-on":
                if rel.source_id not in deps_by_source:
                    deps_by_source[rel.source_id] = []
                deps_by_source[rel.source_id].append(rel.target_id)

        for src, targets in deps_by_source.items():
            dependencies.append({
                "ref": src,
                "dependsOn": targets,
            })

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": bom_serial,
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": [
                    {
                        "vendor": "Antigravity",
                        "name": "NativeSCAEngine",
                        "version": "2.0.0",
                    }
                ],
                "component": {
                    "type": "application",
                    "name": target_name,
                },
            },
            "components": cdx_components,
            "dependencies": dependencies,
        }
