"""
SPDX 2.3 JSON SBOM Serializer.
Produces valid SPDX 2.3 documents from canonical software components.
"""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from ..components.models import CanonicalComponent, ComponentRelationship


class SPDXSerializer:
    """Serializes canonical components into SPDX 2.3 JSON format."""

    @classmethod
    def serialize(
        cls,
        components: List[CanonicalComponent],
        relationships: List[ComponentRelationship] = None,
        document_name: str = "application",
    ) -> Dict[str, Any]:
        relationships = relationships or []
        doc_namespace = f"https://spdx.org/spdxdocs/{document_name}-{uuid.uuid4()}"
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        spdx_packages = []
        spdx_relationships = []

        root_spdx_id = "SPDXRef-RootPackage"
        spdx_packages.append({
            "SPDXID": root_spdx_id,
            "name": document_name,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        })

        for idx, comp in enumerate(components, start=1):
            pkg_spdx_id = f"SPDXRef-Package-{comp.ecosystem}-{comp.name.replace('/', '-')}-{idx}"
            pkg_entry = {
                "SPDXID": pkg_spdx_id,
                "name": comp.name,
                "versionInfo": comp.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": comp.purl,
                    }
                ],
            }
            if comp.licenses:
                pkg_entry["licenseConcluded"] = comp.licenses[0]
                pkg_entry["licenseDeclared"] = comp.licenses[0]
            else:
                pkg_entry["licenseConcluded"] = "NOASSERTION"
                pkg_entry["licenseDeclared"] = "NOASSERTION"

            spdx_packages.append(pkg_entry)

            # Link to root
            spdx_relationships.append({
                "spdxElementId": root_spdx_id,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": pkg_spdx_id,
            })

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": document_name,
            "documentNamespace": doc_namespace,
            "creationInfo": {
                "created": created,
                "creators": ["Tool: NativeSCAEngine-2.0.0", "Organization: Antigravity"],
            },
            "packages": spdx_packages,
            "relationships": spdx_relationships,
        }
