"""
Native SBOM Engine.
Platform-owned implementation reverse-engineered from native cataloger architecture.
Discovers manifest files across 7 ecosystems, extracts component inventories, and builds standardized CycloneDX & SPDX SBOMs.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult
from engines.sca.catalogers.registry import CatalogerRegistry
from engines.sca.sbom.builder import SBOMBuilder
from engines.sca.source.resolver import FileResolver
from engines.sbom.usage_analyzer import PackageUsageAnalyzer


class NativeSBOMEngine(NativeSecurityEngine):
    """
    Native SBOM Engine discovering components across ecosystems and producing CycloneDX/SPDX SBOMs.
    """

    @property
    def engine_name(self) -> str:
        return "NativeSBOMEngine"

    @property
    def capability(self) -> str:
        return Capability.SBOM.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if repository contains recognized package manifests."""
        manifests = repository_profile.get("manifests", [])
        return len(manifests) > 0

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace manifests and construct complete SBOM."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        resolver = FileResolver(str(base_path))
        components, relationships, errors = CatalogerRegistry.run_cataloging(resolver)

        for err in errors:
            result.errors.append(f"[{err.cataloger_name}] {err.file_path}: {err.message}")

        result.items_scanned = len(components)
        raw_components = [c.to_dict() for c in components]

        # Run static package usage & reachability analysis
        if scan_plan and scan_plan.get("skip_usage_analysis"):
            result.raw_findings = raw_components
            package_metrics = {}
        else:
            enriched_components, package_metrics = PackageUsageAnalyzer.analyze_workspace(
                workspace_path=str(base_path),
                components=raw_components,
                relationships=relationships,
            )
            result.raw_findings = enriched_components

        # Generate CycloneDX and SPDX SBOM models
        cdx_doc = SBOMBuilder.build_cyclonedx(components, relationships, target_name=base_path.name)
        spdx_doc = SBOMBuilder.build_spdx(components, relationships, document_name=base_path.name)

        result.extra_metadata["cyclonedx"] = cdx_doc
        result.extra_metadata["spdx"] = spdx_doc
        result.extra_metadata["components_count"] = len(components)
        result.extra_metadata["relationships_count"] = len(relationships)
        result.extra_metadata["package_metrics"] = package_metrics

        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert discovered components into informational canonical inventory findings."""
        findings: List[CanonicalFinding] = []
        for raw in raw_result.raw_findings:
            locs = raw.get("locations", [])
            loc_path = locs[0]["file_path"] if locs and isinstance(locs[0], dict) else "unknown"
            name = raw["name"]
            ver = raw["version"]
            purl = raw.get("purl", f"pkg:{raw['ecosystem']}/{name}@{ver}")

            finding = CanonicalFinding(
                condition_id=f"SBOM-PKG-{raw['ecosystem'].upper()}-{name.upper()}",
                capability=Capability.SBOM,
                title=f"Software Component Cataloged: {name}@{ver}",
                description=f"Dependency {name} version {ver} ({raw['ecosystem']}) discovered in software inventory.",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=loc_path,
                    start_line=1,
                    end_line=1,
                ),
                evidence=FindingEvidence(
                    snippet=f"{name}=={ver}",
                    matched_value=purl,
                    extra_metadata={
                        "purl": purl,
                        "dependencies": raw.get("dependencies", []),
                        "licenses": raw.get("licenses", []),
                    },
                ),
                tags=["SBOM", raw["ecosystem"], name],
            )
            findings.append(finding)

        return findings
