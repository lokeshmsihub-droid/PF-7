"""
Native SCA (Software Composition Analysis) Engine.
Platform-owned implementation combining native package cataloging with strict advisory matching.
Discovers software components across Python, npm, Go, Java, Debian, Alpine, and RPM ecosystems.
Decouples component inventory from security vulnerability counts.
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
from engines.sca.advisory import AdvisoryDatabase
from engines.sca.catalogers.registry import CatalogerRegistry
from engines.sca.components.models import CanonicalComponent
from engines.sca.source.resolver import FileResolver
from engines.sca.version import VersionComparator


class NativeSCAEngine(NativeSecurityEngine):
    """
    Native SCA Engine implementing native component discovery across 7 core ecosystems
    and correlating findings against a local advisory database.
    """

    def __init__(self, advisory_db: Optional[AdvisoryDatabase] = None):
        self.advisory_db = advisory_db or AdvisoryDatabase()

    @property
    def engine_name(self) -> str:
        return "NativeSCAEngine"

    @property
    def capability(self) -> str:
        return Capability.SCA.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if repository contains recognized package manifests, lockfiles, or OS databases."""
        manifests = repository_profile.get("manifests", [])
        languages = repository_profile.get("languages", [])
        if manifests or languages:
            return True
        return False

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace dependencies and match against vulnerability database."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        # 1. Resolve files and run native package catalogers
        resolver = FileResolver(str(base_path))
        components, relationships, errors = CatalogerRegistry.run_cataloging(resolver)

        for err in errors:
            result.errors.append(f"[{err.cataloger_name}] {err.file_path}: {err.message}")

        result.items_scanned = len(components)
        result.extra_metadata["components"] = [c.to_dict() for c in components]
        result.extra_metadata["inventory_count"] = len(components)
        result.extra_metadata["relationships_count"] = len(relationships)

        # 2. Correlate components against advisory database (with live OSV preloading & Intelligence DB)
        self.advisory_db.preload_components(components)
        seen_findings = set()
        for comp in components:
            # Check in-memory advisory database
            advisories = self.advisory_db.lookup(comp.ecosystem, comp.name, comp.version)
            for adv in advisories:
                if VersionComparator.is_vulnerable(comp.version, adv.vulnerable_versions, adv.patched_versions, ecosystem=comp.ecosystem):
                    loc = comp.locations[0] if comp.locations else None
                    file_path = loc.file_path if loc else "manifest"
                    line_no = loc.line_number if loc else 1

                    hit_key = (file_path, comp.name.lower(), adv.cve_id)
                    if hit_key in seen_findings:
                        continue
                    seen_findings.add(hit_key)

                    result.raw_findings.append({
                        "cve_id": adv.cve_id,
                        "package": comp.name,
                        "installed_version": comp.version,
                        "fixed_version": adv.fixed_version,
                        "severity": adv.severity,
                        "title": adv.title,
                        "description": adv.description,
                        "file_path": file_path,
                        "line_number": line_no,
                        "ecosystem": comp.ecosystem,
                        "purl": comp.purl,
                    })

        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw SCA vulnerability hits into canonical findings."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            pkg = raw["package"]
            ver = raw["installed_version"]
            fixed = raw["fixed_version"]
            cve = raw["cve_id"]
            purl = raw.get("purl", f"pkg:{raw['ecosystem']}/{pkg}@{ver}")
            line_no = raw.get("line_number", 1)

            finding = CanonicalFinding(
                condition_id=f"SCA-{cve}",
                capability=Capability.SCA,
                title=f"{cve}: {raw['title']}",
                description=raw["description"],
                severity=Severity(raw["severity"]),
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=raw["file_path"],
                    start_line=line_no,
                    end_line=line_no,
                ),
                evidence=FindingEvidence(
                    snippet=f"{pkg}=={ver}",
                    matched_value=f"{pkg}@{ver}",
                    extra_metadata={
                        "cve": cve,
                        "library": pkg,
                        "package": pkg,
                        "installed_version": ver,
                        "fixed_version": fixed,
                        "status": "fixed" if fixed else "affected",
                        "ecosystem": raw["ecosystem"],
                        "purl": purl,
                        "advisory_url": f"https://avd.aquasec.com/nvd/{cve.lower()}" if cve.startswith("CVE-") else f"https://github.com/advisories/{cve}",
                    },
                ),
                cwe=["CWE-1395"],  # Dependency on Vulnerable Third-Party Component
                cve=cve,
                remediation=f"Upgrade {pkg} from {ver} to {fixed} or higher to resolve {cve}.",
                tags=["SCA", raw["ecosystem"], pkg, cve],
            )
            findings.append(finding)

        return findings
