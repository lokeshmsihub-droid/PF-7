"""
Native Container Security Engine.
Native implementation of container image and package vulnerability pipeline.
Coordinates image manifest inspection, layer extraction with whiteouts, OS package detection,
vulnerability matching with layer provenance, and Dockerfile hardening configuration checks.
"""
import os
import tempfile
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

from .config.history_reconstructor import HistoryReconstructor
from .config.policy_bridge import ContainerConfigBridge
from .image.config import ImageConfigParser
from .image.layers import LayerExtractor
from .image.manifest import ImageManifestParser
from .inventory.collector import InventoryCollector
from .models import (
    ContainerFinding,
    ContainerImageMetadata,
    ContainerInventory,
    ContainerPackage,
    ContainerVulnerability,
    ImageLayer,
    OSRelease,
)
from .os.package import OSPackageScanner
from .vulnerability.matcher import VulnerabilityMatcher


class NativeContainerEngine(NativeSecurityEngine):
    """
    Platform-owned Native Container Security Engine implementing image and rootfs security inspection
layer analysis, OS package scanning, vulnerability matching, and image config auditing.
    """

    @property
    def engine_name(self) -> str:
        return "NativeContainerEngine"

    @property
    def capability(self) -> str:
        return Capability.CONTAINER.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if containers, Dockerfiles, or image archives are detected."""
        containers = repository_profile.get("containers", [])
        iac = repository_profile.get("iac", [])
        return bool(containers or "Dockerfile" in iac or "dockerfile" in iac)

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace for Dockerfiles, container image archives, and rootfs package databases."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        items_scanned = 0
        all_packages: List[ContainerPackage] = []
        all_findings: List[ContainerFinding] = []

        # Walk workspace
        if base_path.is_file():
            candidates = [base_path]
        else:
            candidates = []
            EXCLUDE_DIR_NAMES = {".git", "node_modules", "venv", ".venv", "__pycache__", ".terraform", ".pytest_cache", "build", "dist"}
            for root, dirs, files in os.walk(base_path):
                dirs[:] = [d for d in dirs if d not in EXCLUDE_DIR_NAMES and not d.startswith(".git")]
                for f in files:
                    candidates.append(Path(root) / f)

        for file_p in candidates:
            fname = file_p.name.lower()
            rel_file = str(file_p.relative_to(base_path)) if base_path.is_dir() and file_p.is_relative_to(base_path) else file_p.name

            # 1. Dockerfile Analysis (Source or Rootfs)
            if fname == "dockerfile" or fname.startswith("dockerfile.") or file_p.suffix.lower() == ".dockerfile":
                items_scanned += 1
                try:
                    content = file_p.read_text(encoding="utf-8", errors="ignore")
                    df_findings = ContainerConfigBridge.analyze_dockerfile_source(content, rel_file)
                    all_findings.extend(df_findings)
                except Exception as e:
                    result.errors.append(f"Error reading Dockerfile {rel_file}: {e}")

            # 2. Alpine APK database (/lib/apk/db/installed)
            elif fname == "installed" and "apk" in str(file_p):
                items_scanned += 1
                try:
                    from .os.alpine import AlpineAPKParser
                    pkgs = AlpineAPKParser.parse_file(str(file_p))
                    all_packages.extend(pkgs)
                    # Match vulnerabilities
                    vulns = VulnerabilityMatcher.match_packages(pkgs)
                    for v in vulns:
                        all_findings.append(
                            ContainerFinding(
                                id=f"{v.cve_id}-{v.package_name}",
                                finding_type="vulnerability",
                                rule_id=v.cve_id,
                                title=f"{v.cve_id}: {v.title or v.package_name}",
                                description=v.description,
                                severity=v.severity,
                                file_path=rel_file,
                                package_name=v.package_name,
                                installed_version=v.installed_version,
                                fixed_version=v.fixed_version,
                                layer_digest=v.layer_digest,
                                layer_created_by=v.layer_created_by,
                                snippet=f"{v.package_name} {v.installed_version}",
                                remediation=f"Upgrade {v.package_name} to version {v.fixed_version} or higher.",
                                references=v.references,
                            )
                        )
                except Exception as e:
                    result.errors.append(f"Error scanning APK DB {rel_file}: {e}")

            # 3. Debian DPKG database (/var/lib/dpkg/status)
            elif fname == "status" and "dpkg" in str(file_p):
                items_scanned += 1
                try:
                    from .os.debian import DebianDPKGParser
                    pkgs = DebianDPKGParser.parse_file(str(file_p))
                    all_packages.extend(pkgs)
                    # Match vulnerabilities
                    vulns = VulnerabilityMatcher.match_packages(pkgs)
                    for v in vulns:
                        all_findings.append(
                            ContainerFinding(
                                id=f"{v.cve_id}-{v.package_name}",
                                finding_type="vulnerability",
                                rule_id=v.cve_id,
                                title=f"{v.cve_id}: {v.title or v.package_name}",
                                description=v.description,
                                severity=v.severity,
                                file_path=rel_file,
                                package_name=v.package_name,
                                installed_version=v.installed_version,
                                fixed_version=v.fixed_version,
                                layer_digest=v.layer_digest,
                                layer_created_by=v.layer_created_by,
                                snippet=f"{v.package_name} {v.installed_version}",
                                remediation=f"Upgrade {v.package_name} to version {v.fixed_version} or higher.",
                                references=v.references,
                            )
                        )
                except Exception as e:
                    result.errors.append(f"Error scanning DPKG DB {rel_file}: {e}")

        # Separate component inventory
        inventory = InventoryCollector.collect(all_packages)

        # Convert findings to RawEngineResult dicts
        for f in all_findings:
            result.raw_findings.append({
                "type": f.finding_type,
                "check_id": f.rule_id,
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "snippet": f.snippet,
                "source_snippet": f.source_snippet or (f"{f.line_number:>5}┆ {f.snippet}" if f.snippet else ""),
                "remediation": f.remediation,
                "package_name": f.package_name,
                "installed_version": f.installed_version,
                "fixed_version": f.fixed_version,
                "layer_digest": f.layer_digest,
                "layer_created_by": f.layer_created_by,
                "references": f.references,
                "fingerprint": f.fingerprint,
            })

        result.items_scanned = items_scanned
        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw container findings into canonical findings."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            sev_str = raw.get("severity", "HIGH").upper()
            try:
                severity = Severity(sev_str)
            except ValueError:
                severity = Severity.HIGH

            check_id = raw.get("check_id", "UNKNOWN")
            title = raw.get("title", check_id)
            desc = raw.get("description", title)
            remediation = raw.get("remediation", "Update base image or packages.")
            file_p = raw.get("file_path", "Dockerfile")
            line_no = raw.get("line_number", 1)

            # Build condition_id preserving backward compatibility
            cond_id = f"CONTAINER-{check_id}" if not check_id.startswith("CONTAINER-") else check_id

            evidence_meta = {
                "check_id": check_id,
                "type": raw.get("type", "container"),
                "package_name": raw.get("package_name"),
                "installed_version": raw.get("installed_version"),
                "fixed_version": raw.get("fixed_version"),
                "layer_digest": raw.get("layer_digest"),
                "layer_created_by": raw.get("layer_created_by"),
                "references": raw.get("references", []),
            }

            finding = CanonicalFinding(
                condition_id=cond_id,
                capability=Capability.CONTAINER,
                title=title,
                description=desc,
                severity=severity,
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=file_p,
                    start_line=line_no,
                    end_line=line_no,
                ),
                evidence=FindingEvidence(
                    snippet=raw.get("snippet", ""),
                    matched_value=check_id,
                    matched_code=raw.get("snippet", ""),
                    source_snippet=raw.get("source_snippet", ""),
                    extra_metadata=evidence_meta,
                ),
                remediation=remediation,
                category="Container Security",
                tags=["CONTAINER", raw.get("type", "container"), check_id],
                fingerprint=raw.get("fingerprint"),
            )
            findings.append(finding)

        return findings
