"""
Unified Scan Orchestrator and Dynamic Scan Planner.
Executes applicable native security engines in an isolated ephemeral workspace,
evaluates audit exclusions, separates software inventory from security vulnerabilities,
computes explainable risk, and purges the workspace.
"""
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional
from pathlib import Path

from app.models.canonical_finding import CanonicalFinding, Severity
from app.services.repository_profiler import RepositoryProfiler, RepositoryProfile
from app.services.workspace_service import EphemeralWorkspace
from app.services.exclusion_service import ExclusionService, ScanQualityMetrics
from app.services.risk_engine import RiskEngine, RiskAssessment

from engines.secrets.engine import NativeSecretEngine
from engines.sast.engine import NativeSASTEngine
from engines.sbom.engine import NativeSBOMEngine
from engines.sca.engine import NativeSCAEngine
from engines.iac.engine import NativeIaCEngine
from engines.container.engine import NativeContainerEngine
from engines.sbom.usage_analyzer import PackageUsageAnalyzer
from app.services.git_service import GitService
from app.services.vulnerability_kb_service import VulnerabilityKBService


@dataclass
class EngineCoverageRecord:
    capability_name: str
    engine_name: str
    applicability: str     # APPLICABLE, NOT_APPLICABLE, UNSUPPORTED
    execution_status: str  # COMPLETED, NOT_RUN, FAILED, NOT_CONFIGURED
    result_status: str     # FINDINGS, NO_FINDINGS, N/A
    summary_text: str      # e.g. "3 findings", "1,479 components", "0 vulnerabilities", "N/A"
    findings_count: int = 0
    items_scanned: int = 0
    duration_ms: float = 0.0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    scan_id: str
    tenant_id: str
    status: str
    repository_url: str = ""
    commit_sha: str = ""
    commit_author: str = ""
    commit_message: str = ""
    profile: Dict[str, Any] = field(default_factory=dict)
    coverage_records: List[Dict[str, Any]] = field(default_factory=list)
    total_security_findings: int = 0
    findings_by_severity: Dict[str, int] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_level: str = "NONE"
    risk_reasons: List[str] = field(default_factory=list)
    security_findings: List[Dict[str, Any]] = field(default_factory=list)
    software_inventory: List[Dict[str, Any]] = field(default_factory=list)
    total_inventory_components: int = 0
    package_metrics: Dict[str, Any] = field(default_factory=dict)
    scan_quality: Dict[str, Any] = field(default_factory=dict)
    engine_metrics: Dict[str, Any] = field(default_factory=dict)

    # Backward compatibility helpers
    @property
    def total_findings(self) -> int:
        return self.total_security_findings

    @property
    def canonical_findings(self) -> List[Dict[str, Any]]:
        return self.security_findings

    @property
    def applicable_engines(self) -> List[str]:
        return [r["engine_name"] for r in self.coverage_records if r["applicability"] == "APPLICABLE"]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["total_findings"] = self.total_security_findings
        d["canonical_findings"] = self.security_findings
        d["applicable_engines"] = self.applicable_engines
        return d


class ScanOrchestrator:
    def __init__(self, tenant_id: str = "default-tenant"):
        self.tenant_id = tenant_id

    def run_scan(
        self,
        target: str,
        branch: Optional[str] = None,
        scan_id: Optional[str] = None,
        scan_git_history: bool = False,
        selected_engine: Optional[str] = None,
        progress_callback: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ) -> ScanReport:
        """Run an end-to-end multi-capability native security scan on local path or remote Git URL."""
        with EphemeralWorkspace(tenant_id=self.tenant_id, scan_id=scan_id) as workspace:
            scan_target_path = target
            repo_url = ""
            commit_sha = ""
            commit_author = ""
            commit_msg = ""

            # Check if remote Git URL
            if GitService.is_git_url(target):
                repo_url = target
                meta = GitService.clone_repository(
                    repo_url=target,
                    target_dir=str(workspace.repo_dir),
                    branch=branch,
                    depth=None if scan_git_history else 1,
                )
                scan_target_path = str(workspace.repo_dir)
                commit_sha = meta.commit_sha
                commit_author = meta.commit_author
                commit_msg = meta.commit_message
            else:
                if GitService.is_git_repo(target):
                    meta = GitService.resolve_metadata(target, repo_url=target)
                    commit_sha = meta.commit_sha
                    commit_author = meta.commit_author
                    commit_msg = meta.commit_message

            # 1. Deterministic Exclusion Inspection & Scan Quality
            analyzable_files, exclusion_log, total_discovered = ExclusionService.inspect_workspace(scan_target_path)
            files_excluded = len(exclusion_log)
            files_analyzed = len(analyzable_files)
            coverage_pct = round((files_analyzed / max(total_discovered, 1)) * 100.0, 1)

            # 2. Profile repository
            profile = RepositoryProfiler.profile(scan_target_path)
            profile_dict = profile.to_dict()

            # 3. Dynamic Scan Planning (Capability Registry)
            engine_slots = [
                ("Application Security", NativeSASTEngine()),
                ("Dependency Security", NativeSCAEngine()),
                ("Secret Detection", NativeSecretEngine()),
                ("Infrastructure Security", NativeIaCEngine()),
                ("Container Security", NativeContainerEngine()),
                ("Software Inventory", NativeSBOMEngine()),
            ]

            alias_map = {
                "secrets": "Secret Detection",
                "secret": "Secret Detection",
                "sast": "Application Security",
                "sca": "Dependency Security",
                "sbom": "Software Inventory",
                "iac": "Infrastructure Security",
                "container": "Container Security",
            }
            target_cap = alias_map.get(selected_engine.lower()) if selected_engine else None

            coverage_records: List[EngineCoverageRecord] = []
            all_security_findings: List[CanonicalFinding] = []
            software_inventory: List[Dict[str, Any]] = []
            engine_metrics: Dict[str, Any] = {}

            # 4. Execute Engines with 3-tier lifecycle
            applicable_slots = [
                s for s in engine_slots
                if (not target_cap or s[0] == target_cap) and s[1].detect_applicability(profile_dict)
            ]
            total_applicable = len(applicable_slots)

            if progress_callback:
                progress_callback("START", {
                    "files_analyzed": files_analyzed,
                    "total_discovered": total_discovered,
                    "total_engines": total_applicable,
                })

            completed_step = 0
            for cap_name, engine in engine_slots:
                # If single engine requested, skip others
                if target_cap and cap_name != target_cap:
                    coverage_records.append(EngineCoverageRecord(
                        capability_name=cap_name,
                        engine_name=engine.engine_name,
                        applicability="SKIPPED",
                        execution_status="NOT_RUN",
                        result_status="N/A",
                        summary_text="SKIPPED",
                        findings_count=0,
                    ))
                    continue

                is_applicable = engine.detect_applicability(profile_dict)

                if not is_applicable:
                    coverage_records.append(EngineCoverageRecord(
                        capability_name=cap_name,
                        engine_name=engine.engine_name,
                        applicability="NOT_APPLICABLE",
                        execution_status="NOT_RUN",
                        result_status="N/A",
                        summary_text="N/A",
                        findings_count=0,
                    ))
                    continue

                # Execute applicable engine
                if isinstance(engine, NativeSecretEngine) and scan_git_history:
                    engine.scan_git_history = True

                raw_res = engine.analyze(scan_target_path)
                completed_step += 1

                if cap_name == "Software Inventory":
                    # Separate Software Inventory from Security Findings
                    software_inventory = [c for c in raw_res.raw_findings]
                    inv_count = len(software_inventory)
                    res_status = "FINDINGS" if inv_count > 0 else "NO_FINDINGS"
                    summary = f"{inv_count:,} components"

                    coverage_records.append(EngineCoverageRecord(
                        capability_name=cap_name,
                        engine_name=engine.engine_name,
                        applicability="APPLICABLE",
                        execution_status="COMPLETED" if raw_res.status == "SUCCESS" else "FAILED",
                        result_status=res_status,
                        summary_text=summary,
                        findings_count=0,
                        items_scanned=raw_res.items_scanned,
                        duration_ms=raw_res.duration_ms,
                        errors=raw_res.errors,
                    ))
                else:
                    canonical = engine.normalize(raw_res)
                    all_security_findings.extend(canonical)
                    f_count = len(canonical)
                    res_status = "FINDINGS" if f_count > 0 else "NO_FINDINGS"

                    if cap_name == "Dependency Security":
                        summary = f"{f_count} vulnerabilities"
                    else:
                        summary = f"{f_count} findings"

                    coverage_records.append(EngineCoverageRecord(
                        capability_name=cap_name,
                        engine_name=engine.engine_name,
                        applicability="APPLICABLE",
                        execution_status="COMPLETED" if raw_res.status == "SUCCESS" else "FAILED",
                        result_status=res_status,
                        summary_text=summary,
                        findings_count=f_count,
                        items_scanned=raw_res.items_scanned,
                        duration_ms=raw_res.duration_ms,
                        errors=raw_res.errors,
                    ))

                engine_metrics[engine.engine_name] = {
                    "status": raw_res.status,
                    "items_scanned": raw_res.items_scanned,
                    "raw_count": len(raw_res.raw_findings),
                    "duration_ms": raw_res.duration_ms,
                    "errors": raw_res.errors,
                }

                if progress_callback:
                    progress_callback("ENGINE_COMPLETE", {
                        "cap_name": cap_name,
                        "step": completed_step,
                        "total_steps": total_applicable,
                        "duration_ms": raw_res.duration_ms,
                    })

            if progress_callback:
                progress_callback("FINISH", {
                    "total_steps": total_applicable,
                })



            # 4b. Cross-Engine Finding Deduplication (consolidate identical Dockerfile checks across IaC and Container)
            seen_iac_dockerfile_checks = set()
            for f in all_security_findings:
                fp = f.location.file_path
                cid = f.condition_id
                cap_val = f.capability.value if hasattr(f.capability, "value") else str(f.capability)
                if cap_val == "IAC":
                    if "CKV_DOCKER_3" in cid:
                        seen_iac_dockerfile_checks.add((fp, "MISSING_USER"))
                    elif "CKV_DOCKER_7" in cid:
                        seen_iac_dockerfile_checks.add((fp, "MUTABLE_TAG"))

            final_findings: List[CanonicalFinding] = []
            for f in all_security_findings:
                fp = f.location.file_path
                cid = f.condition_id
                cap_val = f.capability.value if hasattr(f.capability, "value") else str(f.capability)
                if cap_val == "CONTAINER":
                    if cid == "CONTAINER-MISSING-USER" and (fp, "MISSING_USER") in seen_iac_dockerfile_checks:
                        continue
                    if cid in {"CONTAINER-ROOTFS-MUTABLE-LATEST", "CONTAINER-PINNED-IMAGE"} and (fp, "MUTABLE_TAG") in seen_iac_dockerfile_checks:
                        continue
                final_findings.append(f)
            all_security_findings = final_findings

            # 4c. Knowledge Base & Threat Intel Enrichment (CVSS v3.1, EPSS, CISA KEV, CWE)
            for f in all_security_findings:
                VulnerabilityKBService.enrich_finding(f)

            # Update coverage records for Container Security if duplicate Dockerfile checks were consolidated
            container_count = sum(1 for f in all_security_findings if (f.capability.value if hasattr(f.capability, "value") else str(f.capability)) == "CONTAINER")
            for rec in coverage_records:
                if rec.capability_name == "Container Security":
                    rec.findings_count = container_count
                    rec.summary_text = f"{container_count} findings"
                    rec.result_status = "FINDINGS" if container_count > 0 else "NO_FINDINGS"

            # 5. Deterministic Risk Assessment
            risk_assessment = RiskEngine.calculate_risk(all_security_findings, profile_dict)

            scan_quality = {
                "files_discovered": total_discovered,
                "files_analyzed": files_analyzed,
                "files_excluded": files_excluded,
                "parse_failures": 0,
                "coverage_percentage": coverage_pct,
                "exclusions": [asdict(e) for e in exclusion_log[:15]],  # top 15 for brevity
            }

            # 6. Deterministic Package Usage & Reachability Analysis
            software_inventory, package_metrics = PackageUsageAnalyzer.analyze_workspace(
                workspace_path=scan_target_path,
                components=software_inventory,
                findings=all_security_findings,
            )

        return ScanReport(
            scan_id=workspace.scan_id,
            tenant_id=self.tenant_id,
            status="COMPLETED",
            repository_url=repo_url,
            commit_sha=commit_sha,
            commit_author=commit_author,
            commit_message=commit_msg,
            profile=profile_dict,
            coverage_records=[asdict(r) for r in coverage_records],
            total_security_findings=len(all_security_findings),
            findings_by_severity=risk_assessment.findings_by_severity,
            risk_score=risk_assessment.score,
            risk_level=risk_assessment.level,
            risk_reasons=risk_assessment.reasons,
            security_findings=[f.to_dict() for f in all_security_findings],
            software_inventory=software_inventory,
            total_inventory_components=len(software_inventory),
            package_metrics=package_metrics,
            scan_quality=scan_quality,
            engine_metrics=engine_metrics,
        )
