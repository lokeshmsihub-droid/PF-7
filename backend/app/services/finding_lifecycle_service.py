"""
Stateful Vulnerability Lifecycle Service.
Provides end-to-end persistent tracking, semantic fingerprint reconciliation,
delta comparison (NEW, PERSISTENT, RESOLVED, REOPENED), and improvement analytics
across periodic scans.
"""
from datetime import datetime, timezone
import hashlib
import json
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models.canonical_finding import CanonicalFinding
from app.models.orm import ScanRunORM, RepoFindingORM, ScanFindingSnapshotORM


def get_utc_now() -> datetime:
    """Returns naive UTC datetime without Python 3.12+ deprecation warnings."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def format_mttr(seconds: float) -> str:
    """Formats MTTR into human-readable duration, handling sub-day values precisely."""
    if seconds <= 0:
        return "0m"
    if seconds < 60:
        return "< 1m"
    minutes = int((seconds % 3600) // 60)
    hours = int((seconds % 86400) // 3600)
    days = int(seconds // 86400)
    if days == 0:
        if hours == 0:
            return f"{minutes}m"
        return f"{hours}h {minutes}m" if minutes > 0 else f"{hours}h"
    return f"{days}d {hours}h" if hours > 0 else f"{days}d"


class FindingLifecycleService:
    """Manages long-term vulnerability lifecycle state and scan deltas."""

    format_mttr = staticmethod(format_mttr)

    @staticmethod
    def compute_scope_hash(target: str, branch: str, engines: Optional[List[str]] = None) -> str:
        """
        Calculates a deterministic scope hash to guarantee comparability.
        Avoids comparing partial scans (e.g. Secrets-only) against full 6-engine scans.
        """
        sorted_engines = sorted([e.upper() for e in (engines or ["SAST", "SCA", "SECRETS", "IAC", "CONTAINER"])])
        raw = f"{target.strip().lower()}:{branch.strip().lower()}:{','.join(sorted_engines)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def record_scan_start(
        cls,
        scan_id: str,
        repository_id: str,
        branch: str = "main",
        commit_sha: Optional[str] = None,
        scope_hash: Optional[str] = None,
        tenant_id: Optional[str] = None,
        db: Optional[Session] = None
    ) -> ScanRunORM:
        """Records initial scan execution state in PostgreSQL."""
        if not db:
            return None

        scan_run = db.query(ScanRunORM).filter_by(scan_id=scan_id).first()
        if not scan_run:
            scan_run = ScanRunORM(
                scan_id=scan_id,
                repository_id=repository_id,
                tenant_id=tenant_id,
                branch=branch or "main",
                commit_sha=commit_sha,
                scope_hash=scope_hash or cls.compute_scope_hash(repository_id, branch),
                status="RUNNING",
                scanned_at=get_utc_now()
            )
            db.add(scan_run)
            db.commit()
            db.refresh(scan_run)
        return scan_run

    @classmethod
    def evaluate_and_persist_scan_delta(
        cls,
        scan_id: str,
        repository_id: str,
        branch: str,
        findings: List[CanonicalFinding],
        risk_score: float = 0.0,
        risk_level: str = "LOW",
        security_gate_verdict: str = "PASSED",
        commit_sha: Optional[str] = None,
        scope_hash: Optional[str] = None,
        tenant_id: Optional[str] = None,
        scan_metadata: Optional[Dict[str, Any]] = None,
        status: str = "COMPLETED",
        is_compatible: bool = True,
        engine_failures: Optional[List[str]] = None,
        db: Optional[Session] = None
    ) -> Dict[str, Any]:
        """
        Main Delta Engine:
        Reconciles current scan findings against repository vulnerability history.
        Categorizes findings into:
        - NEW: Detected for the first time in repository history.
        - PERSISTENT: Unresolved vulnerability continuing from previous scans.
        - RESOLVED: Flaw previously active that is absent in this scan (Verified Improvement).
        - REOPENED: Flaw previously marked RESOLVED that reappeared in the current codebase.
        """
        if not db:
            return {
                "scan_id": scan_id,
                "status": status,
                "new_count": len(findings),
                "fixed_count": 0,
                "persistent_count": 0,
                "reopened_count": 0,
                "total_findings": len(findings),
                "net_reduction": 0,
                "finding_reduction_pct": 0.0,
                "risk_reduction_pct": 0.0,
                "improvement_pct": 0.0,
                "mttr_days": 0.0,
                "mttr_formatted": "0m",
                "is_baseline": True
            }

        now = get_utc_now()
        # Clean and canonicalize repository_id (strip URL prefix and .git)
        clean_repo_id = repository_id.strip()
        if "github.com/" in clean_repo_id:
            clean_repo_id = clean_repo_id.split("github.com/")[1]
        repository_id = clean_repo_id.removesuffix(".git").strip("/")

        calculated_scope = scope_hash or cls.compute_scope_hash(repository_id, branch)

        # 1. Fetch or create the ScanRunORM entry
        scan_run = db.query(ScanRunORM).filter_by(scan_id=scan_id).first()
        if not scan_run:
            scan_run = ScanRunORM(
                scan_id=scan_id,
                repository_id=repository_id,
                tenant_id=tenant_id,
                branch=branch,
                commit_sha=commit_sha,
                scope_hash=calculated_scope,
                scanned_at=now
            )
            db.add(scan_run)

        # 2. Find previous baseline scan on the same branch & compatible scope
        prev_scan = (
            db.query(ScanRunORM)
            .filter(
                ScanRunORM.repository_id == repository_id,
                ScanRunORM.branch == branch,
                ScanRunORM.status == "COMPLETED",
                ScanRunORM.scope_hash == calculated_scope,
                ScanRunORM.scan_id != scan_id
            )
            .order_by(desc(ScanRunORM.scanned_at))
            .first()
        )
        if not prev_scan:
            prev_scan = (
                db.query(ScanRunORM)
                .filter(
                    ScanRunORM.repository_id == repository_id,
                    ScanRunORM.branch == branch,
                    ScanRunORM.status == "COMPLETED",
                    ScanRunORM.scan_id != scan_id
                )
                .order_by(desc(ScanRunORM.scanned_at))
                .first()
            )

        is_compatible_scan = (
            status == "COMPLETED" and
            is_compatible and
            not engine_failures
        )
        is_baseline = (prev_scan is None)

        # 3. Load all historical findings for this repository
        history_records = db.query(RepoFindingORM).filter_by(repository_id=repository_id).all()
        history_by_fp = {rec.fingerprint: rec for rec in history_records}
        # Secondary index by semantic identity to prevent duplicates across rescans
        history_by_semantic_key: Dict[tuple, RepoFindingORM] = {}
        for rec in history_records:
            norm_p = (rec.file_path or "").replace("\\", "/").strip().lstrip("./")
            sem_key = (rec.rule_id, norm_p)
            if sem_key not in history_by_semantic_key or rec.status == "OPEN":
                history_by_semantic_key[sem_key] = rec

        # 4. Map current findings by semantic fingerprint with deduplication
        current_by_fp: Dict[str, Any] = {}
        for f in findings:
            # Filter out non-applicable and false-positive findings
            f_cls = f.get("classification") if isinstance(f, dict) else (
                getattr(f.classification, "value", str(f.classification)) if hasattr(f, "classification") else ""
            )
            if f_cls in ["NOT_APPLICABLE", "FALSE_POSITIVE"]:
                continue

            if isinstance(f, dict):
                fp = f.get("fingerprint")
                if not fp:
                    cap = str(f.get("capability") or f.get("category") or "SAST").upper()
                    loc = f.get("location") or {}
                    norm_path = (loc.get("file_path") or f.get("file_path") or "").replace("\\", "/").strip().lstrip("./")
                    cid = f.get("condition_id") or f.get("rule_id") or ""
                    evi = f.get("evidence") or {}
                    extra = evi.get("extra_metadata") if isinstance(evi, dict) else {}
                    if not isinstance(extra, dict):
                        extra = {}
                    if cap == "SCA":
                        pkg = (extra.get("package") or extra.get("package_name") or extra.get("purl") or "").lower().strip()
                        advisory = (f.get("cve") or cid).upper().strip()
                        raw = f"v1:SCA:{norm_path}:{pkg}:{advisory}"
                    elif cap == "SECRETS":
                        rule = cid.strip()
                        matched = (evi.get("matched_code") or evi.get("snippet") or "").strip()
                        ctx_hash = hashlib.sha256(matched.encode("utf-8")).hexdigest()[:16]
                        raw = f"v1:SECRETS:{norm_path}:{rule}:{ctx_hash}"
                    elif cap == "IAC":
                        res = (extra.get("resource") or extra.get("resource_address") or extra.get("resource_id") or norm_path).strip()
                        prop = (extra.get("property") or "").strip()
                        raw = f"v1:IAC:{cid}:{res}:{prop}"
                    else:
                        snip = " ".join((evi.get("matched_code") or evi.get("snippet") or "").split())
                        raw = f"v1:{cap}:{norm_path}:{cid}:{snip}"
                    fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            else:
                fp = f.fingerprint or f.compute_fingerprint()
            if fp not in current_by_fp:
                current_by_fp[fp] = f

        new_findings: List[RepoFindingORM] = []
        persistent_findings: List[RepoFindingORM] = []
        reopened_findings: List[RepoFindingORM] = []
        resolved_findings: List[RepoFindingORM] = []
        snapshots_to_create: List[ScanFindingSnapshotORM] = []

        # 5. Process current findings (NEW, PERSISTENT, REOPENED)
        for fp, curr_f in current_by_fp.items():
            if isinstance(curr_f, dict):
                loc = curr_f.get("location") or {}
                file_p = loc.get("file_path") or curr_f.get("file_path", "-")
                line_no = loc.get("start_line") or curr_f.get("line", 1)
                end_line_no = loc.get("end_line", line_no)
                evi = curr_f.get("evidence") or {}
                matched_snip = evi.get("matched_code") or evi.get("snippet") or evi.get("source_snippet")
                evi_dict = evi if isinstance(evi, dict) else {}
                f_id = f"VULN-{hashlib.sha256(f'{repository_id}:{fp}'.encode()).hexdigest()[:12].upper()}"
                cap = str(curr_f.get("capability") or curr_f.get("category") or "SAST")
                rule_id = curr_f.get("condition_id") or curr_f.get("rule_id", "VULN-RULE")
                title = curr_f.get("title") or curr_f.get("name", "Vulnerability Finding")
                f_desc = curr_f.get("description", "")
                sev = str(curr_f.get("severity", "MEDIUM")).upper()
                cwe = curr_f.get("cwe")
                cve = curr_f.get("cve")
                cvss_score = curr_f.cvss_score if hasattr(curr_f, "cvss_score") else curr_f.get("cvss_score")
                epss_score = curr_f.epss_score if hasattr(curr_f, "epss_score") else curr_f.get("epss_score")
                cisa_kev = curr_f.cisa_kev if hasattr(curr_f, "cisa_kev") else curr_f.get("cisa_kev")
                threat_intel = curr_f.get("threat_intel")
                remediation = curr_f.get("remediation")
                fp_ver = curr_f.get("fingerprint_version", 1)
            else:
                line_no = curr_f.location.start_line if curr_f.location else curr_f.line
                end_line_no = curr_f.location.end_line if curr_f.location else line_no
                file_p = curr_f.location.file_path if curr_f.location else curr_f.file_path
                matched_snip = curr_f.evidence.matched_code or curr_f.evidence.snippet
                evi_dict = curr_f.evidence.to_dict() if hasattr(curr_f.evidence, "to_dict") else {}
                f_id = f"VULN-{hashlib.sha256(f'{repository_id}:{fp}'.encode()).hexdigest()[:12].upper()}"
                cap = curr_f.capability.value if hasattr(curr_f.capability, "value") else str(curr_f.capability)
                rule_id = curr_f.condition_id
                title = curr_f.title
                f_desc = curr_f.description
                sev = curr_f.severity.value if hasattr(curr_f.severity, "value") else str(curr_f.severity)
                cwe = curr_f.cwe
                cve = curr_f.cve
                cvss_score = curr_f.cvss_score
                epss_score = curr_f.epss_score
                cisa_kev = curr_f.cisa_kev
                threat_intel = curr_f.threat_intel
                remediation = curr_f.remediation
                fp_ver = getattr(curr_f, "fingerprint_version", 1)

            norm_file_p = (file_p or "").replace("\\", "/").strip().lstrip("./")
            sem_key = (rule_id, norm_file_p)

            # Match by exact fingerprint OR semantic rule+path identity
            matched_hist = history_by_fp.get(fp) or history_by_semantic_key.get(sem_key)

            if not matched_hist:
                # BRAND NEW FINDING
                repo_f = RepoFindingORM(
                    finding_id=f_id,
                    repository_id=repository_id,
                    tenant_id=tenant_id,
                    fingerprint=fp,
                    fingerprint_version=fp_ver,
                    capability=cap,
                    rule_id=rule_id,
                    title=title,
                    description=f_desc,
                    severity=sev,
                    status="OPEN",
                    first_seen_at=now,
                    last_seen_at=now,
                    first_seen_scan_id=scan_id,
                    last_seen_scan_id=scan_id,
                    file_path=file_p,
                    current_line=line_no,
                    cwe=cwe,
                    cve=cve,
                    cvss_score=cvss_score,
                    epss_score=epss_score,
                    cisa_kev=cisa_kev,
                    threat_intel=threat_intel,
                    remediation=remediation
                )
                db.add(repo_f)
                history_by_fp[fp] = repo_f
                new_findings.append(repo_f)
                state_in_scan = "NEW"
            else:
                repo_f = matched_hist
                repo_f.fingerprint = fp
                history_by_fp[fp] = repo_f
                repo_f.last_seen_at = now
                repo_f.last_seen_scan_id = scan_id
                repo_f.current_line = line_no
                repo_f.file_path = file_p

                if repo_f.status == "RESOLVED":
                    # REOPENED REGRESSION
                    repo_f.status = "REOPENED"
                    repo_f.resolved_at = None
                    repo_f.resolved_in_scan_id = None
                    reopened_findings.append(repo_f)
                    state_in_scan = "REOPENED"
                else:
                    # PERSISTENT / UNCHANGED
                    persistent_findings.append(repo_f)
                    state_in_scan = "PERSISTENT"

            # Snapshot record for this scan run
            snapshot_id = f"SNAP-{scan_id[-8:]}-{repo_f.finding_id[-8:]}"
            existing_snap = db.query(ScanFindingSnapshotORM).filter_by(snapshot_id=snapshot_id).first()
            if not existing_snap:
                snap = ScanFindingSnapshotORM(
                    snapshot_id=snapshot_id,
                    scan_id=scan_id,
                    finding_id=repo_f.finding_id,
                    state_in_scan=state_in_scan,
                    severity_at_scan=repo_f.severity,
                    file_path=file_p,
                    line_number=line_no,
                    end_line_number=end_line_no,
                    snippet=matched_snip,
                    evidence_reference=evi_dict,
                    observed_at=now
                )
                snapshots_to_create.append(snap)

        # 6. Process historical findings absent in current scan (RESOLVED - Improvements!)
        # Only resolve findings if this is a compatible, completed scan and not the initial baseline!
        if is_compatible_scan and not is_baseline:
            for fp, old_f in history_by_fp.items():
                if fp not in current_by_fp:
                    if old_f.status in ("OPEN", "REOPENED"):
                        old_f.status = "RESOLVED"
                        old_f.resolved_at = now
                        old_f.resolved_in_scan_id = scan_id
                        resolved_findings.append(old_f)
        elif not is_compatible_scan:
            for fp, old_f in history_by_fp.items():
                if fp not in current_by_fp and old_f.status in ("OPEN", "REOPENED"):
                    if old_f not in persistent_findings:
                        persistent_findings.append(old_f)

        for snap in snapshots_to_create:
            db.add(snap)

        # 7. Compute Quantitative Improvement & SLA Metrics
        baseline_count = prev_scan.total_findings if prev_scan else len(findings)
        latest_count = len(findings)
        net_reduction = (baseline_count - latest_count) if prev_scan else 0

        # Finding-count reduction: (B - A) / B * 100%
        finding_reduction_pct = 0.0
        if prev_scan and prev_scan.total_findings > 0:
            finding_reduction_pct = round(((prev_scan.total_findings - latest_count) / prev_scan.total_findings) * 100.0, 1)

        # Risk-score reduction: (R_base - R_curr) / R_base * 100%
        risk_reduction_pct = 0.0
        if prev_scan and prev_scan.risk_score > 0:
            risk_reduction_pct = round(((prev_scan.risk_score - risk_score) / prev_scan.risk_score) * 100.0, 1)

        # Posture improvement (primary indicator)
        improvement_pct = max(0.0, risk_reduction_pct) if risk_reduction_pct > 0 else finding_reduction_pct

        # Calculate Mean Time to Remediate (MTTR) across all resolved findings
        all_resolved = db.query(RepoFindingORM).filter(
            RepoFindingORM.repository_id == repository_id,
            RepoFindingORM.status == "RESOLVED",
            RepoFindingORM.resolved_at.isnot(None)
        ).all()

        total_resolution_seconds = 0.0
        for rf in all_resolved:
            if rf.resolved_at and rf.first_seen_at:
                delta_sec = max(1.0, (rf.resolved_at - rf.first_seen_at).total_seconds())
                total_resolution_seconds += delta_sec

        avg_mttr_seconds = (total_resolution_seconds / len(all_resolved)) if all_resolved else 0.0
        mttr_days = round(avg_mttr_seconds / 86400.0, 1)
        mttr_formatted = format_mttr(avg_mttr_seconds)

        # Extract exact blocking findings and policy rules if gate is BLOCKED
        blocking_reasons: List[str] = []
        blocking_findings: List[Dict[str, Any]] = []
        if security_gate_verdict == "BLOCKED":
            for f in findings:
                is_crit = (f.get("severity") if isinstance(f, dict) else f.severity.value).upper() == "CRITICAL"
                is_high = (f.get("severity") if isinstance(f, dict) else f.severity.value).upper() == "HIGH"
                is_sec = (f.get("capability") if isinstance(f, dict) else f.capability.value).upper() == "SECRETS"
                is_kev = bool(f.get("cisa_kev") if isinstance(f, dict) else f.cisa_kev)

                if is_crit or is_high or is_sec or is_kev:
                    c_id = f.get("condition_id") if isinstance(f, dict) else f.condition_id
                    title = f.get("title") if isinstance(f, dict) else f.title
                    loc = (f.get("location") or {}) if isinstance(f, dict) else (f.location.to_dict() if f.location else {})
                    file_p = loc.get("file_path") or (f.get("file_path") if isinstance(f, dict) else (f.file_path if hasattr(f, "file_path") else ""))
                    line_no = loc.get("start_line") or (f.get("current_line") if isinstance(f, dict) else (f.line if hasattr(f, "line") else 1))

                    prefix = "CRITICAL Vulnerability" if is_crit else ("Secrets Exposure" if is_sec else ("CISA KEV Exploited" if is_kev else "HIGH Severity"))
                    reason = f"[{prefix}] {c_id}: {title} at {file_p}:{line_no}"
                    blocking_reasons.append(reason)
                    blocking_findings.append({
                        "condition_id": c_id,
                        "title": title,
                        "severity": "CRITICAL" if is_crit else ("HIGH" if is_high else "MEDIUM"),
                        "capability": "SECRETS" if is_sec else "SAST",
                        "file_path": file_p,
                        "line_number": line_no
                    })

        # Compliance score calculation based on fixed vs persistent findings
        resolved_count = len(resolved_findings)
        persistent_count = len(persistent_findings)
        new_count = len(new_findings)
        reopened_count = len(reopened_findings)

        legacy_scope = resolved_count + persistent_count
        if legacy_scope > 0:
            compliance_score = round((resolved_count / legacy_scope) * 100.0, 1)
        elif len(findings) == 0:
            compliance_score = 100.0
        else:
            compliance_score = 0.0

        if is_baseline:
            baseline_compliance_score = 100.0 if len(findings) == 0 else 0.0
        elif prev_scan:
            prev_delta = prev_scan.delta_summary or {}
            prev_fix = prev_delta.get("fixed_count", prev_scan.fixed_count)
            prev_pers = prev_delta.get("persistent_count", prev_scan.persistent_count or prev_scan.total_findings)
            prev_scope = prev_fix + prev_pers
            if prev_scope > 0:
                baseline_compliance_score = round((prev_fix / prev_scope) * 100.0, 1)
            elif prev_scan.total_findings == 0:
                baseline_compliance_score = 100.0
            else:
                baseline_compliance_score = 0.0
        else:
            baseline_compliance_score = 0.0

        compliance_gain_pct = round(compliance_score - baseline_compliance_score, 1)

        # Build scan comparison structure (Baseline vs Latest)
        scan_comparison = []
        if is_baseline:
            scan_comparison.append({
                "scan_type": "Baseline scan",
                "scan_id": scan_id,
                "scanned_at": now.isoformat(),
                "active_findings": len(findings),
                "delta_breakdown": f"{len(findings)} baseline",
                "is_baseline": True,
                "risk_score": risk_score,
                "compliance_score": compliance_score,
                "fixed_count": 0,
                "persistent_count": len(findings),
                "new_count": 0,
                "gate_verdict": security_gate_verdict,
                "blocking_reasons": blocking_reasons[:5]
            })
        else:
            scan_comparison.append({
                "scan_type": "Baseline scan",
                "scan_id": prev_scan.scan_id,
                "scanned_at": prev_scan.scanned_at.isoformat() if prev_scan.scanned_at else now.isoformat(),
                "active_findings": prev_scan.total_findings,
                "delta_breakdown": f"{prev_scan.total_findings} baseline",
                "is_baseline": True,
                "risk_score": prev_scan.risk_score,
                "compliance_score": baseline_compliance_score,
                "fixed_count": (prev_scan.delta_summary or {}).get("fixed_count", 0),
                "persistent_count": (prev_scan.delta_summary or {}).get("persistent_count", prev_scan.total_findings),
                "new_count": 0,
                "gate_verdict": prev_scan.security_gate_verdict,
                "blocking_reasons": (prev_scan.delta_summary or {}).get("blocking_reasons", [])[:5]
            })
            scan_comparison.append({
                "scan_type": "Latest scan",
                "scan_id": scan_id,
                "scanned_at": now.isoformat(),
                "active_findings": len(findings),
                "delta_breakdown": f"{resolved_count} fixed, {persistent_count} persistent" + (f", {new_count} new" if new_count > 0 else ""),
                "is_baseline": False,
                "risk_score": risk_score,
                "compliance_score": compliance_score,
                "compliance_gain": compliance_gain_pct,
                "fixed_count": resolved_count,
                "persistent_count": persistent_count,
                "new_count": new_count,
                "gate_verdict": security_gate_verdict,
                "blocking_reasons": blocking_reasons[:5]
            })

        # Label for scan delta breakdown
        if is_baseline:
            delta_breakdown = f"{len(findings)} baseline"
        else:
            parts = []
            if resolved_count > 0:
                parts.append(f"{resolved_count} fixed")
            if persistent_count > 0:
                parts.append(f"{persistent_count} persistent")
            if new_count > 0:
                parts.append(f"{new_count} new")
            if reopened_count > 0:
                parts.append(f"{reopened_count} reopened")
            delta_breakdown = ", ".join(parts) if parts else f"{len(findings)} persistent"

        delta_summary = {
            "new_count": new_count,
            "fixed_count": resolved_count,
            "persistent_count": persistent_count,
            "reopened_count": reopened_count,
            "total_findings": len(findings),
            "is_baseline": is_baseline,
            "delta_breakdown": delta_breakdown,
            "baseline_count": baseline_count,
            "net_reduction": net_reduction,
            "finding_reduction_pct": finding_reduction_pct,
            "risk_reduction_pct": risk_reduction_pct,
            "improvement_pct": improvement_pct,
            "compliance_score": compliance_score,
            "baseline_compliance_score": baseline_compliance_score,
            "compliance_gain_pct": compliance_gain_pct,
            "mttr_days": mttr_days,
            "mttr_formatted": mttr_formatted,
            "mttr_seconds": avg_mttr_seconds,
            "blocking_reasons": blocking_reasons,
            "blocking_findings": blocking_findings,
            "scan_comparison": scan_comparison,
            "baseline_scan_id": prev_scan.scan_id if prev_scan else scan_id,
            "baseline_scanned_at": prev_scan.scanned_at.isoformat() if prev_scan else now.isoformat(),
            "evaluated_at": now.isoformat()
        }

        # 8. Update ScanRunORM state
        scan_run.status = status
        scan_run.completed_at = now
        scan_run.risk_score = risk_score
        scan_run.risk_level = risk_level
        scan_run.total_findings = len(findings)
        scan_run.new_count = len(new_findings)
        scan_run.fixed_count = len(resolved_findings)
        scan_run.persistent_count = len(persistent_findings)
        scan_run.reopened_count = len(reopened_findings)
        scan_run.security_gate_verdict = security_gate_verdict
        scan_run.delta_summary = delta_summary
        scan_run.scan_metadata = scan_metadata or {}

        db.commit()
        db.refresh(scan_run)

        return delta_summary

    @classmethod
    def get_repository_lifecycle_summary(cls, repository_id: str, db: Session) -> Dict[str, Any]:
        """Returns overall health, active debt, verified improvements, scan comparison, and sub-day MTTR."""
        findings = db.query(RepoFindingORM).filter_by(repository_id=repository_id).all()
        scans = (
            db.query(ScanRunORM)
            .filter_by(repository_id=repository_id, status="COMPLETED")
            .order_by(desc(ScanRunORM.scanned_at))
            .limit(20)
            .all()
        )

        open_c = sum(1 for f in findings if f.status in ("OPEN", "REOPENED"))
        resolved_c = sum(1 for f in findings if f.status == "RESOLVED")
        accepted_c = sum(1 for f in findings if f.status == "ACCEPTED_RISK")
        reopened_c = sum(1 for f in findings if f.status == "REOPENED")

        crit_open = sum(1 for f in findings if f.status in ("OPEN", "REOPENED") and f.severity == "CRITICAL")
        high_open = sum(1 for f in findings if f.status in ("OPEN", "REOPENED") and f.severity == "HIGH")

        latest_scan = scans[0] if scans else None
        latest_delta = latest_scan.delta_summary if (latest_scan and latest_scan.delta_summary) else {}
        baseline_scan = scans[-1] if len(scans) > 1 else latest_scan

        # Baseline findings and reduction
        baseline_count = baseline_scan.total_findings if baseline_scan else open_c
        current_count = latest_scan.total_findings if latest_scan else open_c

        # Finding-count reduction: ((Baseline - Latest) / Baseline) * 100%
        finding_reduction_pct = 0.0
        if baseline_scan and baseline_scan.total_findings > 0:
            finding_reduction_pct = round(((baseline_scan.total_findings - current_count) / baseline_scan.total_findings) * 100.0, 1)

        # Risk Score reduction: ((R_baseline - R_latest) / R_baseline) * 100%
        risk_reduction_pct = 0.0
        if baseline_scan and baseline_scan.risk_score > 0 and latest_scan:
            risk_reduction_pct = round(((baseline_scan.risk_score - latest_scan.risk_score) / baseline_scan.risk_score) * 100.0, 1)

        # Posture improvement (primary score)
        improvement_pct = latest_delta.get("improvement_pct", risk_reduction_pct if risk_reduction_pct > 0 else finding_reduction_pct)

        # Sub-day Mean Time to Remediate (MTTR) calculation
        all_resolved = [f for f in findings if f.status == "RESOLVED" and f.resolved_at and f.first_seen_at]
        total_sec = sum(max(1.0, (f.resolved_at - f.first_seen_at).total_seconds()) for f in all_resolved)
        avg_sec = (total_sec / len(all_resolved)) if all_resolved else 0.0
        mttr_formatted = format_mttr(avg_sec)
        mttr_days = round(avg_sec / 86400.0, 1)

        # Fixed, persistent, and new count
        fixed_c = latest_delta.get("fixed_count", 0)
        persistent_c = latest_delta.get("persistent_count", open_c)
        new_in_latest = latest_delta.get("new_count", sum(1 for f in findings if latest_scan and f.first_seen_scan_id == latest_scan.scan_id))

        # Remediation compliance score based on verified fixes vs active debt across the repository lifecycle
        repo_scope = resolved_c + open_c
        if repo_scope > 0:
            compliance_score = round((resolved_c / repo_scope) * 100.0, 1)
        elif open_c == 0:
            compliance_score = 100.0
        else:
            compliance_score = 0.0

        # Baseline compliance calculation (initial baseline before remediation)
        baseline_compliance_score = 0.0 if baseline_count > 0 else 100.0
        compliance_gain_pct = round(compliance_score - baseline_compliance_score, 1)

        # Scan Comparison Table Data (Baseline vs Latest)
        scan_comparison = latest_delta.get("scan_comparison") or []
        if not scan_comparison and scans:
            if len(scans) == 1:
                scan_comparison = [{
                    "scan_type": "Baseline scan",
                    "scan_id": scans[0].scan_id,
                    "scanned_at": scans[0].scanned_at.isoformat(),
                    "active_findings": scans[0].total_findings,
                    "delta_breakdown": f"{scans[0].total_findings} baseline",
                    "is_baseline": True,
                    "risk_score": scans[0].risk_score,
                    "compliance_score": baseline_compliance_score,
                    "fixed_count": 0,
                    "persistent_count": scans[0].total_findings,
                    "new_count": 0,
                    "gate_verdict": scans[0].security_gate_verdict,
                    "blocking_reasons": (scans[0].delta_summary or {}).get("blocking_reasons", [])[:5]
                }]
            else:
                scan_comparison = [
                    {
                        "scan_type": "Baseline scan",
                        "scan_id": baseline_scan.scan_id,
                        "scanned_at": baseline_scan.scanned_at.isoformat(),
                        "active_findings": baseline_scan.total_findings,
                        "delta_breakdown": f"{baseline_scan.total_findings} baseline",
                        "is_baseline": True,
                        "risk_score": baseline_scan.risk_score,
                        "compliance_score": baseline_compliance_score,
                        "fixed_count": 0,
                        "persistent_count": baseline_scan.total_findings,
                        "new_count": 0,
                        "gate_verdict": baseline_scan.security_gate_verdict,
                        "blocking_reasons": (baseline_scan.delta_summary or {}).get("blocking_reasons", [])[:5]
                    },
                    {
                        "scan_type": "Latest scan",
                        "scan_id": latest_scan.scan_id,
                        "scanned_at": latest_scan.scanned_at.isoformat(),
                        "active_findings": latest_scan.total_findings,
                        "delta_breakdown": f"{fixed_c} fixed, {persistent_c} persistent" + (f", {new_in_latest} new" if new_in_latest > 0 else ""),
                        "is_baseline": False,
                        "risk_score": latest_scan.risk_score,
                        "compliance_score": compliance_score,
                        "compliance_gain": compliance_gain_pct,
                        "fixed_count": fixed_c,
                        "persistent_count": persistent_c,
                        "new_count": new_in_latest,
                        "gate_verdict": latest_scan.security_gate_verdict,
                        "blocking_reasons": latest_delta.get("blocking_reasons", [])[:5]
                    }
                ]
        else:
            # Enrich existing scan_comparison entries with compliance scores if missing
            for cmp_item in scan_comparison:
                if "compliance_score" not in cmp_item:
                    if cmp_item.get("is_baseline"):
                        cmp_item["compliance_score"] = baseline_compliance_score
                    else:
                        cmp_item["compliance_score"] = compliance_score
                        cmp_item["compliance_gain"] = compliance_gain_pct

        return {
            "repository_id": repository_id,
            "total_tracked_findings": len(findings),
            "active_findings": open_c,
            "resolved_findings": resolved_c,
            "accepted_risk_findings": accepted_c,
            "reopened_findings": reopened_c,
            "critical_active": crit_open,
            "high_active": high_open,
            "latest_scan_id": latest_scan.scan_id if latest_scan else None,
            "latest_risk_score": latest_scan.risk_score if latest_scan else 0.0,
            "baseline_scan_id": baseline_scan.scan_id if baseline_scan else None,
            "baseline_findings": baseline_count,
            "baseline_risk_score": baseline_scan.risk_score if baseline_scan else 0.0,
            "finding_reduction_pct": finding_reduction_pct,
            "risk_reduction_pct": risk_reduction_pct,
            "improvement_pct": improvement_pct,
            "compliance_score": compliance_score,
            "baseline_compliance_score": baseline_compliance_score,
            "compliance_gain_pct": compliance_gain_pct,
            "mttr_days": mttr_days,
            "mttr_formatted": mttr_formatted,
            "mttr_seconds": avg_sec,
            "fixed_in_latest_scan": fixed_c,
            "new_in_latest_scan": new_in_latest,
            "persistent_in_latest_scan": persistent_c,
            "reopened_in_latest_scan": latest_delta.get("reopened_count", reopened_c),
            "security_gate_verdict": latest_scan.security_gate_verdict if latest_scan else "PASSED",
            "blocking_reasons": latest_delta.get("blocking_reasons", []),
            "blocking_findings": latest_delta.get("blocking_findings", []),
            "scan_comparison": scan_comparison
        }

    @classmethod
    def get_repository_trends(cls, repository_id: str, limit: int = 20, db: Optional[Session] = None) -> List[Dict[str, Any]]:
        """Returns chronological scan runs showing posture improvement curve."""
        if not db:
            return []

        scans = (
            db.query(ScanRunORM)
            .filter_by(repository_id=repository_id, status="COMPLETED")
            .order_by(ScanRunORM.scanned_at.asc())
            .limit(limit)
            .all()
        )

        timeline = []
        for idx, s in enumerate(scans):
            delta = s.delta_summary or {}
            is_baseline = (idx == 0)

            # Calculate cumulative compliance score for this scan
            fixed_so_far = db.query(RepoFindingORM).filter(
                RepoFindingORM.repository_id == repository_id,
                RepoFindingORM.resolved_at <= s.scanned_at
            ).count()
            active_in_scan = s.total_findings
            scope = fixed_so_far + active_in_scan
            if scope > 0:
                s_compliance = round((fixed_so_far / scope) * 100.0, 1)
            elif active_in_scan == 0:
                s_compliance = 100.0
            else:
                s_compliance = 0.0

            # Label for scan delta breakdown
            if is_baseline:
                delta_label = f"{s.total_findings} Baseline"
            else:
                parts = []
                if s.fixed_count > 0:
                    parts.append(f"{s.fixed_count} Fixed")
                if s.new_count > 0:
                    parts.append(f"+{s.new_count} New")
                if s.reopened_count > 0:
                    parts.append(f"! {s.reopened_count} Reopened")
                parts.append(f"{s.persistent_count} Persistent")
                delta_label = ", ".join(parts) if parts else f"{s.total_findings} Persistent"

            timeline.append({
                "scan_id": s.scan_id,
                "scanned_at": s.scanned_at.isoformat(),
                "branch": s.branch,
                "commit_sha": s.commit_sha,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "total_findings": s.total_findings,
                "new_count": s.new_count,
                "fixed_count": s.fixed_count,
                "persistent_count": s.persistent_count,
                "reopened_count": s.reopened_count,
                "compliance_score": s_compliance,
                "improvement_pct": delta.get("improvement_pct", 0.0),
                "finding_reduction_pct": delta.get("finding_reduction_pct", 0.0),
                "risk_reduction_pct": delta.get("risk_reduction_pct", 0.0),
                "security_gate_verdict": s.security_gate_verdict,
                "is_baseline": is_baseline,
                "delta_label": delta_label,
                "blocking_reasons": delta.get("blocking_reasons", [])
            })
        return timeline

    @classmethod
    def get_scan_diff(cls, scan_id_1: str, scan_id_2: str, db: Session) -> Dict[str, Any]:
        """Provides direct side-by-side comparison between any two arbitrary scans."""
        snaps1 = db.query(ScanFindingSnapshotORM).filter_by(scan_id=scan_id_1).all()
        snaps2 = db.query(ScanFindingSnapshotORM).filter_by(scan_id=scan_id_2).all()

        f_ids_1 = {s.finding_id: s for s in snaps1}
        f_ids_2 = {s.finding_id: s for s in snaps2}

        fixed_ids = set(f_ids_1.keys()) - set(f_ids_2.keys())
        new_ids = set(f_ids_2.keys()) - set(f_ids_1.keys())
        common_ids = set(f_ids_1.keys()) & set(f_ids_2.keys())

        return {
            "baseline_scan_id": scan_id_1,
            "target_scan_id": scan_id_2,
            "fixed_count": len(fixed_ids),
            "new_count": len(new_ids),
            "persistent_count": len(common_ids),
            "fixed_finding_ids": list(fixed_ids),
            "new_finding_ids": list(new_ids),
            "persistent_finding_ids": list(common_ids)
        }

    @classmethod
    def get_repository_findings(
        cls,
        repository_id: str,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        capability: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        db: Optional[Session] = None
    ) -> List[Dict[str, Any]]:
        """Returns list of tracked repository findings with lifecycle metadata, status and remediation metrics."""
        if not db:
            return []

        query = db.query(RepoFindingORM).filter_by(repository_id=repository_id)
        if status:
            st = status.upper()
            if st == "ACTIVE":
                query = query.filter(RepoFindingORM.status.in_(["OPEN", "REOPENED"]))
            elif st == "NEW":
                # Find latest scan for this repository
                latest_s = (
                    db.query(ScanRunORM)
                    .filter_by(repository_id=repository_id, status="COMPLETED")
                    .order_by(desc(ScanRunORM.scanned_at))
                    .first()
                )
                if latest_s:
                    query = query.filter(RepoFindingORM.first_seen_scan_id == latest_s.scan_id)
                else:
                    query = query.filter(RepoFindingORM.status == "OPEN")
            else:
                query = query.filter(RepoFindingORM.status == st)
        if severity:
            query = query.filter(RepoFindingORM.severity == severity.upper())
        if capability:
            query = query.filter(RepoFindingORM.capability == capability.upper())

        findings = query.order_by(desc(RepoFindingORM.last_seen_at)).offset(offset).limit(limit).all()

        results = []
        for f in findings:
            remediation_days = None
            remediation_formatted = None
            if f.resolved_at and f.first_seen_at:
                delta_sec = max(1.0, (f.resolved_at - f.first_seen_at).total_seconds())
                remediation_days = round(delta_sec / 86400.0, 2)
                remediation_formatted = format_mttr(delta_sec)

            results.append({
                "finding_id": f.finding_id,
                "repository_id": f.repository_id,
                "fingerprint": f.fingerprint,
                "fingerprint_version": f.fingerprint_version,
                "capability": f.capability,
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "status": f.status,
                "file_path": f.file_path,
                "current_line": f.current_line,
                "cwe": f.cwe,
                "cve": f.cve,
                "cvss_score": f.cvss_score,
                "epss_score": f.epss_score,
                "cisa_kev": f.cisa_kev,
                "remediation": f.remediation,
                "first_seen_at": f.first_seen_at.isoformat() if f.first_seen_at else None,
                "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
                "first_seen_scan_id": f.first_seen_scan_id,
                "last_seen_scan_id": f.last_seen_scan_id,
                "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
                "resolved_in_scan_id": f.resolved_in_scan_id,
                "sla_due_date": f.sla_due_date.isoformat() if f.sla_due_date else None,
                "remediation_days": remediation_days,
                "remediation_formatted": remediation_formatted,
            })
        return results
