"""
Periodic Scan Scheduler & Weekly Posture Improvement Digest Service.
Automates scheduled scans of default branches and generates week-over-week
security improvement analytics (Net Reduction, MTTR, Posture Improvement %, SLA Compliance).
"""
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models.orm import ScanRunORM, RepoFindingORM, ConnectorAccountORM
from app.services.finding_lifecycle_service import FindingLifecycleService, get_utc_now


class PeriodicScanScheduler:
    """Manages scheduled default-branch scans and generates periodic improvement digests."""

    # Default in-memory schedule configuration
    _config: Dict[str, Any] = {
        "cadence": "WEEKLY",  # WEEKLY | DAILY | BIWEEKLY
        "enabled": True,
        "default_branch": "main",
        "last_run_at": None,
        "next_run_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    }

    @classmethod
    def get_schedule_config(cls) -> Dict[str, Any]:
        """Returns the current periodic scan configuration."""
        return cls._config

    @classmethod
    def update_schedule_config(cls, cadence: str = "WEEKLY", enabled: bool = True) -> Dict[str, Any]:
        """Updates cadence and next scheduled execution time."""
        days = 1 if cadence == "DAILY" else 14 if cadence == "BIWEEKLY" else 7
        cls._config["cadence"] = cadence.upper()
        cls._config["enabled"] = enabled
        cls._config["next_run_at"] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
        return cls._config

    @classmethod
    def generate_weekly_improvement_digest(
        cls,
        tenant_id: Optional[str] = None,
        days_window: int = 7,
        db: Optional[Session] = None
    ) -> Dict[str, Any]:
        """
        Calculates organizational and per-repository security improvements over the specified window (default 7 days).
        
        Metrics:
        - Net Finding Reduction: Previous Active - Current Active
        - Posture Improvement %: (R_prev - R_curr) / R_prev * 100
        - MTTR: Average resolution turnaround time
        - SLA Compliance: Percentage of findings resolved within SLA due date
        """
        if not db:
            return {
                "period": f"Past {days_window} Days",
                "generated_at": get_utc_now().isoformat(),
                "repositories_evaluated": 0,
                "overall_improvement_pct": 0.0,
                "total_remediated_flaws": 0,
                "net_finding_reduction": 0,
                "average_mttr_days": 0.0,
                "sla_compliance_pct": 100.0,
                "repository_summaries": []
            }

        now = get_utc_now()
        window_start = now - timedelta(days=days_window)

        # 1. Distinct repositories with scan activity
        repo_query = db.query(ScanRunORM.repository_id).distinct()
        if tenant_id:
            repo_query = repo_query.filter(ScanRunORM.tenant_id == tenant_id)
        repo_ids = [r[0] for r in repo_query.all()]

        repo_summaries = []
        fleet_prev_risk = 0.0
        fleet_curr_risk = 0.0
        fleet_fixed = 0
        fleet_new = 0
        fleet_net_reduction = 0
        mttr_values = []
        sla_compliant_count = 0
        total_resolved_findings = 0

        for r_id in repo_ids:
            # Scans in chronological order
            scans = (
                db.query(ScanRunORM)
                .filter_by(repository_id=r_id, status="COMPLETED")
                .order_by(desc(ScanRunORM.scanned_at))
                .limit(10)
                .all()
            )
            if not scans:
                continue

            curr_scan = scans[0]
            # Baseline scan prior to or near the start of the window
            prev_candidates = [s for s in scans[1:] if s.scanned_at <= window_start]
            prev_scan = prev_candidates[0] if prev_candidates else (scans[1] if len(scans) > 1 else None)

            # Resolved findings in this window
            resolved_flaws = (
                db.query(RepoFindingORM)
                .filter(
                    RepoFindingORM.repository_id == r_id,
                    RepoFindingORM.status == "RESOLVED",
                    RepoFindingORM.resolved_at >= window_start
                )
                .all()
            )

            curr_risk = curr_scan.risk_score
            prev_risk = prev_scan.risk_score if prev_scan else curr_risk
            fleet_curr_risk += curr_risk
            fleet_prev_risk += prev_risk

            # Improvement percentage formula: (R_prev - R_curr) / R_prev * 100
            repo_imp_pct = 0.0
            if prev_risk > 0 and prev_risk >= curr_risk:
                repo_imp_pct = round(((prev_risk - curr_risk) / prev_risk) * 100.0, 1)

            # Net reduction: Previous Active - Current Active
            prev_total = prev_scan.total_findings if prev_scan else curr_scan.total_findings
            net_red = prev_total - curr_scan.total_findings
            fleet_net_reduction += net_red

            # Fixed & New counts
            f_count = curr_scan.fixed_count or len(resolved_flaws)
            n_count = curr_scan.new_count
            fleet_fixed += f_count
            fleet_new += n_count

            # MTTR calculation
            repo_mttrs = []
            for f in resolved_flaws:
                total_resolved_findings += 1
                if f.resolved_at and f.first_seen_at:
                    dur_days = (f.resolved_at - f.first_seen_at).total_seconds() / 86400.0
                    repo_mttrs.append(dur_days)
                    mttr_values.append(dur_days)
                # Check SLA compliance
                if f.sla_due_date:
                    if f.resolved_at <= f.sla_due_date:
                        sla_compliant_count += 1
                else:
                    sla_compliant_count += 1

            avg_repo_mttr = round(sum(repo_mttrs) / len(repo_mttrs), 2) if repo_mttrs else 0.0

            repo_summaries.append({
                "repository_id": r_id,
                "current_risk_score": curr_risk,
                "previous_risk_score": prev_risk,
                "improvement_pct": repo_imp_pct,
                "current_findings": curr_scan.total_findings,
                "net_reduction": net_red,
                "remediated_count": f_count,
                "new_count": n_count,
                "mttr_days": avg_repo_mttr,
                "latest_scan_id": curr_scan.scan_id,
                "baseline_scan_id": prev_scan.scan_id if prev_scan else None,
                "security_gate_verdict": curr_scan.security_gate_verdict
            })

        # Organization-level rollups
        fleet_imp_pct = 0.0
        if fleet_prev_risk > 0 and fleet_prev_risk >= fleet_curr_risk:
            fleet_imp_pct = round(((fleet_prev_risk - fleet_curr_risk) / fleet_prev_risk) * 100.0, 1)

        avg_fleet_mttr = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0.0
        sla_pct = 100.0
        if total_resolved_findings > 0:
            sla_pct = round((sla_compliant_count / total_resolved_findings) * 100.0, 1)

        return {
            "period": f"Past {days_window} Days (Weekly Digest)",
            "cadence": cls._config["cadence"],
            "generated_at": now.isoformat(),
            "repositories_evaluated": len(repo_summaries),
            "overall_improvement_pct": fleet_imp_pct,
            "total_remediated_flaws": fleet_fixed,
            "new_flaws_introduced": fleet_new,
            "net_finding_reduction": fleet_net_reduction,
            "average_mttr_days": avg_fleet_mttr,
            "sla_compliance_pct": sla_pct,
            "repository_summaries": repo_summaries
        }
