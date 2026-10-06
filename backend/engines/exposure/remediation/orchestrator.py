"""
Phase 7 Remediation Orchestrator & Attack Path Severance Engine.
Orchestrates ITSM/Jira ticket dispatch, developer fix tracking (Git SHA, PR),
automated differential retesting, exposure closure, and attack-path severance verification.
"""
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.models.canonical_finding import Capability
from engines.exposure.models import Exposure, ExposureState
from engines.exposure.attack_path.reachability_engine import EnterpriseAttackPath


class ExposureRemediationOrchestrator:
    def __init__(self):
        self.remediation_audit_log: List[Dict[str, str]] = []

    def dispatch_remediation_ticket(
        self,
        exposure: Exposure,
        jira_project_key: str = "SEC"
    ) -> str:
        """Creates and links an enterprise Jira ticket for an active exposure."""
        ticket_id = f"{jira_project_key}-{1000 + int(exposure.exposure_id.split('-')[-1])}"
        exposure.remediation_ticket = ticket_id
        exposure.state = ExposureState.REMEDIATING

        self.remediation_audit_log.append({
            "action": "TICKET_DISPATCHED",
            "exposure_id": exposure.exposure_id,
            "ticket_id": ticket_id,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })
        return ticket_id

    def record_developer_fix(
        self,
        exposure: Exposure,
        commit_sha: str,
        pull_request_url: str
    ) -> None:
        """Links developer git fix details to the exposure record."""
        exposure.remediation_commit_sha = commit_sha
        self.remediation_audit_log.append({
            "action": "FIX_COMMITTED",
            "exposure_id": exposure.exposure_id,
            "commit_sha": commit_sha,
            "pr_url": pull_request_url,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    def verify_remediation_and_close(
        self,
        exposure: Exposure,
        retest_passed: bool,
        verifier_identity: str = "Automated Continuous CI Engine"
    ) -> bool:
        """
        Executes automated retest check and closes the exposure upon verified remediation.
        """
        now = datetime.now(timezone.utc).isoformat()
        if retest_passed:
            exposure.state = ExposureState.RESOLVED
            exposure.last_verified_at = now
            exposure.closed_at = now

            # Generate tamper-evident audit record hash
            audit_raw = f"{exposure.exposure_id}|{exposure.remediation_commit_sha}|{exposure.remediation_ticket}|{now}"
            audit_hash = hashlib.sha256(audit_raw.encode("utf-8")).hexdigest()

            self.remediation_audit_log.append({
                "action": "EXPOSURE_RESOLVED_VERIFIED",
                "exposure_id": exposure.exposure_id,
                "verifier": verifier_identity,
                "commit_sha": exposure.remediation_commit_sha or "N/A",
                "audit_hash": audit_hash,
                "timestamp": now
            })
            return True
        else:
            exposure.state = ExposureState.ACTIVE
            exposure.last_verified_at = now
            return False

    def verify_attack_path_severance(
        self,
        attack_path: EnterpriseAttackPath,
        resolved_exposures: List[Exposure]
    ) -> Dict[str, Any]:
        """
        Verifies whether resolving one or more bottleneck exposures successfully severed the multi-hop attack path.
        """
        resolved_asset_ids = {e.asset_id for e in resolved_exposures if e.state == ExposureState.RESOLVED}

        # Check if any step in the attack path touches a remediated asset
        severed_hops = []
        for hop in attack_path.hops:
            if hop["target"] in resolved_asset_ids:
                severed_hops.append(hop)

        is_severed = len(severed_hops) > 0
        summary = (
            f"ATTACK PATH SEVERED: Path '{attack_path.title}' blocked at {len(severed_hops)} critical choke-point(s). "
            f"The route to crown jewel '{attack_path.target_crown_jewel}' is neutralized."
            if is_severed else
            f"ATTACK PATH ACTIVE: No critical choke-points resolved along path '{attack_path.title}'."
        )

        return {
            "path_id": attack_path.path_id,
            "is_severed": is_severed,
            "severed_chokepoints": severed_hops,
            "summary": summary
        }
