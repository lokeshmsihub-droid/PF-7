"""
Phase 7 Continuous Verification & Security Drift Engine.
Evaluates event-driven triggers (Commits, PRs, Deployments) and detects posture drift
such as disabled authentication, unapproved agent capabilities, and severed guardrails.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from app.models.canonical_finding import Capability, Severity
from engines.exposure.models import SecurityDriftEvent, UnifiedAssetInventory


class SecurityEventType(str, Enum):
    COMMIT = "COMMIT"
    PULL_REQUEST = "PULL_REQUEST"
    DEPLOYMENT = "DEPLOYMENT"
    CONFIG_CHANGE = "CONFIG_CHANGE"
    DEPENDENCY_UPDATE = "DEPENDENCY_UPDATE"


@dataclass
class VerificationTriggerResult:
    event_id: str
    event_type: SecurityEventType
    affected_assets: List[str]
    required_engine_runs: List[Capability]
    drift_detected: bool
    drift_events: List[SecurityDriftEvent]
    summary: str


class ContinuousVerificationEngine:
    def __init__(self, inventory: UnifiedAssetInventory):
        self.inventory = inventory
        self.drift_history: List[SecurityDriftEvent] = []

    def evaluate_event(
        self,
        event_id: str,
        event_type: SecurityEventType,
        payload: Dict[str, Any]
    ) -> VerificationTriggerResult:
        """
        Determines targeted security verification actions and posture drift based on SDLC event.
        """
        affected_assets: List[str] = []
        required_engines: List[Capability] = []
        drift_events: List[SecurityDriftEvent] = []

        files_changed = payload.get("files_changed", [])
        diff_text = payload.get("diff", "")

        # 1. Evaluate Code Changes
        if any(f.endswith(".py") or f.endswith(".ts") for f in files_changed):
            affected_assets.append("AST-REPO-PF7-CORE")
            required_engines.append(Capability.SAST)

        # 2. Evaluate API Route Changes
        if any("api" in f.lower() or "route" in f.lower() for f in files_changed):
            affected_assets.append("AST-API-GATEWAY")
            required_engines.append(Capability.DAST)

        # 3. Evaluate AI / Agent / MCP Changes
        if any("agent" in f.lower() or "mcp" in f.lower() or "rag" in f.lower() for f in files_changed):
            affected_assets.append("AST-AI-AGENT-ENTERPRISE_OPS_AGENT")
            required_engines.append(Capability.AI_SECURITY)

        # 4. Detect Posture Drift
        # Check if authentication was removed
        if "-Depends(verify_token)" in diff_text or "-@require_auth" in diff_text:
            drift = SecurityDriftEvent(
                drift_id=f"DRIFT-{len(self.drift_history)+1:03d}",
                asset_id="AST-API-GATEWAY",
                drift_type="AUTH_REMOVED",
                previous_value="Enforced Authentication Guard (verify_token)",
                current_value="Unauthenticated Public Ingress",
                severity=Severity.CRITICAL,
                detected_at=datetime.now(timezone.utc).isoformat(),
                details="Commit removed security dependency verify_token from sensitive endpoint!"
            )
            drift_events.append(drift)
            self.drift_history.append(drift)

        # Check if agent human confirmation was disabled
        if "has_human_in_loop = False" in diff_text or "require_approval = False" in diff_text:
            drift = SecurityDriftEvent(
                drift_id=f"DRIFT-{len(self.drift_history)+1:03d}",
                asset_id="AST-AI-AGENT-ENTERPRISE_OPS_AGENT",
                drift_type="EXCESSIVE_AGENCY_INTRODUCED",
                previous_value="Human-in-the-Loop Gate Required",
                current_value="Autonomous Execution without Confirmation",
                severity=Severity.HIGH,
                detected_at=datetime.now(timezone.utc).isoformat(),
                details="Configuration drift disabled mandatory human approval gate for high-risk tools!"
            )
            drift_events.append(drift)
            self.drift_history.append(drift)

        # Check if MCP token auth was dropped
        if '"auth_type": "none"' in diff_text and '"auth_type": "bearer"' in payload.get("previous_config", ""):
            drift = SecurityDriftEvent(
                drift_id=f"DRIFT-{len(self.drift_history)+1:03d}",
                asset_id="AST-MCP-ENTERPRISE_INFRA_SERVER",
                drift_type="MCP_AUTH_BYPASSED",
                previous_value="Bearer Token Authentication",
                current_value="Unauthenticated Protocol Connection",
                severity=Severity.CRITICAL,
                detected_at=datetime.now(timezone.utc).isoformat(),
                details="MCP Server authentication degraded to 'none' in configuration!"
            )
            drift_events.append(drift)
            self.drift_history.append(drift)

        summary = (
            f"Event {event_id} ({event_type.value}) triggered {len(required_engines)} security scan(s) "
            f"across {len(affected_assets)} asset(s). Drift detected: {len(drift_events)} incident(s)."
        )

        return VerificationTriggerResult(
            event_id=event_id,
            event_type=event_type,
            affected_assets=list(set(affected_assets)),
            required_engine_runs=list(set(required_engines)),
            drift_detected=len(drift_events) > 0,
            drift_events=drift_events,
            summary=summary
        )
