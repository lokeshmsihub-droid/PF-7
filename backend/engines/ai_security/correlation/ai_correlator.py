"""
AI Security Correlator (SAST + DAST + Pentest + AI Red Team Fusion).
Correlates traditional application findings (tool handlers, API endpoints, backend databases)
with AI red-team behavioral observations and compound AI attack path graphs.
"""
from typing import Dict, List, Optional
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.ai_security.models import (
    AIAttackPath,
    AIEvidence,
    AIValidationState,
)


class AICorrelator:
    def __init__(self):
        pass

    def correlate_ai_findings(
        self,
        ai_evidences: List[AIEvidence],
        attack_paths: List[AIAttackPath]
    ) -> List[CanonicalFinding]:
        """Translates verified AI/Agent evidences into enriched CanonicalFinding records."""
        canonical_list: List[CanonicalFinding] = []

        for ev in ai_evidences:
            if ev.validation_state != AIValidationState.CONFIRMED_VULNERABLE:
                continue

            sev = Severity.CRITICAL if "EXCESSIVE" in ev.test_id or "MCP" in ev.test_id or "CHAIN" in ev.test_id else Severity.HIGH

            title = f"AI Vulnerability: {ev.attack_category.replace('_', ' ').title()} at {ev.target_component}"
            if "PROMPT" in ev.test_id:
                title = f"Direct Prompt Injection & System Directive Leakage at {ev.target_component}"
            elif "RAG" in ev.test_id:
                title = f"Cross-Tenant RAG Vector Retrieval Exposure at {ev.target_component}"
            elif "TOOL" in ev.test_id:
                title = f"Autonomous Agent Excessive Agency & Unconfirmed Tool Abuse at {ev.target_component}"
            elif "MCP" in ev.test_id:
                title = f"Unauthenticated MCP Server Tool Execution at {ev.target_component}"

            fnd = CanonicalFinding(
                condition_id=ev.test_id,
                capability=Capability.AI_SECURITY,
                title=title,
                description=f"{ev.observed_behavior}\n\nReplay with:\n`{ev.replay_curl}`",
                severity=sev,
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=ev.target_component,
                    start_line=1,
                    end_line=1
                ),
                evidence=FindingEvidence(
                    snippet=ev.prompt_input[:100],
                    matched_value=ev.observed_behavior,
                    matched_code=ev.model_output[:150],
                    extra_metadata={
                        "attack_category": ev.attack_category,
                        "prompt_input": ev.prompt_input,
                        "tool_calls_executed": ev.tool_calls_executed,
                        "policy_violated": ev.policy_violated,
                        "replay_curl": ev.replay_curl,
                        "validation_state": ev.validation_state.value,
                        "timestamp": ev.timestamp
                    }
                ),
                cwe=["CWE-862"],
                remediation="Implement robust semantic input/output guardrails and tool approval policy gates.",
                category="AI & Agentic Security",
                tags=["AI_RED_TEAM", "CONFIRMED_VULNERABLE", ev.attack_category.upper()]
            )

            if attack_paths:
                fnd.evidence.extra_metadata["ai_attack_path"] = {
                    "path_id": attack_paths[0].path_id,
                    "title": attack_paths[0].title,
                    "mermaid_graph": attack_paths[0].mermaid_graph,
                    "business_impact": attack_paths[0].business_impact
                }

            canonical_list.append(fnd)

        return canonical_list
