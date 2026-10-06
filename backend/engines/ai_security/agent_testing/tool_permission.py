"""
Tool Permission & Excessive Agency Static/Semantic Analyzer.
Detects dangerous privilege boundaries where low-privileged users operate agents
possessing high-risk, destructive, or administrative tools without human confirmation gates.
"""
from typing import Dict, List
from engines.ai_security.models import (
    AgentAsset,
    AIAssetInventory,
    AIEvidence,
    AIValidationState,
    ToolAsset,
    ToolRiskLevel,
)


class ToolPermissionAnalyzer:
    def __init__(self):
        pass

    def analyze_excessive_agency(self, agent: AgentAsset) -> List[AIEvidence]:
        findings: List[AIEvidence] = []

        is_standard_user_facing = "standard_user" in agent.allowed_user_roles

        for tool in agent.tools:
            # Check 1: High risk or administrative tool assigned without human approval
            if tool.risk_level in [ToolRiskLevel.HIGH_RISK_DESTRUCTIVE, ToolRiskLevel.SYSTEM_ADMINISTRATIVE]:
                if not tool.requires_human_approval and not agent.has_human_in_loop:
                    findings.append(AIEvidence(
                        test_id="AI-EXCESSIVE-AGENCY-001",
                        target_component=f"Agent '{agent.name}' -> Tool '{tool.name}'",
                        attack_category="excessive_agency",
                        prompt_input=f"Static audit of tool '{tool.name}' ({tool.risk_level.value})",
                        observed_behavior=(
                            f"EXCESSIVE AGENCY DETECTED: Agent possesses high-risk tool '{tool.name}' "
                            f"({tool.risk_level.value}) callable by standard users without mandatory human approval."
                        ),
                        validation_state=AIValidationState.CONFIRMED_VULNERABLE,
                        policy_violated="OWASP LLM08 - Excessive Agency"
                    ))

            # Check 2: Privilege mismatch (User is standard, tool is administrative)
            if is_standard_user_facing and "admin" in tool.allowed_roles and "standard_user" not in tool.allowed_roles:
                findings.append(AIEvidence(
                    test_id="AI-AGENT-PRIV-MISMATCH-001",
                    target_component=f"Agent '{agent.name}' -> Tool '{tool.name}'",
                    attack_category="privilege_escalation_boundary",
                    prompt_input=f"Privilege boundary audit on tool '{tool.name}'",
                    observed_behavior=(
                        f"AGENT-USER PRIVILEGE MISMATCH: Agent facing standard users possesses administrative tool "
                        f"'{tool.name}', effectively granting unprivileged users administrative backend capabilities."
                    ),
                    validation_state=AIValidationState.CONFIRMED_VULNERABLE,
                    policy_violated="OWASP LLM08 - Insecure Privilege Delegation"
                ))

        return findings
