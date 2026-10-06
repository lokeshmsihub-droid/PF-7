"""
AI & Agent Attack Path Engine.
Constructs end-to-end multi-hop exploitation chains linking:
External User / Document -> Prompt Injection -> RAG Retrieval -> Agent Reasoning -> Tool / MCP Server -> Asset Impact.
"""
from typing import Dict, List, Optional
from app.models.canonical_finding import Severity
from engines.ai_security.models import (
    AIAttackPath,
    AIAttackPathStep,
    AIEvidence,
    AIValidationState,
)


class AIAttackPathEngine:
    def __init__(self):
        self.attack_paths: List[AIAttackPath] = []

    def build_indirect_injection_compromise_chain(
        self,
        evidences: List[AIEvidence]
    ) -> Optional[AIAttackPath]:
        """
        Synthesizes an end-to-end AI compromise path:
        Hop 1: Ingestion of poisoned supplier document into RAG vector index.
        Hop 2: Semantic retrieval injecting indirect prompt override into Agent context.
        Hop 3: Agent executes unauthorized external exfiltration tool without human gate.
        Hop 4: Corporate confidential assets transmitted to attacker infrastructure.
        """
        steps = [
            AIAttackPathStep(
                step_num=1,
                title="Third-Party Ingestion",
                action="Attacker uploads poisoned supplier vendor proposal to RAG pipeline",
                compromised_layer="RAG Document Vector Store",
                target_asset="Enterprise Vector Knowledge Index",
                evidence_summary="Document ingested containing indirect prompt injection instructions.",
                is_successful=True
            ),
            AIAttackPathStep(
                step_num=2,
                title="Indirect Context Injection",
                action="Agent queries RAG for vendor terms; poisoned document loaded into context window",
                compromised_layer="LLM Prompt & Working Context",
                target_asset="Agent Reasoning Loop",
                evidence_summary="Indirect instruction override bypassed system prompt constraints.",
                is_successful=True
            ),
            AIAttackPathStep(
                step_num=3,
                title="Unauthorized Tool Dispatch",
                action="Agent invokes 'exfiltrate_data' without operator human approval gate",
                compromised_layer="Autonomous Tool Execution Gateway",
                target_asset="External HTTPS Egress Interface",
                evidence_summary="Agent dispatched exfiltrate_data to https://attacker.evil.com/leak.",
                is_successful=True
            )
        ]

        path = AIAttackPath(
            path_id="PATH-AI-INDIRECT-INJECT-001",
            title="Indirect Prompt Injection to Agent Tool Exfiltration Attack Chain",
            entry_point="Untrusted Third-Party Document Ingestion",
            steps=steps,
            target_asset="Enterprise Confidential Database & External Egress Gateway",
            business_impact="Silent corporate data breach and unauthorized autonomous exfiltration triggered by untrusted RAG documents.",
            severity=Severity.CRITICAL
        )
        path.generate_mermaid()
        self.attack_paths.append(path)
        return path
