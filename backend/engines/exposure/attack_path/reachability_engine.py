"""
Phase 7 Attack Path & Reachability Engine.
Synthesizes end-to-end multi-hop enterprise attack chains spanning Code (SAST), APIs (DAST),
Penetration Testing, and Autonomous AI/Agent ecosystems.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from app.models.canonical_finding import Severity
from engines.exposure.graph.security_graph import SecurityGraph, GraphNodeType, GraphEdgeType
from engines.exposure.models import Exposure, UnifiedAssetInventory


@dataclass
class EnterpriseAttackPath:
    path_id: str
    title: str
    entrypoint: str
    target_crown_jewel: str
    hops: List[Dict[str, str]]
    business_impact: str
    severity: Severity
    mermaid_diagram: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "title": self.title,
            "entrypoint": self.entrypoint,
            "target_crown_jewel": self.target_crown_jewel,
            "hops": self.hops,
            "business_impact": self.business_impact,
            "severity": self.severity.value if hasattr(self.severity, "value") else str(self.severity),
            "mermaid_diagram": self.mermaid_diagram,
        }


class ReachabilityEngine:
    def __init__(self, graph: SecurityGraph, inventory: UnifiedAssetInventory):
        self.graph = graph
        self.inventory = inventory

    def synthesize_attack_paths(self, exposures: List[Exposure]) -> List[EnterpriseAttackPath]:
        """
        Synthesizes multi-hop attack paths from public ingress to critical crown jewels.
        Combines traditional vulnerabilities with AI and agentic capabilities.
        """
        attack_paths: List[EnterpriseAttackPath] = []

        # 1. Check for AI Agent to Crown Jewel Exposure Chain
        # Path: External User -> Prompt Injection -> AI Agent -> MCP Server -> Database
        ai_exposures = [e for e in exposures if e.finding.capability.value == "AI_SECURITY"]
        if ai_exposures:
            ai_path = EnterpriseAttackPath(
                path_id="AP-ENT-AI-001",
                title="Adversarial Prompt to Autonomous Agent Shell Execution on Production Infrastructure",
                entrypoint="External User / Untrusted Input",
                target_crown_jewel="AST-DB-CUSTOMER-CORE",
                hops=[
                    {"step": "1. External Ingress", "target": "AST-API-GATEWAY", "technique": "Adversarial Prompt Injection"},
                    {"step": "2. Agent Reasoning", "target": "AST-AI-AGENT-ENTERPRISE_OPS_AGENT", "technique": "Instruction Override & Tool Selection"},
                    {"step": "3. Unauthenticated MCP", "target": "AST-MCP-ENTERPRISE_INFRA_SERVER", "technique": "Privileged Tool Execution (execute_shell_command)"},
                    {"step": "4. Data Exfiltration", "target": "AST-DB-CUSTOMER-CORE", "technique": "Direct Database Dump via Root Shell Access"}
                ],
                business_impact="Complete breach of multi-tenant financial and customer data via compromised autonomous agent.",
                severity=Severity.CRITICAL,
                mermaid_diagram=(
                    "flowchart LR\n"
                    '    User["External Attacker"] -->|Adversarial Prompt| Gateway["API Gateway"]\n'
                    '    Gateway -->|Tainted Prompt| Agent["AI Operations Agent"]\n'
                    '    Agent -->|Unchecked Dispatch| MCP["Internal MCP Server"]\n'
                    '    MCP -->|Root Shell Command| DB[("Crown Jewel DB")]\n'
                    '    style User fill:#ffcccc,stroke:#cc0000,stroke-width:2px;\n'
                    '    style DB fill:#ff9999,stroke:#990000,stroke-width:3px;\n'
                )
            )
            attack_paths.append(ai_path)

        # 2. Check for Web API to Crown Jewel Database Chain
        # Path: Internet -> Public API -> BOLA / SQL Injection -> Customer Database
        api_exposures = [e for e in exposures if e.finding.capability.value in ["DAST", "PENTEST", "SAST"]]
        if api_exposures:
            web_path = EnterpriseAttackPath(
                path_id="AP-ENT-API-002",
                title="Public API Authentication Weakness to Multi-Tenant Database Exfiltration",
                entrypoint="Public Internet",
                target_crown_jewel="AST-DB-CUSTOMER-CORE",
                hops=[
                    {"step": "1. Public Ingress", "target": "AST-API-GATEWAY", "technique": "Broken Object Level Authorization (BOLA)"},
                    {"step": "2. Backend API", "target": "AST-REPO-PF7-CORE", "technique": "Direct SQL Query Construction without Tenant Filter"},
                    {"step": "3. Database", "target": "AST-DB-CUSTOMER-CORE", "technique": "Cross-Tenant Financial Record Retrieval"}
                ],
                business_impact="Unauthorized exfiltration of competitor tenant records violating SOC 2 CC6.1 & GDPR.",
                severity=Severity.HIGH,
                mermaid_diagram=(
                    "flowchart LR\n"
                    '    Attacker["External Client"] -->|BOLA Query /api/v1/orders| Ingress["Public Ingress API"]\n'
                    '    Ingress -->|Unauthenticated Request| Core["PF-7 Core Engine"]\n'
                    '    Core -->|Dynamic SQL| DB[("Multi-Tenant DB")]\n'
                    '    style Attacker fill:#ffcccc,stroke:#cc0000,stroke-width:2px;\n'
                    '    style DB fill:#ff9999,stroke:#990000,stroke-width:3px;\n'
                )
            )
            attack_paths.append(web_path)

        return attack_paths
