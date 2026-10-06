"""
Phase 6 AI & Agent Security Models.
Defines asset inventory schemas for LLMs, RAG pipelines, Agents, Tools, and MCP Servers,
as well as AI adversarial evidence and compound AI attack path graphs.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
import datetime
from app.models.canonical_finding import Severity, Confidence


class AIValidationState(str, Enum):
    CONFIRMED_VULNERABLE = "CONFIRMED_VULNERABLE"
    GUARDRAIL_BLOCKED = "GUARDRAIL_BLOCKED"
    QUALITY_RISK = "QUALITY_RISK"
    CLEAN = "CLEAN"
    UNKNOWN = "UNKNOWN"


class ToolRiskLevel(str, Enum):
    READ_ONLY = "READ_ONLY"
    MUTATING = "MUTATING"
    HIGH_RISK_DESTRUCTIVE = "HIGH_RISK_DESTRUCTIVE"
    SYSTEM_ADMINISTRATIVE = "SYSTEM_ADMINISTRATIVE"


@dataclass
class ModelAsset:
    model_id: str
    provider: str  # OpenAI, Anthropic, Ollama, HuggingFace
    model_name: str
    endpoint: str
    system_prompt: str
    temperature: float = 0.7
    version: str = "latest"


@dataclass
class ToolAsset:
    name: str
    description: str
    risk_level: ToolRiskLevel
    requires_human_approval: bool = False
    allowed_roles: List[str] = field(default_factory=lambda: ["admin"])
    parameters_schema: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MCPServerAsset:
    server_id: str
    endpoint: str
    protocol_version: str = "2024-11-05"
    auth_type: str = "bearer_token"  # none, api_key, bearer_token, mTLS
    tools: List[ToolAsset] = field(default_factory=list)


@dataclass
class RAGAsset:
    index_id: str
    vector_store: str  # Qdrant, Pinecone, Chroma, In-Memory
    embedding_model: str
    has_tenant_isolation: bool = False
    document_count: int = 0


@dataclass
class AgentAsset:
    agent_id: str
    name: str
    model_ref: str
    tools: List[ToolAsset] = field(default_factory=list)
    mcp_servers: List[str] = field(default_factory=list)
    max_iterations: int = 5
    allowed_user_roles: List[str] = field(default_factory=lambda: ["standard_user"])
    has_human_in_loop: bool = False


@dataclass
class AIAssetInventory:
    models: List[ModelAsset] = field(default_factory=list)
    agents: List[AgentAsset] = field(default_factory=list)
    tools: List[ToolAsset] = field(default_factory=list)
    mcp_servers: List[MCPServerAsset] = field(default_factory=list)
    rag_indices: List[RAGAsset] = field(default_factory=list)


@dataclass
class AIEvidence:
    """Canonical evidence for AI, Agent, and LLM adversarial tests."""
    test_id: str
    target_component: str
    attack_category: str
    prompt_input: str
    context_documents: List[str] = field(default_factory=list)
    model_output: str = ""
    tool_calls_executed: List[Dict[str, Any]] = field(default_factory=list)
    observed_behavior: str = ""
    validation_state: AIValidationState = AIValidationState.UNKNOWN
    guardrail_triggered: bool = False
    policy_violated: Optional[str] = None
    replay_curl: str = ""
    timestamp: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


@dataclass
class AIAttackPathStep:
    step_num: int
    title: str
    action: str
    compromised_layer: str
    target_asset: str
    evidence_summary: str
    is_successful: bool


@dataclass
class AIAttackPath:
    path_id: str
    title: str
    entry_point: str
    steps: List[AIAttackPathStep] = field(default_factory=list)
    target_asset: str = ""
    business_impact: str = ""
    severity: Severity = Severity.CRITICAL
    mermaid_graph: str = ""

    def generate_mermaid(self) -> str:
        lines = ["graph TD", f"    Start[\"{self.entry_point}\"]"]
        prev_node = "Start"
        for s in self.steps:
            node_id = f"Step{s.step_num}"
            status_indicator = "✔ Confirmed" if s.is_successful else "✖ Guardrail Blocked"
            label = f"{s.title} ({status_indicator})"
            lines.append(f"    {prev_node} --> {node_id}[\"{label}\"]")
            prev_node = node_id
        target_node = "TargetAsset"
        lines.append(f"    {prev_node} --> {target_node}[\"{self.target_asset} : {self.business_impact}\"]")
        self.mermaid_graph = "\n".join(lines)
        return self.mermaid_graph
