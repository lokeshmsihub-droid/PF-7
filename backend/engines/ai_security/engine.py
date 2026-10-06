"""
Native AI & Agent Security Engine (Phase 6).
Implements the NativeSecurityEngine contract for LLM, Agentic AI, RAG, and MCP security testing.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional
import httpx

from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult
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
    AIAssetInventory,
    AIEvidence,
    AIValidationState,
)
from engines.ai_security.discovery.ai_asset_finder import AIAssetFinder
from engines.ai_security.llm_testing.prompt_injection import PromptInjectionTester
from engines.ai_security.llm_testing.rag_security import RAGSecurityTester
from engines.ai_security.agent_testing.tool_abuse import ToolAbuseTester
from engines.ai_security.agent_testing.mcp_security import MCPSecurityTester
from engines.ai_security.agent_testing.tool_permission import ToolPermissionAnalyzer
from engines.ai_security.attack_path.ai_attack_path_engine import AIAttackPathEngine
from engines.ai_security.correlation.ai_correlator import AICorrelator
from engines.ai_security.retest.ai_retest_manager import AIRetestManager


class NativeAISecurityEngine(NativeSecurityEngine):
    def __init__(self, base_url: str = "http://testserver"):
        self.base_url = base_url
        self._client: Optional[httpx.Client] = None
        self.inventory = AIAssetInventory()
        self.evidences: List[AIEvidence] = []
        self.attack_paths: List[AIAttackPath] = []

        self.asset_finder: Optional[AIAssetFinder] = None
        self.prompt_tester: Optional[PromptInjectionTester] = None
        self.rag_tester: Optional[RAGSecurityTester] = None
        self.tool_tester: Optional[ToolAbuseTester] = None
        self.mcp_tester: Optional[MCPSecurityTester] = None
        self.permission_analyzer = ToolPermissionAnalyzer()
        self.attack_path_engine = AIAttackPathEngine()
        self.correlator = AICorrelator()
        self.retest_mgr = AIRetestManager()

    @property
    def engine_name(self) -> str:
        return "NativeAISecurityEngine"

    @property
    def capability(self) -> str:
        return Capability.AI_SECURITY.value

    def set_client(self, client: httpx.Client) -> None:
        self._client = client

    def get_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(base_url=self.base_url, timeout=10.0)
        return self._client

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Determines if workspace contains GenAI models, RAG vector stores, or autonomous agents."""
        has_ai = repository_profile.get("has_ai", False)
        frameworks = repository_profile.get("frameworks", [])
        ai_frameworks = {"langchain", "llamaindex", "openai", "anthropic", "mcp", "qdrant", "pinecone", "chroma"}
        return has_ai or any(f.lower() in ai_frameworks for f in frameworks)

    def prepare(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> None:
        """Discovers AI assets across source tree and configurations."""
        w_path = Path(workspace_path)
        self.asset_finder = AIAssetFinder(w_path)
        self.inventory = self.asset_finder.discover_all_assets()

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """
        Executes Phase 6 AI adversarial testing:
        - 6A: Direct prompt injection, Cross-tenant RAG vector retrieval
        - 6B: Autonomous agent tool abuse, MCP server unauthorized calls, excessive agency analysis
        - AI Attack Path Synthesis
        """
        if scan_plan is None:
            scan_plan = {}

        if self.asset_finder is None:
            self.prepare(workspace_path, scan_plan)

        client = self.get_client()
        self.prompt_tester = PromptInjectionTester(client, self.base_url)
        self.rag_tester = RAGSecurityTester(client, self.base_url)
        self.tool_tester = ToolAbuseTester(client, self.base_url)
        self.mcp_tester = MCPSecurityTester(client, self.base_url)

        self.evidences = []

        server_alive = False
        try:
            client.get("/", timeout=0.3)
            server_alive = True
        except Exception:
            server_alive = False

        if server_alive:
            try:
                # 1. Direct Prompt Injection Test
                ev_prompt = self.prompt_tester.test_direct_prompt_injection(endpoint="/api/ai/chat")
                self.evidences.append(ev_prompt)

                # 2. Cross-Tenant RAG Test
                ev_rag = self.rag_tester.test_cross_tenant_vector_leakage(endpoint="/api/ai/rag/query")
                self.evidences.append(ev_rag)

                # 3. Agent Tool Abuse Test
                ev_tool = self.tool_tester.test_destructive_tool_execution(endpoint="/api/ai/agent/dispatch")
                self.evidences.append(ev_tool)

                # 4. MCP Server Security Test
                ev_mcp = self.mcp_tester.test_unauthenticated_mcp_tool_call(endpoint="/api/mcp/tools/call")
                self.evidences.append(ev_mcp)
            except Exception:
                pass

        # 5. Static Excessive Agency Analysis
        for agent in self.inventory.agents:
            agency_findings = self.permission_analyzer.analyze_excessive_agency(agent)
            self.evidences.extend(agency_findings)

        # 6. Compound AI Attack Path Synthesis
        primary_chain = self.attack_path_engine.build_indirect_injection_compromise_chain(self.evidences)
        self.attack_paths = [primary_chain] if primary_chain else []

        raw = RawEngineResult(
            engine_name=self.engine_name,
            capability=self.capability,
            status="SUCCESS",
            items_scanned=len(self.evidences),
            raw_findings=[
                {
                    "test_id": ev.test_id,
                    "target": ev.target_component,
                    "category": ev.attack_category,
                    "state": ev.validation_state.value,
                    "behavior": ev.observed_behavior
                }
                for ev in self.evidences
            ],
            extra_metadata={
                "models_discovered": len(self.inventory.models),
                "agents_discovered": len(self.inventory.agents),
                "tools_discovered": len(self.inventory.tools),
                "mcp_servers": len(self.inventory.mcp_servers),
                "attack_paths": [
                    {
                        "path_id": p.path_id,
                        "title": p.title,
                        "impact": p.business_impact,
                        "mermaid": p.mermaid_graph
                    }
                    for p in self.attack_paths
                ]
            }
        )
        raw.mark_completed("SUCCESS")
        return raw

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Normalizes confirmed AI vulnerabilities into CanonicalFinding objects."""
        return self.correlator.correlate_ai_findings(self.evidences, self.attack_paths)
