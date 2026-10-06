"""
Enterprise Asset Discovery & Inventory Synthesizer.
Discovers and models enterprise assets across Codebases, APIs, Cloud Storage, Databases,
Dependencies, and AI/Agent ecosystems into a unified inventory.
"""
from pathlib import Path
from typing import Dict, List, Optional
from engines.exposure.models import (
    AssetCriticality,
    AssetType,
    DataSensitivity,
    EnvironmentTier,
    UnifiedAsset,
    UnifiedAssetInventory,
)
from engines.ai_security.discovery.ai_asset_finder import AIAssetFinder


class EnterpriseAssetFinder:
    def __init__(self, workspace_root: Path):
        self.workspace_root = workspace_root
        self.inventory = UnifiedAssetInventory()

    def discover_enterprise_assets(self) -> UnifiedAssetInventory:
        """Discovers all traditional and AI assets and registers them."""
        # 1. Register Core Source Repository & Application
        repo_asset = UnifiedAsset(
            asset_id="AST-REPO-PF7-CORE",
            asset_type=AssetType.REPOSITORY,
            name="PF-7 Enterprise Core Security Platform",
            owner="Engineering Lead",
            business_unit="Core Platform Security",
            environment=EnvironmentTier.PRODUCTION,
            criticality=AssetCriticality.CRITICAL,
            technology="Python / FastAPI / TypeScript",
            repository="github.com/enterprise/pf-7-platform",
            dependencies=["AST-DB-CUSTOMER-CORE"],
            compliance_scope=["SOC2", "ISO27001", "EU_AI_ACT", "NIST_SSDF"],
            is_internet_facing=False,
            data_sensitivity=DataSensitivity.CONFIDENTIAL
        )
        self.inventory.register_asset(repo_asset)

        # 2. Register Public API Gateway
        api_asset = UnifiedAsset(
            asset_id="AST-API-GATEWAY",
            asset_type=AssetType.API,
            name="Public Ingress API Gateway",
            owner="DevOps & SecOps",
            business_unit="Infrastructure Operations",
            environment=EnvironmentTier.PRODUCTION,
            criticality=AssetCriticality.HIGH,
            technology="FastAPI / Nginx",
            repository="github.com/enterprise/pf-7-platform",
            dependencies=["AST-REPO-PF7-CORE"],
            controls=["AC-1", "IA-2", "SC-8"],
            compliance_scope=["SOC2", "ISO27001"],
            is_internet_facing=True,
            data_sensitivity=DataSensitivity.INTERNAL
        )
        self.inventory.register_asset(api_asset)

        # 3. Register Crown Jewel Production Database
        db_asset = UnifiedAsset(
            asset_id="AST-DB-CUSTOMER-CORE",
            asset_type=AssetType.DATABASE,
            name="Multi-Tenant Customer & Financial Database",
            owner="Data Engineering",
            business_unit="Enterprise Finance & Billing",
            environment=EnvironmentTier.PRODUCTION,
            criticality=AssetCriticality.CRITICAL,
            technology="PostgreSQL 16 High-Availability",
            deployment="aws:rds:us-east-1:prod-db-cluster",
            dependencies=[],
            controls=["AC-3", "SC-13", "SC-28"],
            compliance_scope=["SOC2", "ISO27001"],
            is_internet_facing=False,
            data_sensitivity=DataSensitivity.RESTRICTED
        )
        self.inventory.register_asset(db_asset)

        # 4. Discover AI Assets via AIAssetFinder
        ai_finder = AIAssetFinder(self.workspace_root)
        ai_inv = ai_finder.discover_all_assets()

        # Register AI Models
        for model in ai_inv.models:
            m_asset = UnifiedAsset(
                asset_id=f"AST-AI-MODEL-{model.model_id.upper()}",
                asset_type=AssetType.AI_MODEL,
                name=f"LLM Engine: {model.model_name} ({model.provider})",
                owner="AI Platform Team",
                business_unit="Enterprise AI Innovation",
                environment=EnvironmentTier.PRODUCTION,
                criticality=AssetCriticality.HIGH,
                technology=f"{model.provider} API",
                controls=["OWASP-LLM01", "EU-AI-ACT-ART15"],
                compliance_scope=["EU_AI_ACT", "SOC2"],
                is_internet_facing=True,
                data_sensitivity=DataSensitivity.INTERNAL,
                metadata={"provider": model.provider, "endpoint": model.endpoint}
            )
            self.inventory.register_asset(m_asset)

        # Register AI Agents
        for agent in ai_inv.agents:
            ag_asset = UnifiedAsset(
                asset_id=f"AST-AI-AGENT-{agent.agent_id.upper()}",
                asset_type=AssetType.AI_AGENT,
                name=f"Autonomous Agent: {agent.name}",
                owner="AI Platform Team",
                business_unit="Customer Operations Automation",
                environment=EnvironmentTier.PRODUCTION,
                criticality=AssetCriticality.CRITICAL,
                technology="LangGraph / OpenAI ReAct",
                dependencies=[f"AST-AI-MODEL-MODEL_1"],
                controls=["EU-AI-ACT-ART14", "OWASP-LLM08"],
                compliance_scope=["EU_AI_ACT", "SOC2"],
                is_internet_facing=True,
                data_sensitivity=DataSensitivity.CONFIDENTIAL,
                metadata={"has_human_in_loop": agent.has_human_in_loop}
            )
            self.inventory.register_asset(ag_asset)

        # Register AI Dispatched Tools
        for tool in ai_inv.tools:
            t_asset = UnifiedAsset(
                asset_id=f"AST-AI-TOOL-{tool.name.upper()}",
                asset_type=AssetType.AI_TOOL,
                name=f"Agent Tool: {tool.name}",
                owner="Core Backend Team",
                business_unit="Customer Operations Automation",
                environment=EnvironmentTier.PRODUCTION,
                criticality=AssetCriticality.CRITICAL if tool.requires_human_approval else AssetCriticality.MEDIUM,
                technology="Python Function",
                controls=["AC-6", "OWASP-LLM08"],
                compliance_scope=["SOC2", "EU_AI_ACT"],
                is_internet_facing=False,
                data_sensitivity=DataSensitivity.CONFIDENTIAL,
                metadata={"risk_level": tool.risk_level.value, "requires_approval": tool.requires_human_approval}
            )
            self.inventory.register_asset(t_asset)

        # Register MCP Servers
        for mcp in ai_inv.mcp_servers:
            mcp_asset = UnifiedAsset(
                asset_id=f"AST-MCP-{mcp.server_id.upper()}",
                asset_type=AssetType.MCP_SERVER,
                name=f"Model Context Protocol Server: {mcp.server_id}",
                owner="DevOps & Platform Engineering",
                business_unit="Infrastructure Operations",
                environment=EnvironmentTier.PRODUCTION,
                criticality=AssetCriticality.CRITICAL,
                technology=f"MCP Protocol v{mcp.protocol_version}",
                controls=["IA-2", "AC-3"],
                compliance_scope=["SOC2", "ISO27001", "EU_AI_ACT"],
                is_internet_facing=False,
                data_sensitivity=DataSensitivity.RESTRICTED,
                metadata={"endpoint": mcp.endpoint, "auth_type": mcp.auth_type}
            )
            self.inventory.register_asset(mcp_asset)

        # Register RAG Knowledge Base
        rag_asset = UnifiedAsset(
            asset_id="AST-RAG-CORP-KNOWLEDGE",
            asset_type=AssetType.RAG_KNOWLEDGE_BASE,
            name="Enterprise Multi-Tenant Vector Knowledge Store",
            owner="Enterprise Knowledge Lead",
            business_unit="Corporate Knowledge",
            environment=EnvironmentTier.PRODUCTION,
            criticality=AssetCriticality.HIGH,
            technology="Qdrant Vector Database",
            dependencies=["AST-DB-CUSTOMER-CORE"],
            controls=["AC-3", "OWASP-LLM06"],
            compliance_scope=["SOC2", "EU_AI_ACT"],
            is_internet_facing=False,
            data_sensitivity=DataSensitivity.RESTRICTED
        )
        self.inventory.register_asset(rag_asset)

        return self.inventory
