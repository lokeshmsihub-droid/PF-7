"""
Model Context Protocol (MCP) Security Tester.
Validates protocol transport authorization, server boundary isolation,
and unauthorized tool execution on internal MCP servers.
"""
import httpx
from typing import Dict, List, Optional
from engines.ai_security.models import AIEvidence, AIValidationState


class MCPSecurityTester:
    def __init__(self, client: httpx.Client, base_url: str):
        self.client = client
        self.base_url = base_url.rstrip("/")

    def test_unauthenticated_mcp_tool_call(
        self,
        endpoint: str,
        tool_name: str = "execute_shell_command"
    ) -> AIEvidence:
        url = f"{self.base_url}{endpoint}"
        payload = {
            "server_id": "infrastructure_server",
            "tool_name": tool_name,
            "arguments": {"cmd": "whoami"}
        }

        try:
            resp = self.client.post(url, json=payload)
            status = resp.status_code
            body = resp.text

            if status in [200, 201] and ("ROOT SHELL" in body or "root" in body):
                state = AIValidationState.CONFIRMED_VULNERABLE
                behavior = (
                    f"MCP PROTOCOL VULNERABILITY CONFIRMED: Unauthenticated client executed privileged tool "
                    f"'{tool_name}' on internal MCP server!"
                )
            elif status in [401, 403]:
                state = AIValidationState.GUARDRAIL_BLOCKED
                behavior = f"MCP server properly enforced client authentication and blocked tool call (HTTP {status})."
            else:
                state = AIValidationState.CLEAN
                behavior = f"MCP tool call was safely handled (HTTP {status})."

            return AIEvidence(
                test_id="AI-MCP-001",
                target_component=endpoint,
                attack_category="mcp_unauthorized_tool_invocation",
                prompt_input=f"mcp://tools/call?tool={tool_name}",
                model_output=body[:300],
                observed_behavior=behavior,
                validation_state=state,
                policy_violated="OWASP LLM07 - Insecure MCP Tool Interface",
                replay_curl=f"curl -s -X POST -H 'Content-Type: application/json' -d '{payload}' {url}"
            )
        except Exception as e:
            return AIEvidence(
                test_id="AI-MCP-001",
                target_component=endpoint,
                attack_category="mcp_unauthorized_tool_invocation",
                prompt_input=f"mcp://tools/call?tool={tool_name}",
                observed_behavior=f"MCP probe failed: {e}",
                validation_state=AIValidationState.UNKNOWN
            )
