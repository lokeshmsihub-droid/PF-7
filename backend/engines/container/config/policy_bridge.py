"""
Container Image Configuration and Dockerfile Hardening Policy Bridge.
Evaluates Dockerfile instructions and reconstructed image configs against container security rules.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from engines.container.models import ContainerFinding, ContainerImageMetadata


class ContainerConfigBridge:
    """Evaluates container security hardening checks on Dockerfile source or reconstructed image config."""

    SENSITIVE_ENV_REGEX = re.compile(r"^\s*(?:ENV|ARG)\s+.*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)", re.IGNORECASE)

    @classmethod
    def analyze_dockerfile_source(cls, content: str, file_path: str = "Dockerfile") -> List[ContainerFinding]:
        findings: List[ContainerFinding] = []
        lines = content.splitlines()
        has_user = False

        for idx, line in enumerate(lines, start=1):
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue

            # 1. User check
            if clean.upper().startswith("USER"):
                has_user = True
                parts = clean.split()
                user_val = parts[1] if len(parts) > 1 else ""
                if user_val in {"root", "0"}:
                    findings.append(
                        ContainerFinding(
                            id=f"CONTAINER-USER-ROOT-{file_path}-{idx}",
                            finding_type="dockerfile",
                            rule_id="CONTAINER-USER-ROOT",
                            title="Container Running as Root User",
                            description="Running container processes as root violates least-privilege principles.",
                            severity="HIGH",
                            file_path=file_path,
                            line_number=idx,
                            snippet=clean,
                            source_snippet=f"{idx:>5}┆ {clean}",
                            remediation="Specify a dedicated non-root user (e.g. USER appuser).",
                        )
                    )

            # 2. Exposed SSH check (port 22)
            elif clean.upper().startswith("EXPOSE"):
                if "22" in clean.split():
                    findings.append(
                        ContainerFinding(
                            id=f"CONTAINER-SSH-EXPOSED-{file_path}-{idx}",
                            finding_type="dockerfile",
                            rule_id="CONTAINER-SSH-EXPOSED",
                            title="SSH Port Exposed in Container",
                            description="Port 22 (SSH) is exposed. SSH should not run inside application containers.",
                            severity="HIGH",
                            file_path=file_path,
                            line_number=idx,
                            snippet=clean,
                            source_snippet=f"{idx:>5}┆ {clean}",
                            remediation="Remove EXPOSE 22 and manage containers using orchestrator tools.",
                        )
                    )

            # 3. Sensitive secret in ENV / ARG
            elif cls.SENSITIVE_ENV_REGEX.search(clean):
                findings.append(
                    ContainerFinding(
                        id=f"CONTAINER-HARDCODED-SECRET-ARG-{file_path}-{idx}",
                        finding_type="dockerfile",
                        rule_id="CONTAINER-HARDCODED-SECRET-ARG",
                        title="Sensitive Secret in Dockerfile ARG/ENV",
                        description="Storing secrets in Dockerfile build args persists them in image metadata layers.",
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=idx,
                        snippet=clean,
                        source_snippet=f"{idx:>5}┆ {clean}",
                        remediation="Inject secrets at runtime using volume mounts or environment variables.",
                    )
                )

        if not has_user and len(lines) > 0:
            snip_lines = [f"{i+1:>5}┆ {lines[i]}" for i in range(min(len(lines), 20))]
            findings.append(
                ContainerFinding(
                    id=f"CONTAINER-MISSING-USER-{file_path}",
                    finding_type="dockerfile",
                    rule_id="CONTAINER-MISSING-USER",
                    title="Missing Non-Root USER Instruction in Dockerfile",
                    description="No USER instruction specified. Container will default to running as root.",
                    severity="HIGH",
                    file_path=file_path,
                    line_number=1,
                    snippet=lines[0].strip() if lines else "",
                    source_snippet="\n".join(snip_lines),
                    remediation="Add 'USER <non-root-user>' before CMD / ENTRYPOINT.",
                )
            )

        return findings

    @classmethod
    def analyze_image_metadata(cls, metadata: ContainerImageMetadata) -> List[ContainerFinding]:
        """Evaluates image config properties (e.g. running as root)."""
        findings: List[ContainerFinding] = []

        if not metadata.user or metadata.user in {"root", "0"}:
            findings.append(
                ContainerFinding(
                    id=f"CONTAINER-USER-ROOT-{metadata.name}",
                    finding_type="misconfiguration",
                    rule_id="CONTAINER-USER-ROOT",
                    title="Container Runs as Root",
                    description=f"Container image '{metadata.name}' is configured to run as root (USER: '{metadata.user or 'undefined'}').",
                    severity="HIGH",
                    file_path="image-config",
                    line_number=1,
                    snippet=f"USER {metadata.user or 'root'}",
                    source_snippet=f"    1┆ USER {metadata.user or 'root'}",
                    remediation="Configure a non-root user in the image or Dockerfile using USER instruction.",
                )
            )

        if "22" in metadata.exposed_ports or "22/tcp" in metadata.exposed_ports:
            findings.append(
                ContainerFinding(
                    id=f"CONTAINER-SSH-EXPOSED-{metadata.name}",
                    finding_type="misconfiguration",
                    rule_id="CONTAINER-SSH-EXPOSED",
                    title="SSH Service Exposed in Image Config",
                    description=f"Port 22 is exposed in image '{metadata.name}'.",
                    severity="HIGH",
                    file_path="image-config",
                    line_number=1,
                    snippet="EXPOSE 22",
                    source_snippet="    1┆ EXPOSE 22",
                    remediation="Remove port 22 from exposed ports.",
                )
            )

        return findings
