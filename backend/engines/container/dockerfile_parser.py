"""
Dockerfile Static Security Analyzer.
Evaluates Dockerfile instructions against container hardening best practices.
"""
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass
class DockerfileIssue:
    check_id: str
    title: str
    description: str
    severity: str
    line_number: int
    line_content: str
    remediation: str


class DockerfileAnalyzer:
    SENSITIVE_ENV_REGEX = re.compile(r"^\s*(?:ENV|ARG)\s+.*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)", re.IGNORECASE)

    @staticmethod
    def analyze(file_path: str) -> List[DockerfileIssue]:
        path = Path(file_path)
        if not path.exists():
            return []

        issues: List[DockerfileIssue] = []
        has_user_instruction = False

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()

            for idx, line in enumerate(lines, start=1):
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue

                # 1. Check USER
                if clean.upper().startswith("USER"):
                    has_user_instruction = True
                    user_val = clean.split()[1] if len(clean.split()) > 1 else ""
                    if user_val in {"root", "0"}:
                        issues.append(
                            DockerfileIssue(
                                check_id="CONTAINER-USER-ROOT",
                                title="Container Running as Root User",
                                description="Running container processes as root violates least-privilege principles.",
                                severity="HIGH",
                                line_number=idx,
                                line_content=clean,
                                remediation="Specify a dedicated non-root user (e.g. USER appuser).",
                            )
                        )

                # 2. Check EXPOSE 22 (SSH)
                if clean.upper().startswith("EXPOSE"):
                    if "22" in clean.split():
                        issues.append(
                            DockerfileIssue(
                                check_id="CONTAINER-SSH-EXPOSED",
                                title="SSH Port Exposed in Container",
                                description="Port 22 (SSH) is exposed. SSH should not run inside application containers.",
                                severity="HIGH",
                                line_number=idx,
                                line_content=clean,
                                remediation="Remove EXPOSE 22 and manage containers using orchestrator tools.",
                            )
                        )

                # 3. Check Sensitive ENV / ARG
                if DockerfileAnalyzer.SENSITIVE_ENV_REGEX.search(clean):
                    issues.append(
                        DockerfileIssue(
                            check_id="CONTAINER-HARDCODED-SECRET-ARG",
                            title="Sensitive Secret in Dockerfile ARG/ENV",
                            description="Storing secrets in Dockerfile build args persists them in image metadata layers.",
                            severity="CRITICAL",
                            line_number=idx,
                            line_content=clean,
                            remediation="Inject secrets at runtime using volume mounts or environment variables.",
                        )
                    )

            if not has_user_instruction and len(lines) > 0:
                issues.append(
                    DockerfileIssue(
                        check_id="CONTAINER-MISSING-USER",
                        title="Missing Non-Root USER Instruction in Dockerfile",
                        description="No USER instruction specified. Container will default to running as root.",
                        severity="HIGH",
                        line_number=1,
                        line_content=lines[0].strip() if lines else "",
                        remediation="Add 'USER <non-root-user>' before CMD / ENTRYPOINT.",
                    )
                )

        except Exception:
            pass

        return issues
