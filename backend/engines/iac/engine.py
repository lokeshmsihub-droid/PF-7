"""
Native Infrastructure as Code (IaC) Security Engine.
Unified architecture combining multi-format IaC parsing, normalized resource modeling, declarative solver operators, condition trees, and cross-resource graph policy analysis.
Supports Terraform, Kubernetes, CloudFormation, and Dockerfile formats.
"""
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult

from .context.evaluator import ContextEvaluator
from .detection.detector import IaCDetector
from .detection.types import IaCFileType
from .evidence.renderer import EvidenceRenderer
from .graph.builder import GraphBuilder
from .graph.evaluator import GraphPolicyEvaluator
from .models import IaCFinding, Resource
from .parsers.cloudformation import CloudFormationParser
from .parsers.docker_parser import DockerfileParser
from .parsers.kubernetes import KubernetesParser
from .parsers.terraform import TerraformParser
from .policy.condition import EvaluationState
from .policy.evaluator import PolicyEvaluator
from .policies.registry import IaCPolicyRegistry
from .policies.schema import IaCRule


class NativeIaCEngine(NativeSecurityEngine):
    """
    Platform-owned Native IaC Engine implementing unified IaC inspection and policy semantics:
    multi-format detection, AST parsers, variable context evaluation, resource graph construction,
    declarative attribute solver policies, and cross-resource connection policies.
    """

    def __init__(self, rules: Optional[List[IaCRule]] = None):
        self.rules = rules or IaCPolicyRegistry.get_all_rules()

    @property
    def engine_name(self) -> str:
        return "NativeIaCEngine"

    @property
    def capability(self) -> str:
        return Capability.IAC.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if repository contains Terraform, Kubernetes, Dockerfile, CloudFormation, or CI/CD pipelines."""
        iac = repository_profile.get("iac", [])
        containers = repository_profile.get("containers", [])
        iac_set = {str(item).lower() for item in iac}
        container_set = {str(item).lower() for item in containers}
        if any("dockerfile" in c for c in container_set):
            return True
        return bool(iac_set.intersection({
            "terraform", "kubernetes", "cloudformation", "dockerfile",
            "jenkins", "jenkins pipeline", "github actions", "ci/cd"
        }))

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace across all detected IaC formats and evaluate declarative policies."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        # 1. Discover target files
        candidate_files: List[Path] = []
        EXCLUDED_IAC_DIRS = {
            ".git", "node_modules", "venv", ".venv", "__pycache__",
            ".terraform", ".tox", "data", "vulnerability_scans", "cached_repos",
            "dist", "build", ".pytest_cache", ".scanner_cache", "coverage"
        }
        BINARY_EXTENSIONS = {
            ".pyc", ".pyo", ".pyd", ".so", ".dylib", ".class", ".exe",
            ".bin", ".tar", ".gz", ".zip", ".png", ".jpg", ".jpeg", ".pdf"
        }

        if base_path.is_file():
            candidate_files.append(base_path)
        else:
            for root, dirs, files in os.walk(base_path):
                dirs[:] = [d for d in dirs if d not in EXCLUDED_IAC_DIRS and not d.startswith(".git")]
                if any(p in root for p in EXCLUDED_IAC_DIRS):
                    continue
                for f in files:
                    p = Path(root) / f
                    if p.suffix.lower() in BINARY_EXTENSIONS:
                        continue
                    if "scan-" in p.name and p.suffix.lower() == ".json":
                        continue

                    is_dockerfile = (
                        p.name.lower() == "dockerfile"
                        or p.suffix.lower() == ".dockerfile"
                        or (p.name.lower().startswith("dockerfile.") and p.suffix.lower() not in {".py", ".pyc", ".js", ".ts", ".json", ".yaml", ".yml", ".md", ".txt", ".html", ".sh"})
                    )
                    is_jenkinsfile = (
                        p.name.lower() == "jenkinsfile"
                        or p.name.lower().startswith("jenkinsfile.")
                        or (p.suffix.lower() == "" and "jenkins" in p.name.lower())
                    )
                    if p.suffix.lower() in {".tf", ".tfvars", ".json", ".yaml", ".yml", ".dockerfile"} or is_dockerfile or is_jenkinsfile:
                        candidate_files.append(p)

        # 2. Parse resources by detected format
        context_evaluator = ContextEvaluator()
        all_resources: List[Resource] = []
        resource_map: Dict[str, Resource] = {}
        file_lines_cache: Dict[str, List[str]] = {}
        line_starts_cache: Dict[str, List[int]] = {}

        for file_path in candidate_files:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    flines = content.splitlines()
            except Exception as e:
                result.errors.append(f"Error reading {file_path}: {e}")
                continue

            # Compute line offsets
            l_starts = [0]
            for l in flines:
                l_starts.append(l_starts[-1] + len(l) + 1)

            rel_path = str(file_path.relative_to(base_path)) if base_path.is_dir() and file_path.is_relative_to(base_path) else file_path.name
            file_lines_cache[rel_path] = flines
            line_starts_cache[rel_path] = l_starts

            # Classify format
            file_type = IaCDetector.detect_file(str(file_path), content)

            # Evaluate CI/CD Pipeline Policies (Jenkinsfile)
            if file_type == IaCFileType.JENKINS or file_path.name.lower() == "jenkinsfile":
                for line_idx, line in enumerate(flines, start=1):
                    # Check 1: Root / Unconfined Agent
                    if "agent any" in line:
                        result.raw_findings.append({
                            "check_id": "CKV_JENKINS_1",
                            "rule_id": "IAC-JENKINS-ROOT-AGENT",
                            "resource_id": f"{rel_path}:pipeline",
                            "resource_type": "pipeline",
                            "file_path": rel_path,
                            "start_line": line_idx,
                            "end_line": line_idx,
                            "start_column": line.find("agent") + 1,
                            "end_column": len(line),
                            "title": "Jenkinsfile Pipeline Configured with Unconfined Root Agent ('agent any')",
                            "description": "Pipeline execution configured with 'agent any', running with unrestricted privileges without container isolation.",
                            "severity": "MEDIUM",
                            "snippet": line.strip(),
                            "source_snippet": line.strip(),
                            "remediation": "Restrict agent execution to isolated containerized agents (e.g. agent { docker { image '...' } }).",
                            "frameworks": {"CIS": ["Jenkins-1.1"], "SOC2": ["CC6.6"]},
                            "references": ["https://www.jenkins.io/doc/book/pipeline/syntax/#agent"],
                            "fingerprint": f"{rel_path}:{line_idx}:agent_any",
                            "provider": "jenkins",
                            "rule_type": "attribute",
                        })

                    # Check 2: Hardcoded Cloud Resource Identifier
                    if re.search(r"(cloudfront_distribution_id|distribution_id)\s*[:=]\s*['\"][A-Z0-9]+['\"]", line, re.I):
                        result.raw_findings.append({
                            "check_id": "CKV_JENKINS_2",
                            "rule_id": "IAC-JENKINS-CLEARTEXT-ENV",
                            "resource_id": f"{rel_path}:environment",
                            "resource_type": "environment",
                            "file_path": rel_path,
                            "start_line": line_idx,
                            "end_line": line_idx,
                            "start_column": 1,
                            "end_column": len(line),
                            "title": "Hardcoded Cloud Resource Identifier in CI/CD Pipeline Environment",
                            "description": "Cloud resource identifier (CloudFront Distribution ID) is hardcoded in plaintext in the repository pipeline script.",
                            "severity": "HIGH",
                            "snippet": line.strip(),
                            "source_snippet": line.strip(),
                            "remediation": "Inject cloud identifiers via Jenkins Credentials Store (credentials('...')) or AWS Parameter Store.",
                            "frameworks": {"CIS": ["AWS-1.14"], "SOC2": ["CC6.1"]},
                            "references": ["https://docs.aws.amazon.com/general/latest/gr/aws-access-keys-best-practices.html"],
                            "fingerprint": f"{rel_path}:{line_idx}:cloudfront_id",
                            "provider": "jenkins",
                            "rule_type": "attribute",
                        })

                    # Check 3: S3 Sync without Server-Side Encryption
                    if "aws s3 sync" in line or "aws s3 cp" in line:
                        # Check surrounding block for --sse
                        has_sse = False
                        for check_idx in range(max(0, line_idx - 1), min(len(flines), line_idx + 4)):
                            if "--sse" in flines[check_idx]:
                                has_sse = True
                                break
                        if not has_sse:
                            result.raw_findings.append({
                                "check_id": "CKV_AWS_19",
                                "rule_id": "IAC-AWS-S3-ENCRYPTION",
                                "resource_id": f"{rel_path}:s3_deployment",
                                "resource_type": "s3_deployment",
                                "file_path": rel_path,
                                "start_line": line_idx,
                                "end_line": min(len(flines), line_idx + 3),
                                "start_column": 1,
                                "end_column": len(line),
                                "title": "Amazon S3 Deployment Sync Missing Server-Side Encryption ('--sse')",
                                "description": "Deployment script synchronizes static assets to S3 bucket without enforcing Server-Side Encryption (SSE-S3 or SSE-KMS).",
                                "severity": "MEDIUM",
                                "snippet": line.strip(),
                                "source_snippet": line.strip(),
                                "remediation": "Append '--sse AES256' or '--sse aws:kms' to the 'aws s3 sync' command to enforce encryption at rest.",
                                "frameworks": {"CIS": ["AWS-2.1.1"], "SOC2": ["CC6.1"], "NIST": ["SC-28"]},
                                "references": ["https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html"],
                                "fingerprint": f"{rel_path}:{line_idx}:s3_sync_no_sse",
                                "provider": "aws",
                                "rule_type": "attribute",
                            })

            parsed: List[Resource] = []
            if file_type == IaCFileType.TERRAFORM:
                parsed = TerraformParser.parse_source(content, rel_path)
            elif file_type == IaCFileType.KUBERNETES:
                parsed = KubernetesParser.parse_source(content, rel_path)
            elif file_type == IaCFileType.CLOUDFORMATION:
                parsed = CloudFormationParser.parse_source(content, rel_path)
            elif file_type == IaCFileType.DOCKERFILE:
                parsed = DockerfileParser.parse_source(content, rel_path)

            for res in parsed:
                # Apply variable context resolution
                context_evaluator.register_resource(res)
                res = context_evaluator.resolve_resource_attributes(res)
                all_resources.append(res)
                resource_map[res.id] = res

        result.items_scanned = len(all_resources) + len(candidate_files)

        # 3. Construct Resource Graph (Local resource relationship graph model)
        graph = GraphBuilder.build(all_resources)

        # 4. Evaluate Structured Attribute Policies
        for res in all_resources:
            rel_file = res.file_path
            flines = file_lines_cache.get(rel_file, [])
            lstarts = line_starts_cache.get(rel_file, [0])

            applicable_rules = IaCPolicyRegistry.get_attribute_rules_for_format(res.format)

            for rule in applicable_rules:
                if rule.resource_type != "*" and res.type != rule.resource_type:
                    continue

                eval_result = PolicyEvaluator.evaluate_resource(rule.condition, res)
                if eval_result.state == EvaluationState.FAIL:
                    finding = EvidenceRenderer.render_finding(
                        rule=rule,
                        resource=res,
                        cause=eval_result.cause,
                        file_lines=flines,
                        line_starts=lstarts,
                    )
                    cls_cause = eval_result.cause
                    result.raw_findings.append({
                        "check_id": finding.check_id,
                        "rule_id": finding.rule_id,
                        "resource_id": finding.resource_id,
                        "resource_type": finding.resource_type,
                        "file_path": finding.file_path,
                        "start_line": finding.start_line,
                        "end_line": finding.end_line,
                        "start_column": finding.start_column,
                        "end_column": finding.end_column,
                        "start_offset": finding.start_offset,
                        "end_offset": finding.end_offset,
                        "title": finding.title,
                        "description": finding.description,
                        "severity": finding.severity,
                        "snippet": finding.snippet,
                        "source_snippet": finding.source_snippet,
                        "rendered_cause": cls_cause,
                        "remediation": finding.remediation,
                        "frameworks": finding.frameworks,
                        "references": finding.references,
                        "fingerprint": finding.fingerprint,
                        "provider": res.provider,
                        "rule_type": "attribute",
                    })

        # 5. Evaluate Graph Connection Policies
        for node_id, node in graph.vertices.items():
            res = resource_map.get(node_id)
            if not res:
                continue

            rel_file = res.file_path
            flines = file_lines_cache.get(rel_file, [])
            lstarts = line_starts_cache.get(rel_file, [0])

            graph_rules = IaCPolicyRegistry.get_graph_rules_for_format(node.format)
            for grule in graph_rules:
                if grule.resource_type != "*" and node.resource_type != grule.resource_type:
                    continue
                if not grule.graph_definition:
                    continue

                eval_result = GraphPolicyEvaluator.evaluate(grule.graph_definition, node, graph)
                if eval_result.state == EvaluationState.FAIL:
                    finding = EvidenceRenderer.render_finding(
                        rule=grule,
                        resource=res,
                        cause=eval_result.cause,
                        file_lines=flines,
                        line_starts=lstarts,
                        related_resources=eval_result.related_resources,
                    )
                    result.raw_findings.append({
                        "check_id": finding.check_id,
                        "rule_id": finding.rule_id,
                        "resource_id": finding.resource_id,
                        "resource_type": finding.resource_type,
                        "file_path": finding.file_path,
                        "start_line": finding.start_line,
                        "end_line": finding.end_line,
                        "start_column": finding.start_column,
                        "end_column": finding.end_column,
                        "start_offset": finding.start_offset,
                        "end_offset": finding.end_offset,
                        "title": finding.title,
                        "description": finding.description,
                        "severity": finding.severity,
                        "snippet": finding.snippet,
                        "source_snippet": finding.source_snippet,
                        "rendered_cause": eval_result.cause,
                        "remediation": finding.remediation,
                        "frameworks": finding.frameworks,
                        "references": finding.references,
                        "fingerprint": finding.fingerprint,
                        "provider": res.provider,
                        "rule_type": "graph",
                    })

        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw IaC policy violations into canonical platform findings."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            sev_str = raw.get("severity", "HIGH").upper()
            try:
                severity = Severity(sev_str)
            except ValueError:
                severity = Severity.HIGH

            check_id = raw.get("check_id", "UNKNOWN")
            title = raw.get("title", "IaC Security Policy Violation")
            remediation = raw.get("remediation", "Update resource configuration according to security standards.")
            cause = raw.get("rendered_cause", "")
            source_snip = raw.get("source_snippet") or raw.get("snippet", "")

            finding = CanonicalFinding(
                condition_id=f"IAC-{check_id}",
                capability=Capability.IAC,
                title=f"{check_id}: {title}",
                description=raw.get("description", title),
                severity=severity,
                confidence=Confidence.HIGH,
                location=FindingLocation(
                    file_path=raw["file_path"],
                    start_line=raw["start_line"],
                    end_line=raw.get("end_line", raw["start_line"]),
                    start_column=raw.get("start_column", 1),
                    end_column=raw.get("end_column", 1),
                    start_offset=raw.get("start_offset", 0),
                    end_offset=raw.get("end_offset", 0),
                ),
                evidence=FindingEvidence(
                    snippet=raw.get("snippet", f"resource {raw['resource_id']}"),
                    matched_value=cause or raw.get("resource_id", ""),
                    matched_code=cause or raw.get("resource_id", ""),
                    source_snippet=source_snip,
                    extra_metadata={
                        "check_id": check_id,
                        "rule_id": raw.get("rule_id"),
                        "resource": raw["resource_id"],
                        "resource_type": raw.get("resource_type"),
                        "cause": cause,
                        "provider": raw.get("provider", "generic"),
                        "frameworks": raw.get("frameworks", {}),
                        "references": raw.get("references", []),
                        "rule_type": raw.get("rule_type", "attribute"),
                    },
                ),
                remediation=remediation,
                category="Infrastructure Security",
                tags=["IAC", raw.get("provider", "IaC").capitalize(), check_id],
                fingerprint=raw.get("fingerprint"),
            )
            findings.append(finding)

        return findings


# Backward-compatible alias for existing tests
Tuple_Resource = Resource
