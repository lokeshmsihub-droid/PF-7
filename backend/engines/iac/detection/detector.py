"""
Native IaC Target Classifier.
Native implementation of pkg/iac/detection/detect.go.
Identifies IaC file types by file extension, naming patterns, and content inspection.
"""
import re
from pathlib import Path
from typing import Optional
from .types import IaCFileType


class IaCDetector:
    """Classifies target files into recognized IaC formats."""

    # Content signature patterns
    K8S_KIND_RE = re.compile(r"^\s*kind:\s*([A-Za-z0-9]+)", re.MULTILINE)
    K8S_APIVERSION_RE = re.compile(r"^\s*apiVersion:\s*([A-Za-z0-9/\.\-]+)", re.MULTILINE)
    CFN_TEMPLATE_RE = re.compile(r"AWSTemplateFormatVersion", re.IGNORECASE)
    CFN_RESOURCE_RE = re.compile(r"Type:\s*['\"]?AWS::", re.MULTILINE)
    DOCKERFILE_INSTRUCTION_RE = re.compile(r"^\s*(FROM|RUN|CMD|COPY|ADD|ENTRYPOINT|ENV|EXPOSE|USER)\s+", re.MULTILINE)

    @classmethod
    def detect_file(cls, file_path: str, content: Optional[str] = None) -> IaCFileType:
        path = Path(file_path)
        name = path.name.lower()
        suffix = path.suffix.lower()

        # 1. Terraform
        if suffix in {".tf", ".tfvars"} or name.endswith(".tf.json"):
            return IaCFileType.TERRAFORM

        # 2. Dockerfile
        NON_DOCKER_EXTS = {".pyc", ".pyo", ".pyd", ".py", ".js", ".ts", ".json", ".md", ".txt", ".html", ".sh", ".c", ".h", ".go", ".rs"}
        if suffix not in NON_DOCKER_EXTS:
            if name == "dockerfile" or suffix == ".dockerfile" or name.startswith("dockerfile."):
                return IaCFileType.DOCKERFILE

        # 3. Jenkinsfile / CI/CD
        if name == "jenkinsfile" or name.startswith("jenkinsfile.") or (suffix == "" and "jenkins" in name):
            return IaCFileType.JENKINS

        # 4. Helm Chart
        if name in {"chart.yaml", "chart.yml"}:
            return IaCFileType.HELM

        # If extension is not YAML or JSON, check if content has Dockerfile or Jenkins instructions
        if suffix not in {".yaml", ".yml", ".json"}:
            if content and cls.DOCKERFILE_INSTRUCTION_RE.search(content):
                return IaCFileType.DOCKERFILE
            if content and ("pipeline {" in content or "node {" in content):
                return IaCFileType.JENKINS
            return IaCFileType.UNKNOWN

        # 4. YAML / JSON Inspection
        if not content:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(4096)  # inspect first 4KB for header
            except Exception:
                return IaCFileType.UNKNOWN

        # Check Kubernetes
        if cls.K8S_APIVERSION_RE.search(content) and cls.K8S_KIND_RE.search(content):
            return IaCFileType.KUBERNETES

        # Check CloudFormation
        if cls.CFN_TEMPLATE_RE.search(content) or cls.CFN_RESOURCE_RE.search(content):
            return IaCFileType.CLOUDFORMATION

        # Fallback to generic YAML or JSON
        if suffix in {".yaml", ".yml"}:
            return IaCFileType.YAML
        elif suffix == ".json":
            return IaCFileType.JSON

        return IaCFileType.UNKNOWN
