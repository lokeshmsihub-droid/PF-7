"""
Native Kubernetes Manifest Parser.
Native implementation of pkg/iac/adapters/kubernetes.
Parses multi-document YAML manifests into normalized workload resources.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional
from ..models import Attribute, Resource
from .yaml_loader import MiniYAMLParser


class KubernetesParser:
    """Parses Kubernetes YAML manifests into normalized Resource instances."""

    @classmethod
    def parse_source(cls, content: str, file_path: str = "") -> List[Resource]:
        resources: List[Resource] = []
        lines = content.splitlines()

        try:
            documents = MiniYAMLParser.safe_load_all(content)
        except Exception:
            return resources

        # Document boundaries tracking
        doc_starts: List[int] = [1]
        for idx, line in enumerate(lines, start=1):
            if line.strip() == "---":
                doc_starts.append(idx + 1)

        for doc_idx, doc in enumerate(documents):
            if not isinstance(doc, dict):
                continue

            kind = doc.get("kind")
            api_version = doc.get("apiVersion")
            metadata = doc.get("metadata", {})
            name = metadata.get("name", "unnamed") if isinstance(metadata, dict) else "unnamed"

            if not kind:
                continue

            start_line = doc_starts[doc_idx] if doc_idx < len(doc_starts) else 1
            end_line = doc_starts[doc_idx + 1] - 1 if doc_idx + 1 < len(doc_starts) else len(lines)

            # Flatten relevant security attributes for policy evaluation
            attrs = dict(doc)
            spec = doc.get("spec", {})
            if isinstance(spec, dict):
                # Handle PodTemplateSpec (Deployments, DaemonSets, StatefulSets, Jobs)
                template = spec.get("template", {})
                pod_spec = template.get("spec", spec) if isinstance(template, dict) else spec
                if isinstance(pod_spec, dict):
                    containers = pod_spec.get("containers", [])
                    attrs["containers"] = containers
                    attrs["podSecurityContext"] = pod_spec.get("securityContext", {})
                    attrs["hostNetwork"] = pod_spec.get("hostNetwork", False)
                    attrs["hostPID"] = pod_spec.get("hostPID", False)
                    attrs["hostIPC"] = pod_spec.get("hostIPC", False)

            res_id = f"{kind}:{name}"
            raw_code = "\n".join(lines[start_line - 1:end_line])

            resources.append(
                Resource(
                    id=res_id,
                    type=kind,
                    name=name,
                    format="kubernetes",
                    provider="kubernetes",
                    service="workload",
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    attributes=attrs,
                    raw_attributes={},
                    raw_code=raw_code,
                )
            )

        return resources

    @classmethod
    def parse_file(cls, file_path: str) -> List[Resource]:
        path = Path(file_path)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return cls.parse_source(content, str(path))
        except Exception:
            return []
