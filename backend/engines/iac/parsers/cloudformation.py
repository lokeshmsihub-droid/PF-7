"""
Native AWS CloudFormation Template Parser.
Native implementation of pkg/iac/adapters/cloudformation.
Parses YAML and JSON templates into normalized cloud resources.
"""
from pathlib import Path
import json
from typing import Any, Dict, List, Optional
from ..models import Resource
from .yaml_loader import MiniYAMLParser


class CloudFormationParser:
    """Parses CloudFormation templates into normalized Resource instances."""

    @classmethod
    def parse_source(cls, content: str, file_path: str = "") -> List[Resource]:
        resources: List[Resource] = []
        lines = content.splitlines()

        data = MiniYAMLParser.safe_load(content)

        if not isinstance(data, dict):
            return resources

        cfn_resources = data.get("Resources", {})
        if not isinstance(cfn_resources, dict):
            return resources

        for logical_id, res_data in cfn_resources.items():
            if not isinstance(res_data, dict):
                continue

            res_type = res_data.get("Type", "Unknown")
            properties = res_data.get("Properties", {})
            if not isinstance(properties, dict):
                properties = {}

            # Map properties as resource attributes
            attrs = dict(properties)
            attrs["Type"] = res_type

            # Derive provider and service (e.g. AWS::S3::Bucket -> provider=aws, service=s3)
            parts = res_type.split("::")
            provider = parts[0].lower() if len(parts) > 0 else "aws"
            service = parts[1].lower() if len(parts) > 1 else "generic"

            # Approximate line location by searching logical_id
            start_line = 1
            for idx, line in enumerate(lines, start=1):
                if logical_id in line:
                    start_line = idx
                    break

            resources.append(
                Resource(
                    id=f"{res_type}.{logical_id}",
                    type=res_type,
                    name=logical_id,
                    format="cloudformation",
                    provider=provider,
                    service=service,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=min(start_line + 10, len(lines)),
                    attributes=attrs,
                    raw_attributes={},
                    raw_code=f"{logical_id}:\n  Type: {res_type}",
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
