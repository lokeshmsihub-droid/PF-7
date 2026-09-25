"""
Resource Graph Node Model.
Represents a vertex in the IaC Resource Graph.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class IaCResourceNode:
    """A resource vertex in the multi-format IaC graph."""
    node_id: str  # e.g. 'aws_s3_bucket.example'
    provider: str  # aws, azure, gcp, kubernetes, docker
    resource_type: str  # aws_s3_bucket
    resource_name: str  # example
    file_path: str
    start_line: int
    end_line: int
    attributes: Dict[str, Any] = field(default_factory=dict)
    raw_config: Dict[str, Any] = field(default_factory=dict)
    format: str = "terraform"
    module_path: Optional[str] = None
    address: Optional[str] = None

    def get_attribute(self, path: str, default: Any = None) -> Any:
        parts = path.split(".")
        curr = self.attributes
        for p in parts:
            if isinstance(curr, dict) and p in curr:
                curr = curr[p]
            else:
                return default
        return curr
