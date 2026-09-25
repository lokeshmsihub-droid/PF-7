"""
Resource Graph Edge Model.
Represents a directed relationship between two IaC resources.
"""
from dataclasses import dataclass
from typing import Optional


@dataclass
class IaCResourceEdge:
    """A directed edge in the IaC Resource Graph."""
    source: str  # source node_id
    target: str  # target node_id
    relation: str = "references"  # references, depends_on, contains, attached_to, uses, associated_with
    attribute: Optional[str] = None  # attribute name linking them
    expression: Optional[str] = None  # raw expression e.g. "aws_s3_bucket.example.id"
