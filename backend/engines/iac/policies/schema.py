"""
Data-driven IaC Rule Schema.
Native implementation of pkg/iac/rules and native solver/graph check schemas.
Supports both attribute-level policies and cross-resource graph connection policies.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class IaCRule:
    """Declarative, data-driven IaC security rule."""
    id: str
    check_id: str  # Rule ID specification (e.g. CKV_AWS_3, CKV_AWS_53)
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    provider: str  # aws, azure, gcp, kubernetes, docker
    service: str   # s3, ebs, iam, workload, image, logs
    resource_type: str  # aws_ebs_volume, aws_s3_bucket, Deployment, Pod, dockerfile, aws_cloudwatch_log_group
    applicable_formats: List[str] = field(default_factory=lambda: ["terraform"])
    rule_type: str = "attribute"  # 'attribute' or 'graph'
    avd_id: Optional[str] = None
    condition: Dict[str, Any] = field(default_factory=dict)
    graph_definition: Optional[Dict[str, Any]] = None
    impact: str = ""
    remediation: str = ""
    frameworks: Dict[str, List[str]] = field(default_factory=dict)
    references: List[str] = field(default_factory=list)
