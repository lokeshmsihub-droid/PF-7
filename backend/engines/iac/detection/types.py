"""
IaC File Types supported by the Native IaC Engine.
Native implementation of pkg/iac/detection.
"""
from enum import Enum


class IaCFileType(str, Enum):
    TERRAFORM = "terraform"
    KUBERNETES = "kubernetes"
    CLOUDFORMATION = "cloudformation"
    DOCKERFILE = "dockerfile"
    HELM = "helm"
    ANSIBLE = "ansible"
    JENKINS = "jenkins"
    CICD = "cicd"
    YAML = "yaml"
    JSON = "json"
    UNKNOWN = "unknown"
