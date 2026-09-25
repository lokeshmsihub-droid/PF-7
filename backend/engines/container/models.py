"""
Native Container Security Engine Models.
Native implementation of pkg/fanal and pkg/types.
Defines container image metadata, layers, packages, vulnerabilities, and findings.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class ImageHistory:
    """Entry in container image history."""
    created_by: str
    empty_layer: bool = False
    created_at: Optional[str] = None
    comment: str = ""


@dataclass
class ImageLayer:
    """Container image filesystem layer."""
    digest: str
    diff_id: str = ""
    created_by: str = ""
    size_bytes: int = 0
    order: int = 0


@dataclass
class OSRelease:
    """Operating System detected inside container filesystem."""
    family: str  # alpine, debian, ubuntu, redhat, centos, rocky, etc.
    version_id: str
    name: str = ""
    pretty_name: str = ""


@dataclass
class ContainerPackage:
    """Package discovered inside container image filesystem or lockfile."""
    name: str
    version: str
    distro: str = ""  # alpine, debian, ubuntu, etc.
    architecture: str = ""
    layer_digest: Optional[str] = None
    layer_created_by: Optional[str] = None
    is_os_package: bool = True
    license: Optional[str] = None
    description: Optional[str] = None


@dataclass
class ContainerVulnerability:
    """Vulnerability affecting an installed package."""
    cve_id: str
    package_name: str
    installed_version: str
    fixed_version: Optional[str]
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str = ""
    description: str = ""
    references: List[str] = field(default_factory=list)
    layer_digest: Optional[str] = None
    layer_created_by: Optional[str] = None


@dataclass
class ContainerImageMetadata:
    """Normalized container image inspection metadata."""
    name: str
    digest: str = ""
    image_id: str = ""
    architecture: str = "amd64"
    os: str = "linux"
    repo_tags: List[str] = field(default_factory=list)
    repo_digests: List[str] = field(default_factory=list)
    layers: List[ImageLayer] = field(default_factory=list)
    created_at: Optional[str] = None
    history: List[ImageHistory] = field(default_factory=list)
    env: List[str] = field(default_factory=list)
    entrypoint: List[str] = field(default_factory=list)
    cmd: List[str] = field(default_factory=list)
    user: str = ""
    exposed_ports: List[str] = field(default_factory=list)


@dataclass
class ContainerInventory:
    """Container package and component inventory (strictly decoupled from vulnerabilities)."""
    packages: List[ContainerPackage] = field(default_factory=list)
    os_package_count: int = 0
    app_package_count: int = 0

    @property
    def total_count(self) -> int:
        return len(self.packages)


@dataclass
class ContainerFinding:
    """Canonical raw finding emitted by NativeContainerEngine."""
    id: str
    finding_type: str  # 'vulnerability', 'misconfiguration', 'dockerfile'
    rule_id: str
    title: str
    description: str
    severity: str
    file_path: str
    line_number: int = 1
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    layer_digest: Optional[str] = None
    layer_created_by: Optional[str] = None
    snippet: str = ""
    source_snippet: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    fingerprint: str = ""
