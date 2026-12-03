"""
Normalized Vulnerability Intelligence Domain Models.
Preserves rich advisory schema across CVE List V5, OSV, and GitHub Advisory Database.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class RangeType(str, Enum):
    SEMVER = "SEMVER"
    ECOSYSTEM = "ECOSYSTEM"
    GIT = "GIT"
    CUSTOM = "CUSTOM"


@dataclass
class AffectedRange:
    """Structured version bounds representing vulnerable range."""
    range_type: str = "SEMVER"
    introduced: Optional[str] = "0"
    fixed: Optional[str] = None
    last_affected: Optional[str] = None
    raw_range: Optional[str] = None
    version_type: str = "semver"

    def to_constraint_str(self) -> str:
        """Render to machine-evaluable constraint string (e.g. '<1.7.4' or '>=1.0.0, <1.7.4')."""
        if self.raw_range:
            return self.raw_range
        parts = []
        if self.introduced and self.introduced not in {"0", "0.0.0", ""}:
            parts.append(f">={self.introduced}")
        if self.fixed:
            parts.append(f"<{self.fixed}")
        elif self.last_affected:
            parts.append(f"<={self.last_affected}")
        return ", ".join(parts) if parts else "*"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "range_type": self.range_type,
            "introduced": self.introduced,
            "fixed": self.fixed,
            "last_affected": self.last_affected,
            "raw_range": self.raw_range or self.to_constraint_str(),
            "version_type": self.version_type,
        }


@dataclass
class AffectedPackage:
    """Package affected by a vulnerability advisory."""
    ecosystem: str
    package_name: str
    namespace: Optional[str] = None
    purl: Optional[str] = None
    ranges: List[AffectedRange] = field(default_factory=list)
    fixed_versions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "package_name": self.package_name,
            "namespace": self.namespace,
            "purl": self.purl,
            "ranges": [r.to_dict() for r in self.ranges],
            "fixed_versions": self.fixed_versions,
        }


@dataclass
class AdvisorySource:
    """Provenance record for a vulnerability data source."""
    source_name: str          # e.g., 'CVE_V5', 'OSV', 'GITHUB_ADVISORY'
    source_record_id: str     # e.g., 'CVE-2024-28849' or 'GHSA-74fj-2j2h-c42q'
    source_hash: str          # SHA256 of raw source payload
    retrieved_at: str         # ISO timestamp
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_name": self.source_name,
            "source_record_id": self.source_record_id,
            "source_hash": self.source_hash,
            "retrieved_at": self.retrieved_at,
            "raw_metadata": self.raw_metadata,
        }


@dataclass
class SourceConsensus:
    """Consensus decision across multiple vulnerability intelligence sources."""
    confidence: str = "HIGH"                  # HIGH, MEDIUM, LOW
    agreement_ratio: float = 1.0              # e.g., 3/3 = 1.0
    sources_agree: bool = True
    conflict_detected: bool = False
    conflict_reason: Optional[str] = None
    participating_sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "confidence": self.confidence,
            "agreement_ratio": self.agreement_ratio,
            "sources_agree": self.sources_agree,
            "conflict_detected": self.conflict_detected,
            "conflict_reason": self.conflict_reason,
            "participating_sources": self.participating_sources,
        }


@dataclass
class NormalizedAdvisory:
    """Canonical, multi-source normalized vulnerability advisory."""
    canonical_id: str                          # e.g., 'CVE-2024-28849'
    cve_id: Optional[str] = None
    ghsa_id: Optional[str] = None
    osv_id: Optional[str] = None
    aliases: List[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: str = "HIGH"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cwe_ids: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    withdrawn: bool = False
    withdrawn_at: Optional[str] = None
    published_at: Optional[str] = None
    modified_at: Optional[str] = None
    packages: List[AffectedPackage] = field(default_factory=list)
    sources: List[AdvisorySource] = field(default_factory=list)
    consensus: Optional[SourceConsensus] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "canonical_id": self.canonical_id,
            "cve_id": self.cve_id,
            "ghsa_id": self.ghsa_id,
            "osv_id": self.osv_id,
            "aliases": self.aliases,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwe_ids": self.cwe_ids,
            "references": self.references,
            "withdrawn": self.withdrawn,
            "withdrawn_at": self.withdrawn_at,
            "published_at": self.published_at,
            "modified_at": self.modified_at,
            "packages": [p.to_dict() for p in self.packages],
            "sources": [s.to_dict() for s in self.sources],
            "consensus": self.consensus.to_dict() if self.consensus else None,
        }
