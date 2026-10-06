"""
Security Knowledge Base Data Models (Box 5 in Native Architecture).
Defines standard schemas for threat intelligence ingested from:
1. CVE / NVD
2. GHSA (GitHub Security Advisories)
3. OSV (Open Source Vulnerabilities)
4. CISA KEV (Known Exploited Vulnerabilities)
5. CVSS (Common Vulnerability Scoring System v3.1)
6. CWE (Common Weakness Enumeration)
7. EPSS (Exploit Prediction Scoring System)
8. Vendor Advisories
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class KnowledgeSource(str, Enum):
    CVE_NVD = "CVE_NVD"
    GHSA = "GHSA"
    OSV = "OSV"
    CISA_KEV = "CISA_KEV"
    CVSS = "CVSS"
    CWE = "CWE"
    EPSS = "EPSS"
    VENDOR_ADVISORY = "VENDOR_ADVISORY"


@dataclass
class CVSSRecord:
    base_score: float
    vector: str
    version: str = "3.1"
    severity_rating: str = "MEDIUM"
    attack_vector: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    scope: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "base_score": self.base_score,
            "vector": self.vector,
            "version": self.version,
            "severity_rating": self.severity_rating,
            "attack_vector": self.attack_vector,
            "privileges_required": self.privileges_required,
            "user_interaction": self.user_interaction,
            "scope": self.scope,
            "confidentiality_impact": self.confidentiality_impact,
            "integrity_impact": self.integrity_impact,
            "availability_impact": self.availability_impact,
        }


@dataclass
class EPSSRecord:
    cve_id: str
    epss_score: float
    percentile: float
    risk_band: str = "MODERATE"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "epss_score": self.epss_score,
            "percentile": self.percentile,
            "risk_band": self.risk_band,
        }


@dataclass
class CISAKEVRecord:
    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: str
    due_date: Optional[str] = None
    required_action: str = "Apply vendor updates or mitigation guidance."
    known_ransomware_campaign_use: str = "Unknown"
    notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "vulnerability_name": self.vulnerability_name,
            "date_added": self.date_added,
            "due_date": self.due_date,
            "required_action": self.required_action,
            "known_ransomware_campaign_use": self.known_ransomware_campaign_use,
            "notes": self.notes,
        }


@dataclass
class CWEKnowledgeRecord:
    cwe_id: str
    name: str
    category: str
    cvss_base: float
    cvss_vector: str
    epss_default: float
    is_cisa_kev: bool = False
    cisa_due_date: Optional[str] = None
    frameworks: List[str] = field(default_factory=list)
    remediation: str = ""
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.cwe_id,
            "name": self.name,
            "category": self.category,
            "cvss_base": self.cvss_base,
            "cvss_vector": self.cvss_vector,
            "epss_default": self.epss_default,
            "is_cisa_kev": self.is_cisa_kev,
            "cisa_due_date": self.cisa_due_date,
            "frameworks": self.frameworks,
            "remediation": self.remediation,
            "description": self.description,
        }


@dataclass
class VulnerabilityKnowledgeRecord:
    """
    Unified authoritative vulnerability knowledge record.
    Aggregates intelligence from NVD, GHSA, OSV, CISA KEV, CVSS, CWE, EPSS, and Vendor Advisories.
    """
    cve_id: str
    package: str
    ecosystem: str
    ghsa_id: Optional[str] = None
    title: str = ""
    description: str = ""
    severity: str = "MEDIUM"
    vulnerable_versions: List[str] = field(default_factory=list)
    patched_versions: List[str] = field(default_factory=list)
    fixed_version: Optional[str] = None
    cwe_ids: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_cisa_kev: bool = False
    cisa_due_date: Optional[str] = None
    vendor_advisory_url: Optional[str] = None
    vendor_bulletin: Optional[str] = None
    remediation: str = ""
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "ghsa_id": self.ghsa_id,
            "package": self.package,
            "ecosystem": self.ecosystem,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "vulnerable_versions": self.vulnerable_versions,
            "patched_versions": self.patched_versions,
            "fixed_version": self.fixed_version,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "epss_score": self.epss_score,
            "epss_percentile": self.epss_percentile,
            "is_cisa_kev": self.is_cisa_kev,
            "cisa_due_date": self.cisa_due_date,
            "vendor_advisory_url": self.vendor_advisory_url,
            "vendor_bulletin": self.vendor_bulletin,
            "remediation": self.remediation,
            "sources": self.sources,
        }
