"""
Deterministic SCA Finding Enrichment Layer.
Enriches validated findings with comprehensive dependency coordinates,
vulnerability intelligence, threat signals, remediation targets, and audit provenance.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.models.canonical_finding import CanonicalFinding
from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.intelligence.database import VulnerabilityIntelligenceDB
from engines.sca.intelligence.models import NormalizedAdvisory


class DeterministicSCAEnricher:
    """Deterministic enrichment engine for validated SCA findings."""

    VALIDATOR_VERSION = "2.1.0-deterministic-sca"

    # Known CWE to CAPEC mappings
    CWE_CAPEC_MAP = {
        "CWE-78": ["CAPEC-88", "CAPEC-108"],    # OS Command Injection
        "CWE-79": ["CAPEC-63", "CAPEC-85"],     # XSS
        "CWE-89": ["CAPEC-66", "CAPEC-109"],    # SQL Injection
        "CWE-22": ["CAPEC-126"],                # Path Traversal
        "CWE-502": ["CAPEC-586"],               # Deserialization of Untrusted Data
        "CWE-1395": ["CAPEC-663"],              # Vulnerable Dependency
        "CWE-639": ["CAPEC-122"],               # IDOR
    }

    @classmethod
    def enrich(
        cls,
        finding: CanonicalFinding,
        advisory: Optional[NormalizedAdvisory] = None,
        manifest_file: Optional[str] = None,
        lockfile: Optional[str] = None,
        dependency_path: Optional[List[str]] = None,
        is_direct: bool = True,
    ) -> CanonicalFinding:
        """
        Enrich validated CanonicalFinding with comprehensive deterministic attributes.
        """
        meta = finding.evidence.extra_metadata or {}
        raw_pkg = meta.get("package") or meta.get("library") or ""
        raw_eco = meta.get("ecosystem") or "npm"
        installed_ver = finding.affected_version or meta.get("installed_version") or ""
        purl = meta.get("purl") or ""

        # 1. Dependency coordinates enrichment
        pkg_id = PackageIdentity.create(
            ecosystem=raw_eco,
            package_name=raw_pkg,
            installed_version=installed_ver,
            purl=purl if purl else None,
        )

        dep_info = {
            "ecosystem": pkg_id.ecosystem,
            "package": pkg_id.package_name,
            "namespace": pkg_id.namespace,
            "purl": pkg_id.purl,
            "installed_version": installed_ver,
            "dependency_type": "direct" if is_direct else "transitive",
            "manifest": manifest_file or finding.location.file_path,
            "lockfile": lockfile or (finding.location.file_path if "lock" in finding.location.file_path else None),
            "dependency_path": dependency_path or [pkg_id.package_name],
        }

        # 2. Vulnerability & Alias enrichment
        cve_id = finding.cve or meta.get("cve") or finding.condition_id.replace("SCA-", "")
        if not advisory:
            try:
                db = VulnerabilityIntelligenceDB.get_instance()
                advisory = db.lookup_by_cve(cve_id)
            except Exception:
                advisory = None

        vuln_aliases = list(set([cve_id] + (advisory.aliases if advisory else [])))
        capec_ids: List[str] = []
        for cwe in finding.cwe:
            if cwe in cls.CWE_CAPEC_MAP:
                for cap in cls.CWE_CAPEC_MAP[cwe]:
                    if cap not in capec_ids:
                        capec_ids.append(cap)

        # 3. Threat signals enrichment (KEV, SSVC indicators)
        cisa_kev = finding.cisa_kev
        ssvc_decision = "TRACK"
        if finding.cvss_score and finding.cvss_score >= 9.0:
            ssvc_decision = "ACT"
        elif finding.cvss_score and finding.cvss_score >= 7.0:
            ssvc_decision = "ATTEND"

        threat_signals = {
            "cisa_kev": cisa_kev,
            "ssvc_priority": ssvc_decision,
            "epss_score": finding.epss_score,
            "exploit_available": False,
        }

        # 4. Remediation targets
        fixed_ver = finding.fixed_version or meta.get("fixed_version")
        recommended_upgrade = f"Upgrade {pkg_id.package_name} to {fixed_ver} or higher." if fixed_ver else "Review package vendor advisory for patch availability."

        remediation_info = {
            "first_fixed_version": fixed_ver,
            "recommended_upgrade": recommended_upgrade,
            "references": advisory.references if advisory else [],
        }

        # 5. Audit provenance enrichment
        sources_provenance = []
        source_agreement_ratio = 1.0
        if advisory and advisory.sources:
            for s in advisory.sources:
                sources_provenance.append({
                    "source": s.source_name,
                    "record_id": s.source_record_id,
                    "hash": s.source_hash,
                    "retrieved_at": s.retrieved_at,
                })
        if advisory and advisory.consensus:
            source_agreement_ratio = advisory.consensus.agreement_ratio

        audit_info = {
            "validator_version": cls.VALIDATOR_VERSION,
            "decision_reason": finding.validation_reason,
            "source_agreement_ratio": source_agreement_ratio,
            "sources": sources_provenance,
            "enriched_at": datetime.now(timezone.utc).isoformat(),
        }

        # Attach all structured sections to finding evidence
        finding.evidence.extra_metadata.update({
            "dependency": dep_info,
            "aliases": vuln_aliases,
            "capec": capec_ids,
            "threat": threat_signals,
            "remediation_details": remediation_info,
            "audit": audit_info,
            "purl": pkg_id.purl,
            "ecosystem": pkg_id.ecosystem,
            "package": pkg_id.package_name,
        })

        if capec_ids:
            for c in capec_ids:
                if c not in finding.tags:
                    finding.tags.append(c)

        return finding
