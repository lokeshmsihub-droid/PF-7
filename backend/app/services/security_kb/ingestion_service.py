"""
Knowledge Ingestion Service (Box 5 in Native Architecture).
Aggregates, parses, normalizes, and fuses threat intelligence from 8 distinct sources:
1. CVE / NVD (National Vulnerability Database)
2. GHSA (GitHub Security Advisories)
3. OSV (Open Source Vulnerability format)
4. CISA KEV (Known Exploited Vulnerabilities Catalog)
5. CVSS (Common Vulnerability Scoring System v3.1 Engine)
6. CWE (Common Weakness Enumeration Taxonomy)
7. EPSS (Exploit Prediction Scoring System via FIRST.org)
8. Vendor Advisories (Authoritative bulletins from Next.js, Vercel, Node, Python, etc.)
"""
import re
from typing import Any, Dict, List, Optional
from app.services.security_kb.models import (
    KnowledgeSource,
    CVSSRecord,
    EPSSRecord,
    CISAKEVRecord,
    CWEKnowledgeRecord,
    VulnerabilityKnowledgeRecord
)


class KnowledgeIngestionService:
    """
    Ingestion engine responsible for normalizing inputs from all 8 intelligence sources
    into unified records for the Vulnerability Knowledge DB.
    """

    @classmethod
    def parse_cvss_vector(cls, vector: str) -> Optional[CVSSRecord]:
        """
        Calculates/parses CVSS v3.1 vector string into metrics and base score.
        Example: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        """
        if not vector or not vector.startswith("CVSS:3."):
            return None

        parts = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "").split("/") if ":" in p)

        # Impact sub-score weights (CVSS v3.1 specification)
        av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
        ac_weights = {"L": 0.77, "H": 0.44}
        pr_weights_u = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr_weights_c = {"N": 0.85, "L": 0.68, "H": 0.50}
        ui_weights = {"N": 0.85, "R": 0.62}
        impact_weights = {"H": 0.56, "L": 0.22, "N": 0.0}

        scope = parts.get("S", "U")
        av = av_weights.get(parts.get("AV", "N"), 0.85)
        ac = ac_weights.get(parts.get("AC", "L"), 0.77)
        pr = (pr_weights_c if scope == "C" else pr_weights_u).get(parts.get("PR", "N"), 0.85)
        ui = ui_weights.get(parts.get("UI", "N"), 0.85)

        c = impact_weights.get(parts.get("C", "H"), 0.56)
        i = impact_weights.get(parts.get("I", "H"), 0.56)
        a = impact_weights.get(parts.get("A", "H"), 0.56)

        iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av * ac * pr * ui

        if impact <= 0:
            base_score = 0.0
        elif scope == "U":
            base_score = round(min(10.0, impact + exploitability), 1)
        else:
            base_score = round(min(10.0, 1.08 * (impact + exploitability)), 1)

        # Rating bands
        if base_score >= 9.0:
            rating = "CRITICAL"
        elif base_score >= 7.0:
            rating = "HIGH"
        elif base_score >= 4.0:
            rating = "MEDIUM"
        elif base_score > 0:
            rating = "LOW"
        else:
            rating = "NONE"

        return CVSSRecord(
            base_score=base_score,
            vector=vector,
            severity_rating=rating,
            attack_vector=parts.get("AV"),
            privileges_required=parts.get("PR"),
            user_interaction=parts.get("UI"),
            scope=scope,
            confidentiality_impact=parts.get("C"),
            integrity_impact=parts.get("I"),
            availability_impact=parts.get("A")
        )

    @classmethod
    def ingest_cve_nvd(cls, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes a raw NVD 2.0 API entry into standardized dictionary format.
        """
        cve_id = raw.get("id") or raw.get("cve", {}).get("id")
        descriptions = raw.get("descriptions", []) or raw.get("cve", {}).get("descriptions", [])
        desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")

        metrics = raw.get("metrics", {}) or raw.get("cve", {}).get("metrics", {})
        cvss_v31 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}) if metrics.get("cvssMetricV31") else {}
        base_score = cvss_v31.get("baseScore")
        vector = cvss_v31.get("vectorString")

        weaknesses = raw.get("weaknesses", []) or raw.get("cve", {}).get("weaknesses", [])
        cwes = []
        for w in weaknesses:
            for d in w.get("description", []):
                val = d.get("value")
                if val and val.startswith("CWE-"):
                    cwes.append(val)

        return {
            "source": KnowledgeSource.CVE_NVD.value,
            "cve_id": cve_id,
            "description": desc,
            "cvss_score": base_score,
            "cvss_vector": vector,
            "cwe_ids": cwes,
        }

    @classmethod
    def ingest_ghsa(cls, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes a GitHub Advisory Database record.
        """
        ghsa_id = raw.get("ghsa_id") or raw.get("id")
        cve_id = raw.get("cve_id")
        if not cve_id and "identifiers" in raw:
            for ident in raw.get("identifiers", []):
                if ident.get("type") == "CVE":
                    cve_id = ident.get("value")
                    break

        package = raw.get("package", {}).get("name") if isinstance(raw.get("package"), dict) else raw.get("package")
        ecosystem = raw.get("package", {}).get("ecosystem") if isinstance(raw.get("package"), dict) else raw.get("ecosystem", "npm")

        vulnerable_versions = []
        patched_versions = []
        fixed_version = None

        for vuln in raw.get("vulnerabilities", []):
            if vuln.get("vulnerable_version_range"):
                vulnerable_versions.append(vuln["vulnerable_version_range"])
            if vuln.get("patched_versions"):
                if isinstance(vuln["patched_versions"], list):
                    patched_versions.extend(vuln["patched_versions"])
                else:
                    patched_versions.append(vuln["patched_versions"])
            if vuln.get("first_patched_version"):
                fixed_version = vuln["first_patched_version"].get("identifier")

        return {
            "source": KnowledgeSource.GHSA.value,
            "ghsa_id": ghsa_id,
            "cve_id": cve_id,
            "package": package,
            "ecosystem": ecosystem,
            "summary": raw.get("summary", ""),
            "severity": raw.get("severity", "MEDIUM"),
            "vulnerable_versions": vulnerable_versions,
            "patched_versions": patched_versions,
            "fixed_version": fixed_version,
            "cwe_ids": [c.get("cwe_id") for c in raw.get("cwes", []) if c.get("cwe_id")],
        }

    @classmethod
    def ingest_osv(cls, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes Open Source Vulnerabilities (OSV.dev) JSON schema.
        """
        cve_id = None
        for alias in raw.get("aliases", []):
            if alias.startswith("CVE-"):
                cve_id = alias
                break

        pkg_name = None
        ecosystem = "npm"
        vulnerable_ranges = []
        fixed_version = None

        for aff in raw.get("affected", []):
            pkg = aff.get("package", {})
            pkg_name = pkg.get("name", pkg_name)
            ecosystem = pkg.get("ecosystem", ecosystem)
            for r in aff.get("ranges", []):
                events = r.get("events", [])
                intro = next((e.get("introduced") for e in events if "introduced" in e), None)
                fixed = next((e.get("fixed") for e in events if "fixed" in e), None)
                if fixed:
                    fixed_version = fixed
                if intro and fixed:
                    vulnerable_ranges.append(f">={intro}, <{fixed}")
                elif fixed:
                    vulnerable_ranges.append(f"<{fixed}")

        return {
            "source": KnowledgeSource.OSV.value,
            "id": raw.get("id"),
            "cve_id": cve_id or raw.get("id"),
            "package": pkg_name,
            "ecosystem": ecosystem,
            "vulnerable_versions": vulnerable_ranges,
            "fixed_version": fixed_version,
            "details": raw.get("details", ""),
        }

    @classmethod
    def ingest_cisa_kev(cls, raw: Dict[str, Any]) -> CISAKEVRecord:
        """
        Normalizes an entry from the CISA Known Exploited Vulnerabilities catalog.
        """
        return CISAKEVRecord(
            cve_id=raw.get("cveID") or raw.get("cve_id", ""),
            vendor_project=raw.get("vendorProject") or raw.get("vendor_project", ""),
            product=raw.get("product", ""),
            vulnerability_name=raw.get("vulnerabilityName") or raw.get("vulnerability_name", ""),
            date_added=raw.get("dateAdded") or raw.get("date_added", ""),
            due_date=raw.get("dueDate") or raw.get("due_date"),
            required_action=raw.get("requiredAction") or raw.get("required_action", "Apply mitigations per vendor."),
            known_ransomware_campaign_use=raw.get("knownRansomwareCampaignUse") or raw.get("known_ransomware_campaign_use", "Unknown"),
            notes=raw.get("notes")
        )

    @classmethod
    def ingest_epss(cls, raw: Dict[str, Any]) -> EPSSRecord:
        """
        Normalizes an EPSS payload from FIRST.org.
        """
        cve_id = raw.get("cve") or raw.get("cve_id", "")
        score = float(raw.get("epss") or raw.get("epss_score", 0.0))
        pct = float(raw.get("percentile", 0.0))
        band = "VERY_HIGH" if score >= 0.8 else ("HIGH" if score >= 0.5 else ("MODERATE" if score >= 0.2 else "LOW"))

        return EPSSRecord(
            cve_id=cve_id,
            epss_score=score,
            percentile=pct,
            risk_band=band
        )

    @classmethod
    def ingest_cwe(cls, raw: Dict[str, Any]) -> CWEKnowledgeRecord:
        """
        Normalizes a MITRE CWE entry with compliance framework mappings.
        """
        cwe_id = raw.get("id", "").strip().upper()
        if not cwe_id.startswith("CWE-") and cwe_id:
            cwe_id = f"CWE-{cwe_id}"

        return CWEKnowledgeRecord(
            cwe_id=cwe_id,
            name=raw.get("name", ""),
            category=raw.get("category", "General Weakness"),
            cvss_base=float(raw.get("cvss_base", 5.0)),
            cvss_vector=raw.get("cvss_vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
            epss_default=float(raw.get("epss_default", 0.15)),
            is_cisa_kev=bool(raw.get("is_cisa_kev", False)),
            cisa_due_date=raw.get("cisa_due_date"),
            frameworks=raw.get("frameworks", ["SOC2:CC6.1", "ISO27001:A.14.2.5"]),
            remediation=raw.get("remediation", ""),
            description=raw.get("description", "")
        )

    @classmethod
    def ingest_vendor_advisories(cls, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes authoritative vendor security bulletins (Next.js, Node.js, Vercel, Python, etc.).
        """
        return {
            "source": KnowledgeSource.VENDOR_ADVISORY.value,
            "cve_id": raw.get("cve_id"),
            "vendor": raw.get("vendor", "Official Vendor"),
            "bulletin_id": raw.get("bulletin_id"),
            "package": raw.get("package"),
            "ecosystem": raw.get("ecosystem", "npm"),
            "affected_versions": raw.get("affected_versions", []),
            "patched_versions": raw.get("patched_versions", []),
            "fixed_version": raw.get("fixed_version"),
            "advisory_url": raw.get("advisory_url"),
            "workarounds": raw.get("workarounds", ""),
            "remediation": raw.get("remediation", "")
        }

    @classmethod
    def merge_to_knowledge_record(
        cls,
        base_record: Optional[VulnerabilityKnowledgeRecord],
        updates: Dict[str, Any]
    ) -> VulnerabilityKnowledgeRecord:
        """
        Fuses disparate intelligence feeds into a single unified authoritative record,
        enriching version intervals, fixed versions, CVSS metrics, EPSS probabilities,
        and CISA KEV tags while preserving all contributor sources.
        """
        cve_id = updates.get("cve_id") or (base_record.cve_id if base_record else "")
        package = updates.get("package") or (base_record.package if base_record else "")
        ecosystem = updates.get("ecosystem") or (base_record.ecosystem if base_record else "npm")

        rec = base_record or VulnerabilityKnowledgeRecord(
            cve_id=cve_id,
            package=package,
            ecosystem=ecosystem
        )

        src = updates.get("source")
        if src and src not in rec.sources:
            rec.sources.append(src)

        if updates.get("ghsa_id"):
            rec.ghsa_id = updates["ghsa_id"]
        if updates.get("title") and not rec.title:
            rec.title = updates["title"]
        if updates.get("description") and not rec.description:
            rec.description = updates["description"]
        if updates.get("summary") and not rec.title:
            rec.title = updates["summary"]

        # Version intervals
        if updates.get("vulnerable_versions"):
            for v in updates["vulnerable_versions"]:
                if v not in rec.vulnerable_versions:
                    rec.vulnerable_versions.append(v)
        if updates.get("patched_versions"):
            for p in updates["patched_versions"]:
                if p not in rec.patched_versions:
                    rec.patched_versions.append(p)
        if updates.get("fixed_version") and not rec.fixed_version:
            rec.fixed_version = updates["fixed_version"]

        # CWEs
        if updates.get("cwe_ids"):
            for c in updates["cwe_ids"]:
                if c not in rec.cwe_ids:
                    rec.cwe_ids.append(c)

        # CVSS
        if updates.get("cvss_score") is not None:
            rec.cvss_score = float(updates["cvss_score"])
        if updates.get("cvss_vector"):
            rec.cvss_vector = updates["cvss_vector"]

        # EPSS
        if updates.get("epss_score") is not None:
            rec.epss_score = float(updates["epss_score"])
        if updates.get("epss_percentile") is not None:
            rec.epss_percentile = float(updates["epss_percentile"])

        # CISA KEV
        if updates.get("is_cisa_kev") is not None:
            rec.is_cisa_kev = bool(updates["is_cisa_kev"])
        if updates.get("cisa_due_date"):
            rec.cisa_due_date = updates["cisa_due_date"]

        # Vendor advisory
        if updates.get("vendor_advisory_url"):
            rec.vendor_advisory_url = updates["vendor_advisory_url"]
        if updates.get("vendor_bulletin"):
            rec.vendor_bulletin = updates["vendor_bulletin"]
        if updates.get("remediation") and not rec.remediation:
            rec.remediation = updates["remediation"]

        return rec
