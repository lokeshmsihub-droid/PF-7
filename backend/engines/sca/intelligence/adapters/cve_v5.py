"""
Ingestion Adapter for CVE List V5 (JSON 5.1 / 5.2).
Converts raw CVE records into NormalizedAdvisory objects with full provenance.
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.intelligence.models import (
    AdvisorySource,
    AffectedPackage,
    AffectedRange,
    NormalizedAdvisory,
)


class CVEV5Adapter:
    """Adapter for parsing CVE List V5 records."""

    @classmethod
    def parse_file(cls, file_path: Union[str, Path]) -> Optional[NormalizedAdvisory]:
        """Parse a CVE JSON v5 file."""
        p = Path(file_path)
        if not p.is_file():
            return None
        with open(p, "r", encoding="utf-8") as f:
            raw_text = f.read()
        return cls.parse_json_string(raw_text, record_id=p.stem)

    @classmethod
    def parse_json_string(cls, raw_text: str, record_id: str = "") -> Optional[NormalizedAdvisory]:
        """Parse raw JSON string with sha256 hash preservation."""
        try:
            data = json.loads(raw_text)
        except Exception:
            return None
        sha256_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        return cls.parse_dict(data, source_hash=sha256_hash, record_id=record_id)

    @classmethod
    def parse_dict(
        cls,
        data: Dict[str, Any],
        source_hash: str = "",
        record_id: str = "",
    ) -> Optional[NormalizedAdvisory]:
        """Convert a CVE v5 dictionary into a NormalizedAdvisory."""
        meta = data.get("cveMetadata", {})
        cve_id = meta.get("cveId") or record_id or "CVE-UNKNOWN"
        state = meta.get("state", "PUBLISHED").upper()
        withdrawn = state in {"REJECTED", "WITHDRAWN"}

        containers = data.get("containers", {})
        cna = containers.get("cna", {})

        title = cna.get("title", "")
        # Descriptions
        desc_list = cna.get("descriptions", [])
        description = ""
        for d in desc_list:
            if d.get("lang") == "en" or not description:
                description = d.get("value", "")

        # CWEs
        cwe_ids: List[str] = []
        for pt in cna.get("problemTypes", []):
            for d in pt.get("descriptions", []):
                cwe = d.get("cweId")
                if cwe and cwe not in cwe_ids:
                    cwe_ids.append(cwe)

        # Metrics (CVSS v3.1 / v4.0)
        cvss_score = None
        cvss_vector = None
        severity = "HIGH"

        for metric in cna.get("metrics", []):
            if "cvssV3_1" in metric:
                v3 = metric["cvssV3_1"]
                cvss_score = float(v3.get("baseScore", 0.0))
                cvss_vector = v3.get("vectorString")
                severity = v3.get("baseSeverity", "HIGH").upper()
                break
            elif "cvssV4_0" in metric:
                v4 = metric["cvssV4_0"]
                cvss_score = float(v4.get("baseScore", 0.0))
                cvss_vector = v4.get("vectorString")
                severity = v4.get("baseSeverity", "HIGH").upper()

        # Also check ADP containers for CVSS if missing
        if cvss_score is None:
            for adp in containers.get("adp", []):
                for metric in adp.get("metrics", []):
                    if "cvssV3_1" in metric:
                        v3 = metric["cvssV3_1"]
                        cvss_score = float(v3.get("baseScore", 0.0))
                        cvss_vector = v3.get("vectorString")
                        severity = v3.get("baseSeverity", "HIGH").upper()
                        break

        # References
        references: List[str] = []
        for r in cna.get("references", []):
            url = r.get("url")
            if url and url not in references:
                references.append(url)

        # Affected Packages
        affected_pkgs: List[AffectedPackage] = []
        for aff in cna.get("affected", []):
            vendor = aff.get("vendor", "")
            product = aff.get("product", "")
            purl = aff.get("packageURL")

            # Determine ecosystem and package name
            eco = "unknown"
            pkg_name = product
            namespace = None

            if purl:
                try:
                    pkg_id = PackageIdentity.from_purl(purl)
                    eco = pkg_id.ecosystem
                    pkg_name = pkg_id.package_name
                    namespace = pkg_id.namespace
                except Exception:
                    pass

            if eco == "unknown":
                # Infer from vendor or product if possible
                if vendor in {"npm", "pypi", "golang", "maven", "cargo", "rubygems"}:
                    eco = vendor
                elif "npm" in product.lower():
                    eco = "npm"
                elif "pypi" in product.lower():
                    eco = "pypi"

            ranges: List[AffectedRange] = []
            fixed_versions: List[str] = []

            for v_entry in aff.get("versions", []):
                ver = v_entry.get("version", "0")
                status = v_entry.get("status", "affected")
                ver_type = v_entry.get("versionType", "semver")
                less_than = v_entry.get("lessThan")
                less_than_or_eq = v_entry.get("lessThanOrEqual")

                if status == "affected":
                    if less_than or less_than_or_eq or ver != "0":
                        rng = AffectedRange(
                            range_type="SEMVER",
                            introduced=ver if ver not in {"0", "*"} else "0",
                            fixed=less_than,
                            last_affected=less_than_or_eq,
                            version_type=ver_type,
                        )
                        ranges.append(rng)
                        if less_than:
                            fixed_versions.append(less_than)
                elif status == "unaffected":
                    if ver and ver not in {"0", "*"}:
                        fixed_versions.append(ver)

            if not ranges and fixed_versions:
                # If only fixed version is listed, construct range < fixed_version
                for fv in fixed_versions:
                    ranges.append(AffectedRange(range_type="SEMVER", introduced="0", fixed=fv))

            if pkg_name:
                affected_pkgs.append(
                    AffectedPackage(
                        ecosystem=eco,
                        package_name=pkg_name,
                        namespace=namespace,
                        purl=purl,
                        ranges=ranges,
                        fixed_versions=list(set(fixed_versions)),
                    )
                )

        source = AdvisorySource(
            source_name="CVE_V5",
            source_record_id=cve_id,
            source_hash=source_hash or hashlib.sha256(json.dumps(data).encode("utf-8")).hexdigest(),
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            raw_metadata={"state": state, "assigner": meta.get("assignerShortName")},
        )

        return NormalizedAdvisory(
            canonical_id=cve_id,
            cve_id=cve_id,
            title=title or f"{cve_id} in {affected_pkgs[0].package_name if affected_pkgs else 'unknown'}",
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            references=references,
            withdrawn=withdrawn,
            published_at=meta.get("datePublished"),
            modified_at=meta.get("dateUpdated"),
            packages=affected_pkgs,
            sources=[source],
            aliases=[cve_id],
        )
