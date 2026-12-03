"""
Ingestion Adapter for Open Source Vulnerabilities (OSV) JSON Schema.
Converts OSV entries into NormalizedAdvisory objects preserving ecosystem ranges.
"""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.intelligence.models import (
    AdvisorySource,
    AffectedPackage,
    AffectedRange,
    NormalizedAdvisory,
)


class OSVAdapter:
    """Adapter for parsing OSV format JSON."""

    @classmethod
    def parse_dict(cls, data: Dict[str, Any], source_hash: str = "") -> Optional[NormalizedAdvisory]:
        adv_id = data.get("id", "")
        if not adv_id:
            return None

        aliases = data.get("aliases", [])
        cve_id = None
        ghsa_id = None
        osv_id = None

        if adv_id.startswith("CVE-"):
            cve_id = adv_id
        elif adv_id.startswith("GHSA-"):
            ghsa_id = adv_id
        else:
            osv_id = adv_id

        for alias in aliases:
            if alias.startswith("CVE-") and not cve_id:
                cve_id = alias
            elif alias.startswith("GHSA-") and not ghsa_id:
                ghsa_id = alias

        canonical_id = cve_id or ghsa_id or osv_id or adv_id

        summary = data.get("summary", "")
        details = data.get("details", "")
        withdrawn = "withdrawn" in data and bool(data["withdrawn"])
        withdrawn_at = data.get("withdrawn")

        # Severity & CVSS
        severity = "HIGH"
        cvss_score = None
        cvss_vector = None
        cwe_ids: List[str] = []

        # Parse severity list
        for sev in data.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                cvss_vector = sev.get("score")
            elif sev.get("type") == "CVSS_V4":
                cvss_vector = sev.get("score")

        db_spec = data.get("database_specific", {})
        if "severity" in db_spec:
            severity = str(db_spec["severity"]).upper()
        if "cwe_ids" in db_spec:
            cwe_ids.extend(db_spec["cwe_ids"])

        # References
        references = [r.get("url") for r in data.get("references", []) if r.get("url")]

        # Affected packages
        affected_pkgs: List[AffectedPackage] = []
        for aff in data.get("affected", []):
            pkg_info = aff.get("package", {})
            eco = pkg_info.get("ecosystem", "unknown")
            name = pkg_info.get("name", "")
            purl = pkg_info.get("purl")

            ranges: List[AffectedRange] = []
            fixed_vers: List[str] = []

            for rng in aff.get("ranges", []):
                rng_type = rng.get("type", "ECOSYSTEM")
                events = rng.get("events", [])
                curr_introduced = "0"

                for ev in events:
                    if "introduced" in ev:
                        curr_introduced = ev["introduced"]
                    elif "fixed" in ev:
                        fixed_ver = ev["fixed"]
                        fixed_vers.append(fixed_ver)
                        ranges.append(
                            AffectedRange(
                                range_type=rng_type,
                                introduced=curr_introduced,
                                fixed=fixed_ver,
                                version_type=rng_type.lower(),
                            )
                        )
                    elif "last_affected" in ev:
                        ranges.append(
                            AffectedRange(
                                range_type=rng_type,
                                introduced=curr_introduced,
                                last_affected=ev["last_affected"],
                                version_type=rng_type.lower(),
                            )
                        )

            # Also check explicit versions list
            exp_versions = aff.get("versions", [])
            if exp_versions and not ranges:
                # Build comma constraint from explicit versions or min..max
                ranges.append(
                    AffectedRange(
                        range_type="ECOSYSTEM",
                        introduced=exp_versions[0],
                        last_affected=exp_versions[-1],
                        raw_range=" || ".join(f"=={v}" for v in exp_versions[:10]),
                    )
                )

            if name:
                # Normalize via package identity
                try:
                    norm_eco = PackageIdentity.normalize_ecosystem(eco)
                    norm_name = PackageIdentity.normalize_package_name(norm_eco, name)
                except Exception:
                    norm_eco = eco
                    norm_name = name

                affected_pkgs.append(
                    AffectedPackage(
                        ecosystem=norm_eco,
                        package_name=norm_name,
                        purl=purl,
                        ranges=ranges,
                        fixed_versions=list(set(fixed_vers)),
                    )
                )

        source = AdvisorySource(
            source_name="OSV",
            source_record_id=adv_id,
            source_hash=source_hash or hashlib.sha256(json.dumps(data).encode("utf-8")).hexdigest(),
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            raw_metadata={"id": adv_id, "modified": data.get("modified")},
        )

        all_aliases = list(set([adv_id] + aliases))

        return NormalizedAdvisory(
            canonical_id=canonical_id,
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            osv_id=osv_id,
            aliases=all_aliases,
            title=summary or f"{canonical_id} in {affected_pkgs[0].package_name if affected_pkgs else 'unknown'}",
            description=details or summary,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            references=references,
            withdrawn=withdrawn,
            withdrawn_at=withdrawn_at,
            published_at=data.get("published"),
            modified_at=data.get("modified"),
            packages=affected_pkgs,
            sources=[source],
        )
