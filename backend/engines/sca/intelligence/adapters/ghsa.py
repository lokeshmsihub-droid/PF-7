"""
Ingestion Adapter for GitHub Advisory Database (GHSA) Schema.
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


class GitHubAdvisoryAdapter:
    """Adapter for parsing GitHub Advisory records."""

    @classmethod
    def parse_dict(cls, data: Dict[str, Any], source_hash: str = "") -> Optional[NormalizedAdvisory]:
        ghsa_id = data.get("ghsa_id") or data.get("id", "")
        cve_id = data.get("cve_id")
        identifiers = data.get("identifiers", [])
        for ident in identifiers:
            val = ident.get("value", "")
            if val.startswith("CVE-") and not cve_id:
                cve_id = val

        canonical_id = cve_id or ghsa_id or "GHSA-UNKNOWN"
        summary = data.get("summary", "")
        description = data.get("description", "")
        severity = data.get("severity", "HIGH").upper()

        cvss = data.get("cvss", {})
        cvss_score = float(cvss.get("score")) if cvss.get("score") is not None else None
        cvss_vector = cvss.get("vector_string")

        cwe_ids = [c.get("cwe_id") for c in data.get("cwes", []) if c.get("cwe_id")]
        references = [r.get("url") for r in data.get("references", []) if r.get("url")]
        withdrawn = bool(data.get("withdrawn_at"))

        affected_pkgs: List[AffectedPackage] = []
        for v in data.get("vulnerabilities", []):
            pkg_info = v.get("package", {})
            eco = pkg_info.get("ecosystem", "npm")
            name = pkg_info.get("name", "")
            vuln_range = v.get("vulnerable_version_range", "")
            first_patched = v.get("first_patched_version")

            ranges: List[AffectedRange] = []
            if vuln_range:
                ranges.append(
                    AffectedRange(
                        range_type="SEMVER",
                        fixed=first_patched,
                        raw_range=vuln_range,
                    )
                )
            elif first_patched:
                ranges.append(
                    AffectedRange(
                        range_type="SEMVER",
                        introduced="0",
                        fixed=first_patched,
                    )
                )

            norm_eco = PackageIdentity.normalize_ecosystem(eco)
            norm_name = PackageIdentity.normalize_package_name(norm_eco, name)

            affected_pkgs.append(
                AffectedPackage(
                    ecosystem=norm_eco,
                    package_name=norm_name,
                    ranges=ranges,
                    fixed_versions=[first_patched] if first_patched else [],
                )
            )

        source = AdvisorySource(
            source_name="GITHUB_ADVISORY",
            source_record_id=ghsa_id,
            source_hash=source_hash or hashlib.sha256(json.dumps(data).encode("utf-8")).hexdigest(),
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            raw_metadata={"ghsa_id": ghsa_id, "updated_at": data.get("updated_at")},
        )

        aliases = [x for x in [ghsa_id, cve_id] if x]

        return NormalizedAdvisory(
            canonical_id=canonical_id,
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            aliases=aliases,
            title=summary or f"{canonical_id} in {affected_pkgs[0].package_name if affected_pkgs else 'package'}",
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            references=references,
            withdrawn=withdrawn,
            published_at=data.get("published_at"),
            modified_at=data.get("updated_at"),
            packages=affected_pkgs,
            sources=[source],
        )
