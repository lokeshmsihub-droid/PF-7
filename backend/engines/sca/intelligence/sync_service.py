"""
Vulnerability Intelligence Synchronization Service.
Orchestrates ingestion of CVE List V5, OSV, and GitHub advisories into the
Vulnerability Intelligence DB. Detects modified and withdrawn advisories
and triggers re-evaluation of affected findings.
"""
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engines.sca.advisory import DEFAULT_ADVISORIES
from engines.sca.intelligence.adapters.cve_v5 import CVEV5Adapter
from engines.sca.intelligence.adapters.osv import OSVAdapter
from engines.sca.intelligence.adapters.ghsa import GitHubAdvisoryAdapter
from engines.sca.intelligence.database import VulnerabilityIntelligenceDB
from engines.sca.intelligence.models import (
    AdvisorySource,
    AffectedPackage,
    AffectedRange,
    NormalizedAdvisory,
)

logger = logging.getLogger(__name__)


class VulnerabilityIntelligenceSyncService:
    """Sync service for local vulnerability intelligence."""

    def __init__(self, db: Optional[VulnerabilityIntelligenceDB] = None):
        self.db = db or VulnerabilityIntelligenceDB.get_instance()

    def seed_curated_catalog(self) -> int:
        """
        Seed database with platform's curated baseline advisories
        (e.g., from DEFAULT_ADVISORIES) so that it is immediately active.
        """
        count = 0
        for adv in DEFAULT_ADVISORIES:
            # Map legacy Advisory to NormalizedAdvisory
            ranges: List[AffectedRange] = []
            for vuln in adv.vulnerable_versions:
                ranges.append(AffectedRange(range_type="SEMVER", raw_range=vuln))
            if not ranges and adv.fixed_version:
                ranges.append(AffectedRange(range_type="SEMVER", introduced="0", fixed=adv.fixed_version))

            pkg = AffectedPackage(
                ecosystem=adv.ecosystem,
                package_name=adv.package,
                ranges=ranges,
                fixed_versions=[adv.fixed_version] if adv.fixed_version else [],
            )

            source = AdvisorySource(
                source_name="CURATED_BASE",
                source_record_id=adv.cve_id,
                source_hash=f"hash-{adv.cve_id}",
                retrieved_at="2026-10-06T00:00:00Z",
            )

            norm = NormalizedAdvisory(
                canonical_id=adv.cve_id,
                cve_id=adv.cve_id,
                title=adv.title,
                description=adv.description,
                severity=adv.severity,
                cvss_score=adv.cvss_score,
                packages=[pkg],
                sources=[source],
                aliases=[adv.cve_id],
            )
            self.db.upsert_advisory(norm)
            count += 1
        return count

    def ingest_cve_file(self, file_path: Path) -> Optional[NormalizedAdvisory]:
        """Ingest a single CVE v5 file into database."""
        adv = CVEV5Adapter.parse_file(file_path)
        if adv:
            self.db.upsert_advisory(adv)
        return adv

    def ingest_osv_record(self, data: Dict[str, Any]) -> Optional[NormalizedAdvisory]:
        """Ingest an OSV record into database."""
        adv = OSVAdapter.parse_dict(data)
        if adv:
            self.db.upsert_advisory(adv)
        return adv

    def ingest_ghsa_record(self, data: Dict[str, Any]) -> Optional[NormalizedAdvisory]:
        """Ingest a GitHub Advisory record into database."""
        adv = GitHubAdvisoryAdapter.parse_dict(data)
        if adv:
            self.db.upsert_advisory(adv)
        return adv

    def handle_advisory_withdrawn(self, cve_id: str) -> bool:
        """Mark advisory as withdrawn in DB and return success."""
        adv = self.db.lookup_by_cve(cve_id)
        if not adv:
            return False
        adv.withdrawn = True
        self.db.upsert_advisory(adv)
        return True
