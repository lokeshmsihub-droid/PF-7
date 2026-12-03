"""
Vulnerability Intelligence Database.
Stores normalized advisories in the unified SQL database (PostgreSQL in production
or SQLite when configured), eliminating the need to parse raw CVE JSON files during scans.
"""
import json
import threading
from datetime import datetime, UTC
from typing import List, Optional

from sqlalchemy import create_engine, or_, func
from sqlalchemy.orm import sessionmaker, joinedload

from app.db.base import Base
from app.db.postgres import engine as default_engine, get_active_session
from app.models.orm import (
    ScaAdvisoryORM,
    ScaAffectedPackageORM,
    ScaAffectedRangeORM,
    ScaAdvisoryAliasORM,
    ScaAdvisorySourceORM,
)
from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.intelligence.models import (
    AdvisorySource,
    AffectedPackage,
    AffectedRange,
    NormalizedAdvisory,
)


class VulnerabilityIntelligenceDB:
    """Thread-safe SQLAlchemy-backed Vulnerability Intelligence Store (PostgreSQL/SQLite)."""

    _instance: Optional["VulnerabilityIntelligenceDB"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            self.db_path = None
            self._engine = default_engine
            self._session_factory = None
        else:
            self.db_path = db_path
            url = "sqlite:///:memory:" if db_path == ":memory:" else f"sqlite:///{db_path}"
            self._engine = create_engine(url, pool_pre_ping=True, echo=False)
            self._session_factory = sessionmaker(autocommit=False, autoflush=False, bind=self._engine)

        self._init_db()

    def _run(self, fn):
        if self._session_factory is not None:
            with self._session_factory() as session:
                return fn(session, True)
        session, owned = get_active_session()
        try:
            return fn(session, owned)
        finally:
            if owned:
                session.close()

    @classmethod
    def get_instance(cls, db_path: Optional[str] = None) -> "VulnerabilityIntelligenceDB":
        with cls._lock:
            if cls._instance is None or (db_path is not None and cls._instance.db_path != db_path):
                cls._instance = cls(db_path=db_path)
            return cls._instance

    def _init_db(self):
        """Ensure SCA intelligence tables exist on the target engine."""
        Base.metadata.create_all(
            bind=self._engine,
            tables=[
                ScaAdvisoryORM.__table__,
                ScaAffectedPackageORM.__table__,
                ScaAffectedRangeORM.__table__,
                ScaAdvisoryAliasORM.__table__,
                ScaAdvisorySourceORM.__table__,
            ],
        )

    def upsert_advisory(self, adv: NormalizedAdvisory) -> int:
        """Insert or update a normalized advisory and its child relations."""
        cwe_str = json.dumps(adv.cwe_ids)
        refs_str = json.dumps(adv.references)
        withdrawn_int = 1 if adv.withdrawn else 0

        def _op(session, owned: bool) -> int:
            existing = session.query(ScaAdvisoryORM).filter_by(canonical_id=adv.canonical_id).first()
            if existing is None:
                existing = ScaAdvisoryORM(
                    canonical_id=adv.canonical_id,
                    created_at=datetime.now(UTC).replace(tzinfo=None),
                )
                session.add(existing)

            existing.cve_id = adv.cve_id
            existing.ghsa_id = adv.ghsa_id
            existing.osv_id = adv.osv_id
            existing.title = adv.title
            existing.description = adv.description
            existing.severity = adv.severity
            existing.cvss_score = adv.cvss_score
            existing.cvss_vector = adv.cvss_vector
            existing.cwe_ids = cwe_str
            existing.references_json = refs_str
            existing.withdrawn = withdrawn_int
            existing.withdrawn_at = adv.withdrawn_at
            existing.published_at = adv.published_at
            existing.modified_at = adv.modified_at
            session.flush()

            # Replace child relations cleanly
            existing.aliases.clear()
            existing.sources.clear()
            existing.packages.clear()
            session.flush()

            for alias in adv.aliases:
                if alias:
                    existing.aliases.append(ScaAdvisoryAliasORM(alias=alias))

            for src in adv.sources:
                existing.sources.append(
                    ScaAdvisorySourceORM(
                        source_name=src.source_name,
                        source_record_id=src.source_record_id,
                        source_hash=src.source_hash,
                        retrieved_at=src.retrieved_at,
                        raw_metadata_json=json.dumps(src.raw_metadata),
                    )
                )

            for pkg in adv.packages:
                pkg_orm = ScaAffectedPackageORM(
                    ecosystem=PackageIdentity.normalize_ecosystem(pkg.ecosystem),
                    package_name=PackageIdentity.normalize_package_name(pkg.ecosystem, pkg.package_name),
                    namespace=pkg.namespace,
                    purl=pkg.purl,
                    fixed_versions_json=json.dumps(pkg.fixed_versions),
                )
                for r in pkg.ranges:
                    pkg_orm.ranges.append(
                        ScaAffectedRangeORM(
                            range_type=r.range_type,
                            introduced=r.introduced,
                            fixed=r.fixed,
                            last_affected=r.last_affected,
                            raw_range=r.raw_range or r.to_constraint_str(),
                            version_type=r.version_type,
                        )
                    )
                existing.packages.append(pkg_orm)

            if owned:
                session.commit()
            else:
                session.flush()
            return existing.id

        return self._run(_op)

    def lookup_advisories(self, ecosystem: str, package_name: str) -> List[NormalizedAdvisory]:
        """Fast indexed query by exact ecosystem and package name."""
        eco_norm = PackageIdentity.normalize_ecosystem(ecosystem)
        pkg_norm = PackageIdentity.normalize_package_name(eco_norm, package_name)

        def _q(session, _owned: bool) -> List[NormalizedAdvisory]:
            rows = (
                session.query(ScaAdvisoryORM)
                .join(ScaAffectedPackageORM, ScaAffectedPackageORM.advisory_id == ScaAdvisoryORM.id)
                .filter(
                    ScaAffectedPackageORM.ecosystem == eco_norm,
                    ScaAffectedPackageORM.package_name == pkg_norm,
                )
                .options(
                    joinedload(ScaAdvisoryORM.aliases),
                    joinedload(ScaAdvisoryORM.sources),
                    joinedload(ScaAdvisoryORM.packages).joinedload(ScaAffectedPackageORM.ranges),
                )
                .distinct()
                .all()
            )
            return [self._hydrate_advisory(row) for row in rows]

        return self._run(_q)

    def lookup_by_cve(self, cve_id: str) -> Optional[NormalizedAdvisory]:
        """Lookup advisory by CVE ID or alias."""
        clean_cve = (cve_id or "").upper().strip()
        if not clean_cve:
            return None

        def _q(session, _owned: bool) -> Optional[NormalizedAdvisory]:
            row = (
                session.query(ScaAdvisoryORM)
                .outerjoin(ScaAdvisoryAliasORM, ScaAdvisoryAliasORM.advisory_id == ScaAdvisoryORM.id)
                .filter(
                    or_(
                        ScaAdvisoryORM.canonical_id == clean_cve,
                        ScaAdvisoryORM.cve_id == clean_cve,
                        ScaAdvisoryAliasORM.alias == clean_cve,
                    )
                )
                .options(
                    joinedload(ScaAdvisoryORM.aliases),
                    joinedload(ScaAdvisoryORM.sources),
                    joinedload(ScaAdvisoryORM.packages).joinedload(ScaAffectedPackageORM.ranges),
                )
                .first()
            )
            if not row:
                return None
            return self._hydrate_advisory(row)

        return self._run(_q)

    def _hydrate_advisory(self, row: ScaAdvisoryORM) -> NormalizedAdvisory:
        aliases = [a.alias for a in row.aliases]
        sources = [
            AdvisorySource(
                source_name=s.source_name,
                source_record_id=s.source_record_id,
                source_hash=s.source_hash,
                retrieved_at=s.retrieved_at,
                raw_metadata=json.loads(s.raw_metadata_json) if s.raw_metadata_json else {},
            )
            for s in row.sources
        ]
        packages = []
        for p in row.packages:
            ranges = [
                AffectedRange(
                    range_type=r.range_type,
                    introduced=r.introduced,
                    fixed=r.fixed,
                    last_affected=r.last_affected,
                    raw_range=r.raw_range,
                    version_type=r.version_type or "semver",
                )
                for r in p.ranges
            ]
            packages.append(
                AffectedPackage(
                    ecosystem=p.ecosystem,
                    package_name=p.package_name,
                    namespace=p.namespace,
                    purl=p.purl,
                    ranges=ranges,
                    fixed_versions=json.loads(p.fixed_versions_json) if p.fixed_versions_json else [],
                )
            )

        return NormalizedAdvisory(
            canonical_id=row.canonical_id,
            cve_id=row.cve_id,
            ghsa_id=row.ghsa_id,
            osv_id=row.osv_id,
            aliases=aliases,
            title=row.title or "",
            description=row.description or "",
            severity=row.severity or "HIGH",
            cvss_score=row.cvss_score,
            cvss_vector=row.cvss_vector,
            cwe_ids=json.loads(row.cwe_ids) if row.cwe_ids else [],
            references=json.loads(row.references_json) if row.references_json else [],
            withdrawn=bool(row.withdrawn),
            withdrawn_at=row.withdrawn_at,
            published_at=row.published_at,
            modified_at=row.modified_at,
            packages=packages,
            sources=sources,
        )

    def count_advisories(self) -> int:
        return self._run(lambda session, _owned: session.query(func.count(ScaAdvisoryORM.id)).scalar() or 0)
