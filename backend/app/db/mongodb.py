"""SQLAlchemy-backed compatibility layer replacing the former MongoDB client.

All raw_events and change_states are stored in the unified PostgreSQL/SQLite database
via RawEventORM and ChangeStateORM.
"""
from datetime import datetime, UTC
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from app.db.postgres import get_active_session
from app.db.raw_events import build_raw_event_orm, raw_event_to_dict, _naive_utc
from app.models.orm import RawEventORM, ChangeStateORM


def _get_nested_values(obj: Any, path: str) -> List[Any]:
    """Resolve dotted paths (including traversing lists of dicts, e.g. payload.commits.id)."""
    parts = path.split(".")
    current = [obj]
    for part in parts:
        next_vals = []
        for item in current:
            if isinstance(item, dict) and part in item:
                val = item[part]
                if isinstance(val, list):
                    next_vals.extend(val)
                else:
                    next_vals.append(val)
            elif isinstance(item, list):
                for sub in item:
                    if isinstance(sub, dict) and part in sub:
                        val = sub[part]
                        if isinstance(val, list):
                            next_vals.extend(val)
                        else:
                            next_vals.append(val)
        current = next_vals
    return current


def _matches_filter(doc: Dict[str, Any], flt: Dict[str, Any]) -> bool:
    """Evaluate a Mongo-style filter dict against an in-memory row dict."""
    if not flt:
        return True
    for key, expected in flt.items():
        if key == "$or":
            if not any(_matches_filter(doc, sub) for sub in expected):
                return False
            continue
        if key == "$and":
            if not all(_matches_filter(doc, sub) for sub in expected):
                return False
            continue

        values = _get_nested_values(doc, key) if "." in key else ([doc[key]] if key in doc else [])
        if isinstance(expected, dict):
            if "$in" in expected:
                targets = set(expected["$in"])
                if not any(v in targets for v in values):
                    return False
            else:
                return False
        else:
            if not any(v == expected for v in values):
                return False
    return True


class _BaseSQLCollection:
    def __init__(self, db: Optional[Session] = None):
        self._explicit_db = db

    def _run(self, fn):
        if self._explicit_db is not None:
            return fn(self._explicit_db)
        session, owned = get_active_session()
        try:
            return fn(session)
        finally:
            if owned:
                session.close()


class _RawEventsCollection(_BaseSQLCollection):
    def find(self, flt: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        flt = flt or {}

        def _q(session: Session) -> List[Dict[str, Any]]:
            q = session.query(RawEventORM)
            # Push simple top-level equality filters down to SQL
            for col_name in ("tenant_id", "sync_run_id", "connector_account_id", "processing_status", "event_id", "event_type", "external_id", "payload_hash"):
                if col_name in flt and not isinstance(flt[col_name], dict):
                    q = q.filter(getattr(RawEventORM, col_name) == flt[col_name])
            rows = [raw_event_to_dict(r) for r in q.all()]
            return [d for d in rows if _matches_filter(d, flt)]

        return self._run(_q)

    def find_one(self, flt: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        results = self.find(flt)
        return results[0] if results else None

    def insert_one(self, doc: Dict[str, Any]):
        def _op(session: Session):
            row = build_raw_event_orm(doc)
            session.add(row)
            session.commit()

        self._run(_op)

    def update_one(self, flt: Dict[str, Any], update: Dict[str, Any], upsert: bool = False):
        updates = update.get("$set", update)

        def _op(session: Session):
            q = session.query(RawEventORM)
            for col_name in ("event_id", "tenant_id"):
                if col_name in flt and not isinstance(flt[col_name], dict):
                    q = q.filter(getattr(RawEventORM, col_name) == flt[col_name])
            target = q.first()
            if not target and upsert and "event_id" in flt:
                merged = {**flt, **updates}
                session.add(build_raw_event_orm(merged))
                session.commit()
                return
            if target:
                for k, v in updates.items():
                    if hasattr(target, k):
                        if k.endswith("_at") and isinstance(v, datetime):
                            v = _naive_utc(v)
                        setattr(target, k, v)
                session.commit()

        self._run(_op)

    def delete_many(self, flt: Optional[Dict[str, Any]] = None):
        flt = flt or {}

        def _op(session: Session):
            if not flt:
                session.query(RawEventORM).delete()
                session.commit()
                return
            matching_ids = [d["event_id"] for d in self.find(flt)]
            if matching_ids:
                session.query(RawEventORM).filter(RawEventORM.event_id.in_(matching_ids)).delete(synchronize_session=False)
                session.commit()

        self._run(_op)


class _ChangeStatesCollection(_BaseSQLCollection):
    def find_one(self, flt: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        def _q(session: Session) -> Optional[Dict[str, Any]]:
            q = session.query(ChangeStateORM)
            if "change_id" in flt:
                q = q.filter(ChangeStateORM.change_id == flt["change_id"])
            if "tenant_id" in flt:
                q = q.filter(ChangeStateORM.tenant_id == flt["tenant_id"])
            row = q.first()
            if not row:
                return None
            return {
                "change_id": row.change_id,
                "tenant_id": row.tenant_id,
                "state": row.state,
                "updated_at": row.updated_at,
            }

        return self._run(_q)

    def update_one(self, flt: Dict[str, Any], update: Dict[str, Any], upsert: bool = False):
        updates = update.get("$set", update)

        def _op(session: Session):
            row = session.query(ChangeStateORM).filter_by(
                change_id=flt["change_id"],
                tenant_id=flt["tenant_id"],
            ).first()
            updated_at = _naive_utc(updates.get("updated_at")) or datetime.now(UTC).replace(tzinfo=None)
            if not row and upsert:
                row = ChangeStateORM(
                    change_id=flt["change_id"],
                    tenant_id=flt["tenant_id"],
                    state=updates.get("state", {}),
                    updated_at=updated_at,
                )
                session.add(row)
            elif row:
                if "state" in updates:
                    row.state = updates["state"]
                row.updated_at = updated_at
            session.commit()

        self._run(_op)

    def delete_many(self, flt: Optional[Dict[str, Any]] = None):
        flt = flt or {}

        def _op(session: Session):
            q = session.query(ChangeStateORM)
            if "change_id" in flt:
                q = q.filter(ChangeStateORM.change_id == flt["change_id"])
            if "tenant_id" in flt:
                q = q.filter(ChangeStateORM.tenant_id == flt["tenant_id"])
            q.delete()
            session.commit()

        self._run(_op)


class _SQLDatabaseProxy:
    def __init__(self, db: Optional[Session] = None):
        self.raw_events = _RawEventsCollection(db)
        self.change_states = _ChangeStatesCollection(db)


class MongoDBClient:
    """Compatibility wrapper backed by SQLAlchemy (PostgreSQL/SQLite)."""

    def __init__(self, db: Optional[Session] = None):
        self._db_session = db
        self._proxy = _SQLDatabaseProxy(db)

    def connect(self):
        return None

    def disconnect(self):
        return None

    @property
    def db(self) -> _SQLDatabaseProxy:
        return self._proxy

    @property
    def raw_events_collection(self) -> _RawEventsCollection:
        return self._proxy.raw_events
