"""Shared helpers for storing and querying RawEventORM records in SQL."""
from datetime import datetime, UTC
from typing import Any, Dict, Optional, Tuple
from app.models.orm import RawEventORM


def _naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def extract_raw_event_indices(payload: Optional[Dict[str, Any]]) -> Tuple[Optional[str], Optional[int]]:
    """Extract commit_sha and pr_number from raw webhook/collector payloads for fast SQL indexing."""
    if not isinstance(payload, dict):
        return None, None

    pr_obj = payload.get("pull_request") if isinstance(payload.get("pull_request"), dict) else {}
    head_obj = payload.get("head") if isinstance(payload.get("head"), dict) else {}
    pr_head = pr_obj.get("head") if isinstance(pr_obj.get("head"), dict) else {}
    deploy_obj = payload.get("deployment") if isinstance(payload.get("deployment"), dict) else {}

    commit_sha = (
        pr_head.get("sha")
        or head_obj.get("sha")
        or payload.get("merge_commit_sha")
        or pr_obj.get("merge_commit_sha")
        or payload.get("head_sha")
        or deploy_obj.get("sha")
        or payload.get("sha")
    )
    if commit_sha is not None:
        commit_sha = str(commit_sha)

    raw_pr = (
        pr_obj.get("number")
        or payload.get("pull_request_number")
        or (payload.get("number") if ("pull_request" in payload or "title" in payload or "merged_at" in payload) else None)
    )
    pr_number: Optional[int] = None
    if raw_pr is not None:
        try:
            pr_number = int(raw_pr)
        except (TypeError, ValueError):
            pr_number = None

    return commit_sha, pr_number


def build_raw_event_orm(doc: Dict[str, Any]) -> RawEventORM:
    """Construct a RawEventORM instance from an event dictionary."""
    payload = doc.get("payload")
    commit_sha, pr_number = extract_raw_event_indices(payload)
    return RawEventORM(
        event_id=doc["event_id"],
        tenant_id=doc.get("tenant_id", "default-tenant"),
        connector_account_id=doc.get("connector_account_id"),
        source=doc.get("source"),
        provider=doc.get("provider"),
        event_type=doc.get("event_type"),
        entity_type=doc.get("entity_type"),
        external_id=str(doc["external_id"]) if doc.get("external_id") is not None else None,
        sync_run_id=doc.get("sync_run_id"),
        processing_status=doc.get("processing_status", "RECEIVED"),
        retry_count=doc.get("retry_count", 0) or 0,
        payload=payload,
        payload_hash=doc.get("payload_hash"),
        commit_sha=doc.get("commit_sha") or commit_sha,
        pr_number=doc.get("pr_number") if doc.get("pr_number") is not None else pr_number,
        received_at=_naive_utc(doc.get("received_at")) or datetime.now(UTC).replace(tzinfo=None),
        processing_started_at=_naive_utc(doc.get("processing_started_at")),
        normalized_at=_naive_utc(doc.get("normalized_at")),
        correlated_at=_naive_utc(doc.get("correlated_at")),
        evaluated_at=_naive_utc(doc.get("evaluated_at")),
        completed_at=_naive_utc(doc.get("completed_at")),
        failed_at=_naive_utc(doc.get("failed_at")),
        last_error=doc.get("last_error"),
    )


def raw_event_to_dict(ev: RawEventORM) -> Dict[str, Any]:
    """Convert a RawEventORM row into a dictionary matching legacy document structure."""
    return {
        "event_id": ev.event_id,
        "tenant_id": ev.tenant_id,
        "connector_account_id": ev.connector_account_id,
        "source": ev.source,
        "provider": ev.provider,
        "event_type": ev.event_type,
        "entity_type": ev.entity_type,
        "external_id": ev.external_id,
        "sync_run_id": ev.sync_run_id,
        "processing_status": ev.processing_status,
        "retry_count": ev.retry_count,
        "payload": ev.payload,
        "payload_hash": ev.payload_hash,
        "received_at": ev.received_at,
        "processing_started_at": ev.processing_started_at,
        "normalized_at": ev.normalized_at,
        "correlated_at": ev.correlated_at,
        "evaluated_at": ev.evaluated_at,
        "completed_at": ev.completed_at,
        "failed_at": ev.failed_at,
        "last_error": ev.last_error,
    }
