import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional
from sqlalchemy.orm import Session
from app.models.database import LedgerEvent

GENESIS_HASH = "0" * 64


def _normalize_utc_iso(dt: datetime) -> str:
    """Convert any datetime (naive or aware) to a canonical UTC ISO-8601 string."""
    if dt.tzinfo is None:
        dt_utc = dt.replace(tzinfo=timezone.utc)
    else:
        dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.isoformat()


def compute_hash(prev_hash: str, event_type: str, payload_json: str, timestamp_iso: str) -> str:
    raw = f"{prev_hash}|{event_type}|{payload_json}|{timestamp_iso}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def append_ledger_event(db: Session, event_type: str, payload: dict[str, Any]) -> LedgerEvent:
    last_event = db.query(LedgerEvent).order_by(LedgerEvent.id.desc()).first()
    prev_hash = last_event.current_hash if last_event else GENESIS_HASH

    now_utc = datetime.now(timezone.utc)
    timestamp_iso = _normalize_utc_iso(now_utc)
    payload_json = json.dumps(payload, sort_keys=True)
    current_hash = compute_hash(prev_hash, event_type, payload_json, timestamp_iso)

    entry = LedgerEvent(
        event_type=event_type,
        payload_json=payload_json,
        prev_hash=prev_hash,
        current_hash=current_hash,
        created_at=now_utc.replace(tzinfo=None),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_ledger_chain(db: Session, include_mismatch_detail: bool = False) -> dict[str, Any]:
    events = db.query(LedgerEvent).order_by(LedgerEvent.id.asc()).all()
    expected_prev = GENESIS_HASH

    for ev in events:
        ts_iso = _normalize_utc_iso(ev.created_at)
        recalculated = compute_hash(
            expected_prev,
            ev.event_type,
            ev.payload_json,
            ts_iso,
        )
        prev_ok = ev.prev_hash == expected_prev
        hash_ok = ev.current_hash == recalculated

        if not (prev_ok and hash_ok):
            result: dict[str, Any] = {
                "valid": False,
                "broken_at_id": ev.id,
                "total_events": len(events),
            }
            if include_mismatch_detail:
                result["mismatch"] = {
                    "prev_hash_matches": prev_ok,
                    "current_hash_matches": hash_ok,
                    "expected_prev_hash": expected_prev,
                    "stored_prev_hash": ev.prev_hash,
                    "expected_current_hash": recalculated,
                    "stored_current_hash": ev.current_hash,
                    "normalized_timestamp": ts_iso,
                }
            return result

        expected_prev = ev.current_hash

    return {
        "valid": True,
        "broken_at_id": None,
        "total_events": len(events),
    }