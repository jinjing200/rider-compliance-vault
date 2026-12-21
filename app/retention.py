"""Retention cleanup and consent withdrawal with an injectable clock.

- Clock.now() is the only time source. FixedClock lets tests fast-forward time.
- run_cleanup(now) anonymizes (deletes PII fields of) candidates with retention_until <= now,
  writes a deletion record to deletions.jsonl and an audit row.
- withdraw_consent(candidate_id) deletes immediately with reason "consent_withdrawn".
"""
import json
import os
import threading
from datetime import datetime, timedelta, timezone

from . import pii, vault

_PII_FIELDS = ("name_token", "phone_token", "area_text", "birth_ym", "start_text",
               "experience_text", "health_cert", "source_channel", "consent_version", "consent_at")


class Clock:
    def now(self):
        return datetime.now(timezone.utc)


class FixedClock(Clock):
    def __init__(self, now):
        self._now = now if now.tzinfo else now.replace(tzinfo=timezone.utc)

    def now(self):
        return self._now

    def advance(self, **kw):
        self._now = self._now + timedelta(**kw)
        return self._now


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts):
    if isinstance(ts, datetime):
        dt = ts
    else:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class Store:
    """In-memory candidate store (demo). PII is stored only as vault tokens / masked text."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items = {}
        self._seq = 0

    def create(self, data, clock):
        """Create a candidate record from synthetic input; raw PII never stored."""
        with self._lock:
            self._seq += 1
            cid = "c%04d" % self._seq
            now = _iso(clock.now())
            rec = {
                "id": cid,
                "city_id": data["city_id"],
                "station_id": data["station_id"],
                "name_token": vault.tokenize("name", data["name"]),
                "phone_token": vault.tokenize("phone", data["phone"]),
                "birth_ym": data.get("birth_ym"),
                "area_text": vault.tokenize("address", data["area"]),
                "area_masked": pii.mask(data["area"], "address"),
                "job_type": data.get("job_type", "fulltime"),
                "has_ebike": bool(data.get("has_ebike", False)),
                "start_text": data.get("start_text", "尽快"),
                "experience_text": data.get("experience_text", ""),
                "health_cert": data.get("health_cert", "unknown"),
                "source_channel": data.get("source_channel", "demo"),
                "status": "active",
                "consent_version": data.get("consent_version", "v1"),
                "consent_at": _iso(clock.now()),
                "retention_until": _iso(_parse(data["retention_until"])),
                "created_at": now,
                "updated_at": now,
            }
            self._items[cid] = rec
            return dict(rec)

    def get(self, cid):
        rec = self._items.get(cid)
        return dict(rec) if rec else None

    def list(self):
        return [dict(r) for r in self._items.values()]

    def _replace(self, rec):
        self._items[rec["id"]] = rec


def _erase(store, rec, reason, now, audit, deletions_path):
    """Anonymize in place, write a deletion record and an audit row."""
    erased = dict(rec)
    for f in _PII_FIELDS:
        erased[f] = None
    erased["area_masked"] = None
    erased["status"] = "deleted"
    erased["deleted_at"] = _iso(now)
    erased["deletion_reason"] = reason
    erased["updated_at"] = _iso(now)
    store._replace(erased)
    record = {"candidate_id": rec["id"], "deleted_at": _iso(now), "reason": reason,
              "method": "anonymize_in_place", "city_id": rec.get("city_id"),
              "station_id": rec.get("station_id")}
    if deletions_path:
        os.makedirs(os.path.dirname(os.path.abspath(deletions_path)), exist_ok=True)
        with open(deletions_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    if audit is not None:
        audit.append(actor="system:retention", action="delete:" + reason,
                     target=rec["id"], detail="deleted_at=%s method=anonymize_in_place" % _iso(now))
    return record


def run_cleanup(now, store, audit=None, deletions_path=None):
    """Delete/anonymize every active record whose retention_until <= now."""
    now_dt = _parse(now)
    done = []
    for rec in store.list():
        if rec.get("status") == "deleted":
            continue
        if _parse(rec["retention_until"]) <= now_dt:
            done.append(_erase(store, rec, "retention_expired", now_dt, audit, deletions_path))
    return done


def withdraw_consent(candidate_id, store, clock, audit=None, deletions_path=None):
    """Consent withdrawal: delete immediately (no grace period)."""
    rec = store.get(candidate_id)
    if rec is None:
        raise KeyError(candidate_id)
    if rec.get("status") == "deleted":
        return None
    return _erase(store, rec, "consent_withdrawn", _parse(clock.now()), audit, deletions_path)
