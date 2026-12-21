"""Append-only, hash-chained audit log (one JSON object per line).

Row: {seq, ts, actor, action, target, detail, prev_hash, hash}
hash = sha256(prev_hash + canonical_json(row without hash)).
A sidecar "<path>.head" stores the last seq/hash so tail truncation is detectable.
"""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
_FIELDS = ("seq", "ts", "actor", "action", "target", "detail", "prev_hash")


def _canonical(row):
    return json.dumps({k: row.get(k) for k in _FIELDS}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_hash(row):
    return hashlib.sha256((row["prev_hash"] + _canonical(row)).encode("utf-8")).hexdigest()


def head_path(path):
    return str(path) + ".head"


class AuditLog:
    def __init__(self, path=None):
        self.path = str(path) if path else None
        self._lock = threading.Lock()
        self._rows = []
        if self.path and os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self._rows = [json.loads(line) for line in f if line.strip()]

    def append(self, actor, action, target="", detail=""):
        with self._lock:
            prev = self._rows[-1]["hash"] if self._rows else GENESIS
            row = {"seq": len(self._rows) + 1,
                   "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "actor": actor, "action": action, "target": target, "detail": detail,
                   "prev_hash": prev}
            row["hash"] = compute_hash(row)
            if self.path:
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
                with open(head_path(self.path), "w", encoding="utf-8") as f:
                    json.dump({"seq": row["seq"], "hash": row["hash"]}, f)
            self._rows.append(row)
            return row

    def rows(self):
        return list(self._rows)


def verify_chain_report(path):
    """Return {'ok': bool, 'tampered': [seq...], 'reasons': [{seq, reason}...]}."""
    path = str(path)
    reasons = []

    def flag(seq, reason):
        reasons.append({"seq": seq, "reason": reason})

    expected_seq, expected_prev, last_seq = 1, GENESIS, 0
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            lines = [ln for ln in f.read().split("\n") if ln.strip()]
    else:
        lines = []
    for idx, line in enumerate(lines, start=1):
        try:
            row = json.loads(line)
            seq = int(row["seq"])
            stored_hash = row["hash"]
            prev_hash = row["prev_hash"]
        except Exception:
            flag(expected_seq, "line %d is not a valid audit row" % idx)
            expected_seq += 1
            continue
        gap = seq > expected_seq
        if seq < expected_seq:
            flag(seq, "out of order / duplicated seq at line %d" % idx)
        elif gap:
            for missing in range(expected_seq, seq):
                flag(missing, "missing row (deleted)")
        if compute_hash(row) != stored_hash:
            flag(seq, "content does not match hash (edited)")
        if not gap and prev_hash != expected_prev and not any(r["seq"] == seq for r in reasons):
            flag(seq, "prev_hash mismatch (row before was altered)")
        expected_prev = stored_hash
        expected_seq = seq + 1
        last_seq = seq
    hp = head_path(path)
    if os.path.exists(hp):
        try:
            head = json.load(open(hp, encoding="utf-8"))
            if head.get("seq", 0) > last_seq:
                for missing in range(last_seq + 1, head["seq"] + 1):
                    flag(missing, "missing tail row (truncated)")
            elif head.get("seq") == last_seq and last_seq and head.get("hash") != expected_prev:
                flag(last_seq, "tail row hash differs from head record")
        except Exception:
            flag(max(last_seq, 1), "head file unreadable")
    tampered = sorted({r["seq"] for r in reasons})
    return {"ok": not tampered, "tampered": tampered, "reasons": reasons}


def verify_chain(path):
    """Return the sorted list of tampered seq numbers (empty list = chain intact)."""
    return verify_chain_report(path)["tampered"]
