"""Append-only, tamper-evident activity log (table audit_logs).

* The database refuses UPDATE and DELETE on audit_logs (triggers in core/db.py).
* Each row stores a keyed hash (HMAC-SHA256, key derived from the master key) of itself and the
  row before it. Anyone who edits the file directly, even after removing the triggers, breaks the
  chain, and verify() reports the first altered entry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime
from typing import Any

GENESIS = "0" * 64
_KEY: bytes = b""
FIELDS = ("at", "user_id", "actor", "action", "entity_type", "entity_id", "old_value", "new_value",
          "reason", "detail", "ip")


def set_key(key: bytes) -> None:
    global _KEY
    _KEY = key


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    return str(value)


def _digest(prev: str, row: dict) -> str:
    if not _KEY:
        raise RuntimeError("Audit key not set.")
    payload = json.dumps([prev] + [row.get(f) for f in FIELDS], ensure_ascii=False, default=str)
    return hmac.new(_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def log(conn, actor: str, action: str, detail: Any = None, ip: str = "", *, user_id: int | None = None,
        entity_type: str | None = None, entity_id: Any = None, old: Any = None, new: Any = None,
        reason: str | None = None) -> None:
    row = {"at": datetime.now().isoformat(timespec="seconds"), "user_id": user_id, "actor": actor,
           "action": action, "entity_type": entity_type, "entity_id": _text(entity_id),
           "old_value": _text(old), "new_value": _text(new), "reason": reason,
           "detail": _text(detail) or "", "ip": ip or ""}
    # Take the write lock BEFORE reading the last hash, so two people (or the scheduler) logging at the
    # same moment can never both chain onto the same entry. If this connection has already written in
    # this transaction it holds the lock already.
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    last = conn.execute("SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev = last[0] if last else GENESIS
    conn.execute(f"INSERT INTO audit_logs ({', '.join(FIELDS)}, prev_hash, hash) VALUES "
                 f"({', '.join('?' * len(FIELDS))}, ?, ?)",
                 [row[f] for f in FIELDS] + [prev, _digest(prev, row)])


def _anchor_mac(entry_id: int, entry_hash: str) -> str:
    return hmac.new(_KEY, f"anchor|{entry_id}|{entry_hash}".encode(), hashlib.sha256).hexdigest()


def anchor_file():
    from caoffice.core.config import settings
    return settings.data_dir / "audit_anchor.json"


def write_anchor(conn, path=None) -> None:
    """Remember the newest entry outside the database (done at every nightly backup). If entries are
    later cut off the END of the log, the chain alone could not show it; the anchor does."""
    from pathlib import Path
    last = conn.execute("SELECT id, hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    if last is None:
        return
    Path(path or anchor_file()).write_text(json.dumps({"id": last[0], "hash": last[1], "mac": _anchor_mac(last[0], last[1])}))


def verify(conn, anchor_path=None) -> tuple[bool, str]:
    from pathlib import Path
    if anchor_path and Path(anchor_path).exists():
        a = json.loads(Path(anchor_path).read_text())
        if not hmac.compare_digest(a.get("mac", ""), _anchor_mac(a["id"], a["hash"])):
            return False, "The audit log anchor file was altered."
        row = conn.execute("SELECT hash FROM audit_logs WHERE id = ?", (a["id"],)).fetchone()
        if row is None or row[0] != a["hash"]:
            return False, f"Audit log entries up to {a['id']} existed at the last backup but are now missing or changed."
    prev = GENESIS
    n = 0
    for r in conn.execute("SELECT * FROM audit_logs ORDER BY id"):
        row = {f: r[f] for f in FIELDS}
        if r["prev_hash"] != prev or r["hash"] != _digest(prev, row):
            return False, f"Audit log was altered at entry {r['id']} ({r['at']})."
        prev = r["hash"]
        n += 1
    return True, f"Audit log intact ({n} entries)."
