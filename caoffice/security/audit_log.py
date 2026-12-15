"""Tamper-evident audit log. Every row stores a keyed hash (HMAC, with a key derived from the
master key) of itself and the row before it. Editing or deleting any past row, even directly in
the database file, breaks the chain and `verify()` reports where."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime

GENESIS = "0" * 64


_KEY: bytes = b""


def set_key(key: bytes) -> None:
    """Called once at start with vault.subkey("audit")."""
    global _KEY
    _KEY = key


def _digest(prev: str, at: str, actor: str, action: str, detail: str, ip: str) -> str:
    if not _KEY:
        raise RuntimeError("Audit key not set.")
    payload = json.dumps([prev, at, actor, action, detail, ip], ensure_ascii=False)
    return hmac.new(_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def log(conn: sqlite3.Connection, actor: str, action: str, detail: dict | str | None = None,
        ip: str = "") -> None:
    if isinstance(detail, (dict, list)):
        detail = json.dumps(detail, ensure_ascii=False, default=str, sort_keys=True)
    detail = detail or ""
    row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS
    at = datetime.now().isoformat(timespec="seconds")
    conn.execute("INSERT INTO audit (at, actor, action, detail, ip, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (at, actor, action, detail, ip, prev, _digest(prev, at, actor, action, detail, ip)))


def verify(conn: sqlite3.Connection) -> tuple[bool, str]:
    prev = GENESIS
    n = 0
    for r in conn.execute("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or r["hash"] != _digest(prev, r["at"], r["actor"], r["action"], r["detail"], r["ip"] or ""):
            return False, f"Audit log was altered at entry {r['id']} ({r['at']})."
        prev = r["hash"]
        n += 1
    return True, f"Audit log intact ({n} entries)."
