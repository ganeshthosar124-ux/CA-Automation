"""SQLite database (one file on the server PC). WAL mode so 6 staff can work at once."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from caoffice.core.config import settings

SCHEMA = """
-- ---------------------------------------------------------------- people & access
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('partner', 'staff', 'viewer')),
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,          -- only a hash of the cookie is stored
    user_id INTEGER NOT NULL REFERENCES users(id),
    csrf TEXT NOT NULL,
    ip TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
-- Tamper-evident log: each row carries a hash of the previous row.
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

-- ---------------------------------------------------------------- clients & files
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    tally_company TEXT NOT NULL,
    pan TEXT, gstin TEXT,
    whatsapp TEXT, email TEXT,
    pdf_passwords TEXT DEFAULT '',        -- encrypted (vault), list of passwords for locked PDFs
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS files (       -- every client document, stored encrypted
    id INTEGER PRIMARY KEY,
    client_id INTEGER REFERENCES clients(id),
    kind TEXT NOT NULL,                   -- bank_statement, answer_sheet, ...
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,                 -- of the original, to spot duplicates
    size INTEGER NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);

-- ---------------------------------------------------------------- bookkeeping
CREATE TABLE IF NOT EXISTS statements (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    file_id INTEGER REFERENCES files(id),
    bank_ledger TEXT NOT NULL,
    period_from TEXT, period_to TEXT,
    opening_balance REAL, closing_balance REAL,
    balance_check TEXT,
    uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY,
    statement_id INTEGER NOT NULL REFERENCES statements(id),
    client_id INTEGER NOT NULL REFERENCES clients(id),
    txn_date TEXT NOT NULL,
    narration TEXT NOT NULL,
    reference TEXT,
    debit REAL NOT NULL DEFAULT 0,
    credit REAL NOT NULL DEFAULT 0,
    balance REAL,
    ledger TEXT,
    voucher_type TEXT,
    confidence REAL,
    reason TEXT,
    source TEXT,                          -- rule / ai / staff / suspense
    status TEXT NOT NULL DEFAULT 'needs_review',
        -- needs_review -> approved -> posted ; suspense: posted -> query_sent -> answered -> cleared
    in_suspense INTEGER NOT NULL DEFAULT 0,
    prepared_by TEXT, approved_by TEXT,
    client_answer TEXT,
    resolved_ledger TEXT,
    tally_result TEXT
);
CREATE INDEX IF NOT EXISTS ix_txn_client_status ON transactions (client_id, status);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    pattern TEXT NOT NULL,
    direction TEXT NOT NULL,
    ledger TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    UNIQUE (client_id, pattern, direction, ledger)
);
CREATE TABLE IF NOT EXISTS ledgers (
    client_id INTEGER NOT NULL REFERENCES clients(id),
    name TEXT NOT NULL,
    parent TEXT NOT NULL,
    PRIMARY KEY (client_id, name)
);
"""


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or settings.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.executescript(SCHEMA)
    return conn


@contextmanager
def session(path: Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = connect(path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
