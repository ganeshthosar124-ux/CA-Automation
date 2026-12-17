"""The database: one SQLCipher file (AES-256 encrypted SQLite) on the server PC.

The database key is derived from the master key (security/vault.py), so a copied
caoffice.db file cannot be opened anywhere else. WAL mode lets 6 staff work at once.

Tables cover all 6 stages of Module 1 and give later modules (GST, TDS, ITR, ROC)
the shared masters they need: clients, financial years, bank accounts, documents.
Each plugin adds its own tables through BaseCompliancePlugin.schema().
"""
from __future__ import annotations

import sqlite3 as _std_sqlite
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

import sqlcipher3 as sqlite3   # same API as Python's sqlite3, with encryption

from .config import settings

SCHEMA_VERSION = 2
_KEY_HEX: str = ""

ROLES = ("partner", "manager", "staff", "viewer")

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- ================================================================ people & access (stage 6)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('partner', 'manager', 'staff', 'viewer')),
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    all_clients INTEGER NOT NULL DEFAULT 0,      -- 1 = sees every client (partners always do)
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_clients (         -- which staff may see which client
    user_id INTEGER NOT NULL REFERENCES users(id),
    client_id INTEGER NOT NULL REFERENCES clients(id),
    PRIMARY KEY (user_id, client_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    csrf TEXT NOT NULL,
    ip TEXT,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
-- Append-only, keyed hash chain. Triggers below refuse UPDATE and DELETE.
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    user_id INTEGER,
    actor TEXT NOT NULL,                  -- username, or 'system' / 'scheduler' / 'watcher'
    action TEXT NOT NULL,                 -- LOGIN, FILE_UPLOAD, LEDGER_EDIT, FLAG_DISMISS, APPROVE, TALLY_POST, EXPORT, ...
    entity_type TEXT, entity_id TEXT,
    old_value TEXT, new_value TEXT,
    reason TEXT,
    detail TEXT,
    ip TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'The activity log cannot be changed.'); END;
CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'The activity log cannot be deleted.'); END;

-- ================================================================ masters (shared by all modules)
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,            -- C001, C002 ... (also the Vault_Inbox folder name)
    name TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL DEFAULT 'proprietorship'
        CHECK (entity_type IN ('individual','proprietorship','partnership','llp','pvt_ltd','public_ltd',
                               'huf','trust','aop','other')),
    tally_company TEXT NOT NULL,
    pan TEXT, gstin TEXT, tan TEXT, cin TEXT,
    whatsapp TEXT, email TEXT,
    pdf_passwords TEXT DEFAULT '',        -- encrypted with the master key
    source_folder TEXT,                   -- read-only folder (e.g. Dropbox) watched for this client's statements
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS financial_years (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    label TEXT NOT NULL,                  -- '2025-26'
    start_date TEXT NOT NULL, end_date TEXT NOT NULL,
    tally_company TEXT,                   -- when the client keeps a separate Tally company per year
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','locked')),
    UNIQUE (client_id, label)
);
CREATE TABLE IF NOT EXISTS bank_accounts (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    tally_ledger TEXT NOT NULL,           -- bank ledger name in Tally
    bank_code TEXT,                       -- HDFC, ICICI, SBI, AXIS, KOTAK, YES, INDUSIND, PNB, BOB, OTHER
    account_last4 TEXT,
    column_map TEXT,                      -- JSON column positions saved by staff (generic fallback)
    active INTEGER NOT NULL DEFAULT 1,
    UNIQUE (client_id, tally_ledger)
);
CREATE TABLE IF NOT EXISTS ledgers (      -- copy of the client's Tally ledger masters
    client_id INTEGER NOT NULL REFERENCES clients(id),
    name TEXT NOT NULL,
    parent TEXT NOT NULL,
    gstin TEXT,
    opening_balance REAL,
    synced_at TEXT,
    PRIMARY KEY (client_id, name)
);

-- ================================================================ stage 1: documents
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY,
    client_id INTEGER REFERENCES clients(id),
    fy_id INTEGER REFERENCES financial_years(id),
    kind TEXT NOT NULL,                   -- bank_statement, query_reply, bill, ...
    bank_ledger TEXT,                     -- for bank statements: which Tally bank ledger
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL UNIQUE,     -- encrypted file in the vault (never changed or deleted)
    sha256 TEXT NOT NULL,                 -- of the original bytes: blocks duplicates
    size INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'upload',-- upload / inbox
    status TEXT NOT NULL DEFAULT 'received'
        CHECK (status IN ('received','needs_password','parsed','halted','failed')),
    error TEXT,
    ingested_by TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    UNIQUE (client_id, sha256)
);

CREATE TABLE IF NOT EXISTS source_files (           -- files already taken from read-only folders (Dropbox)
    path TEXT NOT NULL, mtime REAL NOT NULL, size INTEGER NOT NULL,
    document_id INTEGER REFERENCES documents(id), seen_at TEXT NOT NULL,
    PRIMARY KEY (path, mtime, size)
);

-- ================================================================ stage 2: statements
CREATE TABLE IF NOT EXISTS statements (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    document_id INTEGER REFERENCES documents(id),
    bank_account_id INTEGER REFERENCES bank_accounts(id),
    bank_ledger TEXT NOT NULL,
    parser TEXT,                          -- which bank parser read it
    period_from TEXT, period_to TEXT,
    opening_balance REAL, closing_balance REAL,
    printed_opening REAL, printed_closing REAL,   -- as printed by the bank (null if the bank prints none)
    total_debits REAL, total_credits REAL,
    balance_check TEXT,                   -- 'ok' or what failed
    gate TEXT NOT NULL DEFAULT 'passed' CHECK (gate IN ('passed','halted')),
    uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS statement_issues (     -- exact page/row that broke the balance gate
    id INTEGER PRIMARY KEY,
    statement_id INTEGER NOT NULL REFERENCES statements(id),
    source_page INTEGER, source_row INTEGER,
    problem TEXT NOT NULL,
    resolved_by TEXT, resolved_at TEXT
);

-- ================================================================ stages 3-5: transactions
CREATE TABLE IF NOT EXISTS approval_batches (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    fy_id INTEGER REFERENCES financial_years(id),
    bank_account_id INTEGER REFERENCES bank_accounts(id),
    statement_id INTEGER REFERENCES statements(id),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft','ready_for_review','approved','posting','posted','failed')),
    created_by TEXT NOT NULL, created_at TEXT NOT NULL,
    submitted_by TEXT, submitted_at TEXT,
    approved_by TEXT, approved_at TEXT,
    posted_at TEXT,
    tie_out TEXT                          -- result of the Tally vs statement closing balance check
);
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY,
    statement_id INTEGER NOT NULL REFERENCES statements(id),
    client_id INTEGER NOT NULL REFERENCES clients(id),
    fy_id INTEGER REFERENCES financial_years(id),
    bank_account_id INTEGER REFERENCES bank_accounts(id),
    batch_id INTEGER REFERENCES approval_batches(id),
    txn_date TEXT NOT NULL,
    value_date TEXT,
    narration TEXT NOT NULL,
    reference TEXT,
    debit REAL NOT NULL DEFAULT 0,
    credit REAL NOT NULL DEFAULT 0,
    balance REAL,
    source_page INTEGER, source_row INTEGER,
    idem_key TEXT UNIQUE,                 -- SHA256(client + bank account + date + amount + ref): never post twice
    ledger TEXT,
    voucher_type TEXT,
    confidence REAL,
    reason TEXT,
    source TEXT,                          -- rule / ai / staff / suspense
    needs_client_query INTEGER NOT NULL DEFAULT 0,
    draft_question TEXT,
    status TEXT NOT NULL DEFAULT 'needs_review',
        -- halted (statement failed the balance gate) -> needs_review -> approved -> posted (locked);
        -- suspense: posted -> query_sent -> answered -> cleared
    in_suspense INTEGER NOT NULL DEFAULT 0,
    prepared_by TEXT, approved_by TEXT,
    client_answer TEXT,
    resolved_ledger TEXT,
    tally_result TEXT,
    tally_master_id TEXT, tally_voucher_no TEXT, posted_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_txn_client_status ON transactions (client_id, status);
CREATE INDEX IF NOT EXISTS ix_txn_batch ON transactions (batch_id);
CREATE TABLE IF NOT EXISTS audit_flags (          -- statutory red flags, non-blocking
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL REFERENCES transactions(id),
    code TEXT NOT NULL,                   -- FLAG_CASH_40A3, FLAG_269SS_269T, FLAG_269ST, FLAG_TDS_CHECK, ...
    detail TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','dismissed','resolved')),
    closed_by TEXT, closed_at TEXT, reason TEXT,
    UNIQUE (transaction_id, code)
);
CREATE TABLE IF NOT EXISTS rules (                -- the client's counterparty memory (tier 1)
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    pattern TEXT NOT NULL,
    key_type TEXT NOT NULL DEFAULT 'narration',   -- upi / account / party / narration
    direction TEXT NOT NULL,
    ledger TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,                 -- history / staff / client_reply
    created_by TEXT,
    UNIQUE (client_id, pattern, direction, ledger)
);

-- ================================================================ stage 4: client queries
CREATE TABLE IF NOT EXISTS client_queries (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    group_key TEXT NOT NULL,              -- same counterparty -> one question
    question TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','sent','answered','closed')),
    answer TEXT,
    answer_document_id INTEGER REFERENCES documents(id),
    remember_rule INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL, sent_at TEXT, answered_at TEXT
);
CREATE TABLE IF NOT EXISTS client_query_items (
    query_id INTEGER NOT NULL REFERENCES client_queries(id),
    transaction_id INTEGER NOT NULL REFERENCES transactions(id),
    PRIMARY KEY (query_id, transaction_id)
);

-- ================================================================ plugins & jobs
CREATE TABLE IF NOT EXISTS statement_formats (    -- learned bank export layouts, reused for every client
    id INTEGER PRIMARY KEY,
    signature TEXT NOT NULL UNIQUE,       -- normalised header row
    name TEXT NOT NULL,                   -- e.g. 'Saraswat Co-op Bank (Excel)'
    column_map TEXT NOT NULL,             -- JSON ColumnMap without header_row
    created_by TEXT, created_at TEXT, uses INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS plugins_installed (
    code TEXT PRIMARY KEY, version TEXT NOT NULL, installed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_runs (             -- scheduler results (nightly backup etc.) for the dashboard
    id INTEGER PRIMARY KEY,
    job TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT,
    ok INTEGER, message TEXT
);
"""


# Columns added after a table was first created: (table, column, declaration). Added on start.
ADDED_COLUMNS: list[tuple[str, str, str]] = [
    ("clients", "source_folder", "TEXT"),
    ("bank_accounts", "column_map", "TEXT"),
    ("documents", "bank_ledger", "TEXT"),
    ("statements", "printed_opening", "REAL"),
    ("statements", "printed_closing", "REAL"),
    ("statements", "tally_closing", "REAL"),
    ("statements", "tieout_diff", "REAL"),
    ("statements", "tieout_at", "TEXT"),
    ("transactions", "clear_master_id", "TEXT"),
    # audit fixes (Dec 2026)
    ("transactions", "paired_with", "INTEGER"),        # other bank's side of an own-account transfer
    ("statements", "opening_source", "TEXT"),           # printed / previous statement / staff-confirmed
    ("statements", "duplicates_skipped", "INTEGER"),
    ("audit_flags", "level", "TEXT"),                  # alert / potential (a person confirms an issue)
    ("clients", "receipts_ledger", "TEXT"),            # small customer UPI receipts -> this sales ledger
    ("clients", "receipts_max", "REAL"),               # ... up to this amount per receipt
    ("clients", "payments_ledger", "TEXT"),            # small UPI payments -> this ledger (partner's policy)
    ("clients", "payments_max", "REAL"),
    # second audit fixes (Dec 2026)
    ("statements", "superseded_by", "INTEGER"),        # a corrected statement for the same period replaced it
    ("transactions", "ledger_set_by", "TEXT"),         # who last set the ledger by hand (approver must differ)
    ("statements", "accept_requested_by", "TEXT"),     # first approver of 'Accept anyway' (a second one releases)
    ("statements", "accept_reason", "TEXT"),
]


class DatabaseKeyMissing(RuntimeError):
    pass


def set_key(key: bytes) -> None:
    """Called once at start with vault.subkey('database')."""
    global _KEY_HEX
    _KEY_HEX = key.hex()


def _is_plain_sqlite(path: Path) -> bool:
    if not path.exists() or path.stat().st_size < 16:
        return False
    with open(path, "rb") as f:
        return f.read(16) == b"SQLite format 3\x00"


def _migrate_plain(path: Path) -> None:
    """Version 1 used an unencrypted file. Move it aside; carry over logins (the only data it could hold
    on a fresh install). The old file is kept, renamed, until a partner deletes it."""
    old = path.with_name(f"caoffice-unencrypted-{datetime.now():%Y%m%d%H%M%S}.db")
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        if p.exists():
            p.rename(Path(str(old) + suffix))
    src = _std_sqlite.connect(old)
    src.row_factory = _std_sqlite.Row
    try:
        users = src.execute("SELECT * FROM users").fetchall()
    except _std_sqlite.Error:
        users = []
    src.close()
    if users:
        conn = connect(path)
        for u in users:
            conn.execute("INSERT OR IGNORE INTO users (username, full_name, role, password_hash, active, "
                         "must_change_password, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (u["username"], u["full_name"], u["role"], u["password_hash"], u["active"],
                          u["must_change_password"], u["created_at"]))
        conn.commit()
        conn.close()


def connect(path: Path | None = None) -> sqlite3.Connection:
    if not _KEY_HEX:
        raise DatabaseKeyMissing("Database key not set (start the app through caoffice so the vault opens first).")
    path = Path(path or settings.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if _is_plain_sqlite(path):
        _migrate_plain(path)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.execute(f"PRAGMA key = \"x'{_KEY_HEX}'\"")
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise RuntimeError("Cannot open the database: wrong master key, or the file is damaged.") from exc
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.executescript(SCHEMA)
    for table, column, decl in ADDED_COLUMNS:
        if column not in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
    # Audit fix A2: a line of a statement on hold has no line key until the statement is released, so a
    # corrected re-upload of the same period is never refused as 'already imported'.
    conn.execute("UPDATE transactions SET idem_key = NULL WHERE status = 'halted' AND idem_key IS NOT NULL")
    if conn.execute("SELECT value FROM schema_info WHERE key = 'version'").fetchone() is None:
        conn.execute("INSERT INTO schema_info (key, value) VALUES ('version', ?)", (str(SCHEMA_VERSION),))
    conn.commit()           # never hold a write lock just for opening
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


def next_client_code(conn) -> str:
    row = conn.execute("SELECT code FROM clients WHERE code LIKE 'C%' ORDER BY CAST(substr(code, 2) AS INTEGER) DESC "
                       "LIMIT 1").fetchone()
    n = int(row[0][1:]) + 1 if row and row[0][1:].isdigit() else 1
    return f"C{n:03d}"
