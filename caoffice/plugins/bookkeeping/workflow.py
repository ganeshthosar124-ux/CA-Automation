"""The bookkeeping workflow, step by step. The web screen and the command line both call these.

Maker-checker: staff prepare (upload, classify, set ledgers); only a partner approves and posts.
Every step is written to the tamper-evident audit log with the name of the person who did it."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Optional

from caoffice.ai_engine import classify
from caoffice.parsers import statements
from caoffice.plugins.bookkeeping import suspense
from caoffice.ai_engine.ollama import LLM
from caoffice.security.audit_log import log
from caoffice.core.db import next_client_code
from caoffice.core.config import settings
from caoffice.security.vault import Vault
from caoffice.tally_connector.client import ImportResult, Ledger, TallyClient


class PermissionDenied(Exception):
    pass


# ---------------------------------------------------------------- clients & ledgers
def add_client(conn: sqlite3.Connection, vault: Vault, name: str, tally_company: str, whatsapp: str = "",
               email: str = "", pdf_passwords: list[str] | None = None, pan: str = "", gstin: str = "",
               actor: str = "staff", entity_type: str = "proprietorship") -> int:
    code = next_client_code(conn)
    cur = conn.execute(
        "INSERT INTO clients (code, name, entity_type, tally_company, whatsapp, email, pdf_passwords, pan, gstin, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (code, name.strip(), entity_type, tally_company.strip(), whatsapp, email,
         vault.seal(json.dumps(pdf_passwords or [])), pan.upper().strip(), gstin.upper().strip(),
         datetime.now().isoformat(timespec="seconds")),
    )
    log(conn, actor, "CLIENT_ADD", entity_type="client", entity_id=cur.lastrowid,
        new={"code": code, "name": name, "tally_company": tally_company})
    return cur.lastrowid


def financial_year_for(conn: sqlite3.Connection, client_id: int, d: date) -> int:
    """Indian financial year (April to March) row for this date, created when first needed."""
    start = date(d.year if d.month >= 4 else d.year - 1, 4, 1)
    label = f"{start.year}-{str(start.year + 1)[2:]}"
    row = conn.execute("SELECT id FROM financial_years WHERE client_id = ? AND label = ?", (client_id, label)).fetchone()
    if row:
        return row[0]
    return conn.execute("INSERT INTO financial_years (client_id, label, start_date, end_date) VALUES (?, ?, ?, ?)",
                        (client_id, label, start.isoformat(), date(start.year + 1, 3, 31).isoformat())).lastrowid


def bank_account_for(conn: sqlite3.Connection, client_id: int, tally_ledger: str) -> int:
    row = conn.execute("SELECT id FROM bank_accounts WHERE client_id = ? AND tally_ledger = ?",
                       (client_id, tally_ledger)).fetchone()
    if row:
        return row[0]
    return conn.execute("INSERT INTO bank_accounts (client_id, tally_ledger) VALUES (?, ?)",
                        (client_id, tally_ledger)).lastrowid


def idem_key(client_id: int, bank_account_id: int, txn_date: str, debit: float, credit: float,
             reference: str, balance: float | None) -> str:
    """Deterministic id for a bank line, stored in the Tally voucher so it is never posted twice.
    The running balance is included so two same-day lines with the same amount and no ref stay distinct."""
    raw = "|".join([str(client_id), str(bank_account_id), txn_date, f"{debit:.2f}", f"{credit:.2f}",
                    (reference or "").strip().upper(), "" if balance is None else f"{balance:.2f}"])
    return hashlib.sha256(raw.encode()).hexdigest()


def pdf_passwords(vault: Vault, client: sqlite3.Row) -> list[str]:
    return json.loads(vault.unseal(client["pdf_passwords"]) or "[]")


def get_client(conn: sqlite3.Connection, client_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if row is None:
        raise KeyError(f"No client {client_id}")
    return row


def sync_ledgers(conn: sqlite3.Connection, tally: TallyClient, client_id: int, actor: str = "system") -> int:
    client = get_client(conn, client_id)
    ledgers = tally.ledgers(client["tally_company"])
    conn.execute("DELETE FROM ledgers WHERE client_id = ?", (client_id,))
    conn.executemany("INSERT INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)",
                     [(client_id, l.name, l.parent) for l in ledgers])
    log(conn, actor, "sync_ledgers", {"client_id": client_id, "count": len(ledgers)})
    return len(ledgers)


def cached_ledgers(conn: sqlite3.Connection, client_id: int) -> list[Ledger]:
    return [Ledger(r["name"], r["parent"]) for r in
            conn.execute("SELECT name, parent FROM ledgers WHERE client_id = ? ORDER BY name", (client_id,))]


def learn_history(conn: sqlite3.Connection, tally: TallyClient, client_id: int, bank_ledger: str,
                  months: int = 12, actor: str = "system") -> int:
    client = get_client(conn, client_id)
    to_d = date.today()
    from_d = to_d - timedelta(days=30 * months)
    vouchers = tally.vouchers(client["tally_company"], from_d, to_d)
    n = classify.learn_from_history(conn, client_id, bank_ledger, vouchers)
    log(conn, actor, "learn_history", {"client_id": client_id, "bank": bank_ledger, "patterns": n})
    return n


# ---------------------------------------------------------------- statements
def import_statement(conn: sqlite3.Connection, vault: Vault, llm: Optional[LLM], client_id: int,
                     bank_ledger: str, filename: str, data_bytes: bytes,
                     actor: str = "staff", source: str = "upload") -> tuple[int, statements.StatementData]:
    """Encrypt and keep the original, read every line, check balances, skip lines already imported."""
    client = get_client(conn, client_id)
    stored, digest = vault.store(data_bytes, filename)
    dup = conn.execute("SELECT id FROM documents WHERE client_id = ? AND sha256 = ?", (client_id, digest)).fetchone()
    if dup:
        (settings.files_dir / stored).unlink(missing_ok=True)
        raise ValueError(f"This exact file was already received for {client['name']}.")
    now = datetime.now().isoformat(timespec="seconds")
    document_id = conn.execute(
        "INSERT INTO documents (client_id, kind, original_name, stored_name, sha256, size, source, ingested_by, "
        "ingested_at) VALUES (?, 'bank_statement', ?, ?, ?, ?, ?, ?, ?)",
        (client_id, filename, stored, digest, len(data_bytes), source, actor, now)).lastrowid
    log(conn, actor, "FILE_UPLOAD", entity_type="document", entity_id=document_id,
        new={"client_id": client_id, "file": filename, "sha256": digest, "source": source})

    data = statements.read_statement_bytes(data_bytes, filename, llm, pdf_passwords(vault, client))
    start, end = data.period
    account_id = bank_account_for(conn, client_id, bank_ledger)
    cur = conn.execute(
        """INSERT INTO statements (client_id, document_id, bank_account_id, bank_ledger, period_from, period_to,
               opening_balance, closing_balance, total_debits, total_credits, balance_check, uploaded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (client_id, document_id, account_id, bank_ledger, start and start.isoformat(), end and end.isoformat(),
         data.opening_balance, data.closing_balance,
         round(sum(t.debit for t in data.txns), 2), round(sum(t.credit for t in data.txns), 2),
         data.balance_check + ("; " + "; ".join(data.problems) if data.problems else ""), now),
    )
    statement_id = cur.lastrowid
    conn.execute("UPDATE documents SET status = 'parsed' WHERE id = ?", (document_id,))
    added = 0
    for t in data.txns:
        d = t.txn_date.isoformat()
        key = idem_key(client_id, account_id, d, t.debit, t.credit, t.reference, t.balance)
        added += conn.execute(
            """INSERT OR IGNORE INTO transactions (statement_id, client_id, fy_id, bank_account_id, txn_date, narration,
                   reference, debit, credit, balance, idem_key, prepared_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (statement_id, client_id, financial_year_for(conn, client_id, t.txn_date), account_id, d, t.narration,
             t.reference, t.debit, t.credit, t.balance, key, actor),
        ).rowcount
    log(conn, actor, "STATEMENT_READ", entity_type="statement", entity_id=statement_id, detail=
        {"client_id": client_id, "file": filename, "document_id": document_id, "rows": len(data.txns), "new": added, "check": data.balance_check})
    return statement_id, data


def classify_statement(conn: sqlite3.Connection, llm: Optional[LLM], statement_id: int,
                       actor: str = "agent") -> dict[str, int]:
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    ledgers = cached_ledgers(conn, st["client_id"])
    if not ledgers:
        raise RuntimeError("No ledgers for this client yet. Sync ledgers from Tally first.")
    rows = conn.execute(
        "SELECT * FROM transactions WHERE statement_id = ? AND status = 'needs_review' "
        "AND (source IS NULL OR source = 'suspense')",
        (statement_id,)).fetchall()
    lines = [{"id": r["id"], "date": r["txn_date"], "narration": r["narration"],
              "debit": r["debit"], "credit": r["credit"]} for r in rows]
    proposals = classify.propose(conn, llm, st["client_id"], st["bank_ledger"], ledgers, lines)
    counts = {"rule": 0, "ai": 0, "suspense": 0}
    for txn_id, p in proposals.items():
        conn.execute(
            """UPDATE transactions SET ledger = ?, voucher_type = ?, confidence = ?, reason = ?,
                   source = ?, in_suspense = ? WHERE id = ?""",
            (p.ledger, p.voucher_type, p.confidence, p.reason, p.source, int(p.in_suspense), txn_id),
        )
        counts[p.source] += 1
    log(conn, actor, "classify", {"statement_id": statement_id, **counts})
    return counts


# ---------------------------------------------------------------- review & posting
def needs_person(txn: sqlite3.Row) -> bool:
    amount = txn["debit"] or txn["credit"]
    return amount >= settings.review_above_amount or (txn["confidence"] or 0) < 0.9


def set_ledger(conn: sqlite3.Connection, txn_id: int, ledger: str, actor: str = "staff") -> None:
    txn = conn.execute("SELECT * FROM transactions WHERE id = ?", (txn_id,)).fetchone()
    if txn is None:
        raise KeyError(f"No entry {txn_id}")
    if txn["status"] != "needs_review":
        raise ValueError("This entry is already approved or posted; it can no longer be changed here.")
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (txn["statement_id"],)).fetchone()
    ledgers = {l.name: l for l in cached_ledgers(conn, txn["client_id"])}
    if ledger not in ledgers and ledger != settings.suspense_ledger:
        raise ValueError(f"'{ledger}' is not a ledger in Tally for this client.")
    in_suspense = ledger == settings.suspense_ledger
    vtype = classify.voucher_type_for(txn["debit"], ledger, ledgers)
    conn.execute(
        """UPDATE transactions SET ledger = ?, voucher_type = ?, in_suspense = ?, source = 'staff',
               confidence = 1.0, reason = 'Set by staff' WHERE id = ?""",
        (ledger, vtype, int(in_suspense), txn_id))
    if not in_suspense:
        classify.learn_from_staff(conn, txn["client_id"], txn["narration"], txn["debit"] > 0, ledger)
    log(conn, actor, "set_ledger", {"txn_id": txn_id, "ledger": ledger, "bank": st["bank_ledger"]})


def _require(user, permission: str) -> str:
    if user is None or not user.can(permission):
        raise PermissionDenied(f"Only a partner can {permission} entries.")
    return user.username


def approve(conn: sqlite3.Connection, txn_ids: list[int], user) -> int:
    actor = _require(user, "approve")
    n = 0
    for txn_id in txn_ids:
        n += conn.execute(
            "UPDATE transactions SET status = 'approved', approved_by = ? "
            "WHERE id = ? AND status = 'needs_review' AND ledger IS NOT NULL",
            (actor, txn_id)).rowcount
    log(conn, actor, "approve", {"count": n, "ids": txn_ids})
    return n


def ensure_suspense_ledger(conn: sqlite3.Connection, tally: TallyClient, client_id: int) -> None:
    names = {l.name for l in cached_ledgers(conn, client_id)}
    if settings.suspense_ledger in names:
        return
    client = get_client(conn, client_id)
    result = tally.create_ledger(client["tally_company"], settings.suspense_ledger, "Suspense A/c")
    if not result.ok:
        raise RuntimeError(f"Could not create the Suspense ledger in Tally: {result.messages}")
    conn.execute("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (?, ?, 'Suspense A/c')",
                 (client_id, settings.suspense_ledger))


def post_approved(conn: sqlite3.Connection, tally: TallyClient, client_id: int, user) -> ImportResult:
    """Send every approved line of this client to Tally, one voucher per line."""
    actor = _require(user, "post")
    client = get_client(conn, client_id)
    rows = conn.execute(
        """SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
           WHERE t.client_id = ? AND t.status = 'approved' ORDER BY t.txn_date, t.id""",
        (client_id,)).fetchall()
    if any(r["in_suspense"] for r in rows):
        ensure_suspense_ledger(conn, tally, client_id)
    total = ImportResult(0, 0, 0, [])
    for r in rows:
        voucher = classify.build_voucher(r, r["bank_ledger"], r["ledger"], r["voucher_type"])
        result = tally.import_vouchers(client["tally_company"], [voucher])
        if result.ok:
            conn.execute("UPDATE transactions SET status = 'posted', tally_result = 'created' WHERE id = ?", (r["id"],))
            total.created += result.created
        else:
            conn.execute("UPDATE transactions SET tally_result = ? WHERE id = ?",
                         ("; ".join(result.messages) or "rejected by Tally", r["id"]))
            total.errors += 1
            total.messages.append(f"Line {r['id']}: {'; '.join(result.messages) or 'rejected by Tally'}")
    log(conn, actor, "post_to_tally", {"client_id": client_id, "created": total.created, "errors": total.errors})
    return total


# ---------------------------------------------------------------- suspense loop
def suspense_pack(conn: sqlite3.Connection, client_id: int, actor: str = "staff") -> tuple[bytes, str, int]:
    """Question sheet + message text for the client. Marks the items as asked."""
    client = get_client(conn, client_id)
    items = suspense.open_items(conn, client_id)
    sheet = suspense.question_sheet(items, client["name"])
    message = suspense.question_message(items, client["name"])
    conn.executemany("UPDATE transactions SET status = 'query_sent' WHERE id = ?", [(r["id"],) for r in items])
    log(conn, actor, "suspense_query", {"client_id": client_id, "items": len(items)})
    return sheet, message, len(items)


def record_answers(conn: sqlite3.Connection, llm: LLM, client_id: int,
                   sheet_bytes: bytes | None = None, free_text: str = "",
                   actor: str = "staff") -> suspense.Resolutions:
    items = suspense.open_items(conn, client_id)
    if not items:
        return suspense.Resolutions(items=[])
    sheet_answers = suspense.read_answer_sheet(sheet_bytes) if sheet_bytes else None
    res = suspense.resolve_answers(llm, items, cached_ledgers(conn, client_id), sheet_answers, free_text)
    open_ids = {r["id"] for r in items}
    for item in res.items:
        if item.ref not in open_ids:
            continue
        proposed = item.ledger or (f"NEW: {item.new_ledger_name} [{item.new_ledger_group}]" if item.new_ledger_name else None)
        conn.execute(
            "UPDATE transactions SET status = 'answered', client_answer = ?, resolved_ledger = ?, reason = ? WHERE id = ?",
            (item.client_said, proposed, item.note, item.ref))
    log(conn, actor, "suspense_answers", {"client_id": client_id, "resolved": len(res.items),
                                             "unanswered": res.unanswered_refs})
    return res


def clear_suspense(conn: sqlite3.Connection, tally: TallyClient, client_id: int, txn_ids: list[int],
                   user) -> ImportResult:
    """Post the clearing journals for answered items that a partner approved."""
    actor = _require(user, "post")
    client = get_client(conn, client_id)
    ledgers = {l.name: l for l in cached_ledgers(conn, client_id)}
    total = ImportResult(0, 0, 0, [])
    for txn_id in txn_ids:
        r = conn.execute("SELECT * FROM transactions WHERE id = ? AND status = 'answered'", (txn_id,)).fetchone()
        if r is None:
            continue
        target = r["resolved_ledger"] or ""
        if target.startswith("NEW: "):
            name, _, group = target[5:].rpartition(" [")
            group = group.rstrip("]")
            created = tally.create_ledger(client["tally_company"], name, group)
            if not created.ok:
                total.errors += 1
                total.messages.append(f"Line {txn_id}: could not create ledger {name}: {created.messages}")
                continue
            conn.execute("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)", (client_id, name, group))
            ledgers[name] = Ledger(name, group)
            target = name
        if target not in ledgers:
            total.errors += 1
            total.messages.append(f"Line {txn_id}: ledger '{target}' not found")
            continue
        result = tally.import_vouchers(client["tally_company"], [suspense.clearing_journal(r, target)])
        if result.ok:
            conn.execute("UPDATE transactions SET status = 'cleared', resolved_ledger = ? WHERE id = ?", (target, txn_id))
            classify.learn_from_staff(conn, client_id, r["narration"], r["debit"] > 0, target)
            total.created += 1
        else:
            total.errors += 1
            total.messages.append(f"Line {txn_id}: {'; '.join(result.messages)}")
    log(conn, actor, "clear_suspense", {"client_id": client_id, "created": total.created, "errors": total.errors})
    return total


def set_resolved_ledger(conn: sqlite3.Connection, txn_id: int, ledger: str, actor: str = "staff") -> None:
    txn = conn.execute("SELECT client_id FROM transactions WHERE id = ?", (txn_id,)).fetchone()
    names = {l.name for l in cached_ledgers(conn, txn["client_id"])} if txn else set()
    if ledger not in names and not ledger.startswith("NEW: "):
        raise ValueError(f"'{ledger}' is not a ledger in Tally for this client.")
    conn.execute("UPDATE transactions SET resolved_ledger = ? WHERE id = ? AND status = 'answered'", (ledger, txn_id))
    log(conn, actor, "set_resolved_ledger", {"txn_id": txn_id, "ledger": ledger})
