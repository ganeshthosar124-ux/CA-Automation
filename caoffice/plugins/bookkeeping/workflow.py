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
class DocumentFailed(Exception):
    """The file is kept in the vault (status 'failed') so staff can map its columns or retry."""
    def __init__(self, document_id: int, message: str):
        super().__init__(message)
        self.document_id = document_id


class NeedsPassword(Exception):
    def __init__(self, document_id: int):
        super().__init__("This PDF is password-protected. Enter the password on the client page.")
        self.document_id = document_id


def import_statement(conn: sqlite3.Connection, vault: Vault, llm: Optional[LLM], client_id: int,
                     bank_ledger: str, filename: str, data_bytes: bytes,
                     actor: str = "staff", source: str = "upload") -> tuple[int, statements.StatementData]:
    """Stage 1: encrypt and keep the original (duplicates refused by SHA-256).
    Stage 2: read every line and run the zero-tolerance balance gate."""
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
        new={"client_id": client_id, "file": filename, "sha256": digest, "source": source, "bank": bank_ledger})
    conn.execute("UPDATE documents SET bank_ledger = ? WHERE id = ?", (bank_ledger, document_id))
    return parse_document(conn, vault, llm, document_id, actor=actor)


def parse_document(conn: sqlite3.Connection, vault: Vault, llm: Optional[LLM], document_id: int,
                   extra_password: str = "", actor: str = "staff",
                   remember_password: bool = False) -> tuple[int, statements.StatementData]:
    doc = conn.execute("SELECT * FROM documents WHERE id = ?", (document_id,)).fetchone()
    client = get_client(conn, doc["client_id"])
    bank_ledger = doc["bank_ledger"] or ""
    account_id = bank_account_for(conn, client["id"], bank_ledger)
    cmap_row = conn.execute("SELECT column_map FROM bank_accounts WHERE id = ?", (account_id,)).fetchone()
    passwords = pdf_passwords(vault, client) + ([extra_password] if extra_password else [])
    try:
        data = statements.read_statement_bytes(vault.read(doc["stored_name"]), doc["original_name"], llm, passwords,
                                               bank_ledger, json.loads(cmap_row[0]) if cmap_row[0] else None)
    except statements.StatementLocked:
        conn.execute("UPDATE documents SET status = 'needs_password' WHERE id = ?", (document_id,))
        log(conn, actor, "FILE_LOCKED", entity_type="document", entity_id=document_id)
        raise NeedsPassword(document_id)
    except Exception as exc:
        conn.execute("UPDATE documents SET status = 'failed', error = ? WHERE id = ?", (str(exc)[:500], document_id))
        log(conn, actor, "FILE_UNREADABLE", entity_type="document", entity_id=document_id, detail=str(exc)[:300])
        raise DocumentFailed(document_id, str(exc)) from exc
    if extra_password and remember_password:
        pwds = pdf_passwords(vault, client)
        if extra_password not in pwds:
            conn.execute("UPDATE clients SET pdf_passwords = ? WHERE id = ?",
                         (vault.seal(json.dumps(pwds + [extra_password])), client["id"]))
            log(conn, actor, "PDF_PASSWORD_SAVED", entity_type="client", entity_id=client["id"])
    return _save_statement(conn, client, document_id, account_id, bank_ledger, data, actor)


def _save_statement(conn, client, document_id: int, account_id: int, bank_ledger: str,
                    data: statements.StatementData, actor: str) -> tuple[int, statements.StatementData]:
    client_id = client["id"]
    start, end = data.period
    now = datetime.now().isoformat(timespec="seconds")
    gate = "passed" if data.passed else "halted"
    statement_id = conn.execute(
        """INSERT INTO statements (client_id, document_id, bank_account_id, bank_ledger, parser, period_from, period_to,
               opening_balance, closing_balance, printed_opening, printed_closing, total_debits, total_credits,
               balance_check, gate, uploaded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (client_id, document_id, account_id, bank_ledger, data.parser, start and start.isoformat(),
         end and end.isoformat(), data.opening_balance, data.closing_balance, data.printed_opening, data.printed_closing,
         round(sum(t.debit for t in data.txns), 2), round(sum(t.credit for t in data.txns), 2),
         data.balance_check, gate, now)).lastrowid
    conn.execute("UPDATE documents SET status = ? WHERE id = ?", ("parsed" if gate == "passed" else "halted", document_id))
    added = 0
    ids: list[Optional[int]] = []
    for t in data.txns:
        d = t.txn_date.isoformat()
        key = idem_key(client_id, account_id, d, t.debit, t.credit, t.reference, t.balance)
        cur = conn.execute(
            """INSERT OR IGNORE INTO transactions (statement_id, client_id, fy_id, bank_account_id, txn_date, value_date,
                   narration, reference, debit, credit, balance, source_page, source_row, idem_key, status, prepared_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (statement_id, client_id, financial_year_for(conn, client_id, t.txn_date), account_id, d,
             t.value_date and t.value_date.isoformat(), t.narration, t.reference, t.debit, t.credit, t.balance,
             t.source_page, t.source_row, key, "needs_review" if gate == "passed" else "halted", actor))
        added += cur.rowcount
        ids.append(cur.lastrowid if cur.rowcount else None)
    for issue in data.issues:
        conn.execute("INSERT INTO statement_issues (statement_id, source_page, source_row, problem) VALUES (?, ?, ?, ?)",
                     (statement_id, issue.source_page, issue.source_row, issue.problem))
    log(conn, actor, "STATEMENT_READ", entity_type="statement", entity_id=statement_id, detail=
        {"client_id": client_id, "document_id": document_id, "parser": data.parser, "rows": len(data.txns),
         "new": added, "gate": gate, "issues": len(data.issues)})
    return statement_id, data


def statement_rows(conn: sqlite3.Connection, statement_id: int) -> list[statements.Txn]:
    out = []
    for r in conn.execute("SELECT * FROM transactions WHERE statement_id = ? ORDER BY id", (statement_id,)):
        out.append(statements.Txn(date.fromisoformat(r["txn_date"]), r["narration"], r["debit"], r["credit"],
                                  r["balance"], r["reference"] or "", None, r["source_page"], r["source_row"]))
    return out


def fix_row(conn: sqlite3.Connection, txn_id: int, debit: float, credit: float, balance: float,
            actor: str, reason: str) -> None:
    """Staff correct a misread line of a HALTED statement (from the paper/PDF), with a reason."""
    if not reason.strip():
        raise ValueError("Give a reason for the correction.")
    r = conn.execute("SELECT * FROM transactions WHERE id = ?", (txn_id,)).fetchone()
    if r is None or r["status"] != "halted":
        raise ValueError("Only lines of a halted statement can be corrected here.")
    old = {"debit": r["debit"], "credit": r["credit"], "balance": r["balance"]}
    key = idem_key(r["client_id"], r["bank_account_id"], r["txn_date"], debit, credit, r["reference"], balance)
    conn.execute("UPDATE transactions SET debit = ?, credit = ?, balance = ?, idem_key = ? WHERE id = ?",
                 (round(debit, 2), round(credit, 2), round(balance, 2), key, txn_id))
    log(conn, actor, "ROW_FIX", entity_type="transaction", entity_id=txn_id, old=old,
        new={"debit": debit, "credit": credit, "balance": balance}, reason=reason)


def recheck_statement(conn: sqlite3.Connection, statement_id: int, actor: str) -> list:
    """Run the balance gate again on the (corrected) lines. Releases the statement if it now passes."""
    from caoffice.parsers.verify import verify

    from caoffice.parsers.verify import paise

    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    rows = statement_rows(conn, statement_id)
    opening, closing = st["printed_opening"], st["printed_closing"]
    if rows and all(r.balance is not None for r in rows):
        if opening is None:
            opening = (paise(rows[0].balance) + paise(rows[0].debit) - paise(rows[0].credit)) / 100
        if closing is None:
            closing = rows[-1].balance
    conn.execute("UPDATE statements SET opening_balance = ?, closing_balance = ?, total_debits = ?, total_credits = ? "
                 "WHERE id = ?", (opening, closing, round(sum(r.debit for r in rows), 2),
                                  round(sum(r.credit for r in rows), 2), statement_id))
    issues = verify(rows, opening, closing)
    conn.execute("UPDATE statement_issues SET resolved_by = ?, resolved_at = ? WHERE statement_id = ? AND resolved_at IS NULL",
                 (actor, datetime.now().isoformat(timespec="seconds"), statement_id))
    for i in issues:
        conn.execute("INSERT INTO statement_issues (statement_id, source_page, source_row, problem) VALUES (?, ?, ?, ?)",
                     (statement_id, i.source_page, i.source_row, i.problem))
    if not issues:
        _release(conn, statement_id, "ok (after correction)")
    log(conn, actor, "STATEMENT_RECHECK", entity_type="statement", entity_id=statement_id,
        new={"issues": len(issues)})
    return issues


def accept_statement(conn: sqlite3.Connection, statement_id: int, user, reason: str) -> None:
    """Partner/manager override, e.g. a statement with no running balance column. Reason is mandatory."""
    actor = _require(user, "approve")
    if len(reason.strip()) < 10:
        raise ValueError("Write a proper reason (at least 10 characters).")
    _release(conn, statement_id, "accepted by " + actor)
    log(conn, actor, "STATEMENT_ACCEPT", entity_type="statement", entity_id=statement_id, reason=reason)


def _release(conn, statement_id: int, check: str) -> None:
    conn.execute("UPDATE statements SET gate = 'passed', balance_check = ? WHERE id = ?", (check, statement_id))
    conn.execute("UPDATE transactions SET status = 'needs_review' WHERE statement_id = ? AND status = 'halted'",
                 (statement_id,))
    conn.execute("UPDATE documents SET status = 'parsed' WHERE id = (SELECT document_id FROM statements WHERE id = ?)",
                 (statement_id,))


def save_column_map(conn: sqlite3.Connection, client_id: int, bank_ledger: str, cmap: dict, actor: str) -> None:
    statements.ColumnMap(**cmap)          # validates
    account_id = bank_account_for(conn, client_id, bank_ledger)
    old = conn.execute("SELECT column_map FROM bank_accounts WHERE id = ?", (account_id,)).fetchone()[0]
    conn.execute("UPDATE bank_accounts SET column_map = ? WHERE id = ?", (json.dumps(cmap), account_id))
    log(conn, actor, "COLUMN_MAP_SAVE", entity_type="bank_account", entity_id=account_id, old=old, new=cmap)


def classify_statement(conn: sqlite3.Connection, llm: Optional[LLM], statement_id: int,
                       actor: str = "agent") -> dict[str, int]:
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    if st["gate"] != "passed":
        return {"rule": 0, "ai": 0, "suspense": 0}      # halted lines never reach the AI
    ledgers = cached_ledgers(conn, st["client_id"])
    if not ledgers:
        raise RuntimeError("No ledgers for this client yet. Sync ledgers from Tally first.")
    rows = conn.execute(
        "SELECT * FROM transactions WHERE statement_id = ? AND status = 'needs_review' "
        "AND (source IS NULL OR source = 'suspense')",
        (statement_id,)).fetchall()
    lines = [{"id": r["id"], "date": r["txn_date"], "narration": r["narration"],
              "debit": r["debit"], "credit": r["credit"]} for r in rows]
    client = get_client(conn, st["client_id"])
    proposals = classify.propose(conn, llm, st["client_id"], st["bank_ledger"], ledgers, lines, client["entity_type"])
    counts = {"rule": 0, "ai": 0, "suspense": 0}
    for txn_id, p in proposals.items():
        conn.execute(
            """UPDATE transactions SET ledger = ?, voucher_type = ?, confidence = ?, reason = ?,
                   source = ?, in_suspense = ?, needs_client_query = ?, draft_question = ? WHERE id = ?""",
            (p.ledger, p.voucher_type, p.confidence, p.reason, p.source, int(p.in_suspense),
             int(p.needs_client_query), p.draft_question or None, txn_id),
        )
        counts[p.source] += 1
    log(conn, actor, "classify", {"statement_id": statement_id, **counts})
    from caoffice.audit_rules.engine import run_for_statement
    run_for_statement(conn, statement_id, actor)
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
    """Group open Suspense lines into questions, then the locked Excel sheet + message for the client."""
    client = get_client(conn, client_id)
    suspense.build_queries(conn, client_id)
    queries = suspense.queries_with_items(conn, client_id)
    if not queries:
        return b"", "", 0
    sheet = suspense.question_sheet(queries, client["name"])
    message = suspense.question_message(queries, client["name"])
    now = datetime.now().isoformat(timespec="seconds")
    for g in queries:
        conn.execute("UPDATE client_queries SET status = 'sent', sent_at = COALESCE(sent_at, ?) WHERE id = ?",
                     (now, g["q"]["id"]))
        conn.executemany("UPDATE transactions SET status = 'query_sent' WHERE id = ? AND status = 'posted'",
                         [(i["id"],) for i in g["items"]])
    log(conn, actor, "EXPORT", entity_type="client_queries", entity_id=client_id,
        new={"questions": len(queries), "lines": sum(len(g["items"]) for g in queries)})
    return sheet, message, len(queries)


def record_answers(conn: sqlite3.Connection, llm: LLM, client_id: int,
                   sheet_bytes: bytes | None = None, free_text: str = "",
                   actor: str = "staff") -> suspense.Resolutions:
    """Read the client's reply; every answer applies to all lines of its question."""
    client = get_client(conn, client_id)
    queries = suspense.queries_with_items(conn, client_id, ("sent",))
    if not queries:
        return suspense.Resolutions(items=[])
    sheet_answers = suspense.read_answer_sheet(sheet_bytes) if sheet_bytes else None
    res = suspense.resolve_answers(llm, queries, cached_ledgers(conn, client_id), client["entity_type"],
                                   sheet_answers, free_text)
    by_id = {g["q"]["id"]: g for g in queries}
    now = datetime.now().isoformat(timespec="seconds")
    for item in res.items:
        g = by_id.get(item.ref)
        if g is None:
            continue
        proposed = item.ledger or (f"NEW: {item.new_ledger_name} [{item.new_ledger_group}]" if item.new_ledger_name else None)
        conn.execute("UPDATE client_queries SET status = 'answered', answer = ?, answered_at = ? WHERE id = ?",
                     (item.client_said, now, item.ref))
        for t in g["items"]:
            conn.execute(
                "UPDATE transactions SET status = 'answered', client_answer = ?, resolved_ledger = ?, reason = ? "
                "WHERE id = ? AND status IN ('posted', 'query_sent')",
                (item.client_said, proposed, item.note, t["id"]))
    log(conn, actor, "CLIENT_REPLY", entity_type="client", entity_id=client_id,
        new={"answered": [i.ref for i in res.items], "unanswered": res.unanswered_refs})
    return res


def clear_suspense(conn: sqlite3.Connection, tally: TallyClient, client_id: int, txn_ids: list[int],
                   user, remember_ids: Optional[set[int]] = None) -> ImportResult:
    """Post the clearing journals for answered items that a partner/manager approved.
    remember_ids: lines whose counterparty -> ledger should be remembered for future months
    (None = remember all)."""
    actor = _require(user, "post")
    client = get_client(conn, client_id)
    ledgers = {l.name: l for l in cached_ledgers(conn, client_id)}
    total = ImportResult(0, 0, 0, [])
    for txn_id in txn_ids:
        r = conn.execute("SELECT * FROM transactions WHERE id = ? AND client_id = ? AND status = 'answered'",
                         (txn_id, client_id)).fetchone()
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
            log(conn, actor, "LEDGER_CREATE", entity_type="ledger", entity_id=name, new={"group": group})
            ledgers[name] = Ledger(name, group)
            target = name
        if target not in ledgers:
            total.errors += 1
            total.messages.append(f"Line {txn_id}: ledger '{target}' not found")
            continue
        result = tally.import_vouchers(client["tally_company"], [suspense.clearing_journal(r, target)])
        if result.ok:
            conn.execute("UPDATE transactions SET status = 'cleared', resolved_ledger = ? WHERE id = ?", (target, txn_id))
            remember = remember_ids is None or txn_id in remember_ids
            if remember:
                classify.learn_from_staff(conn, client_id, r["narration"], r["debit"] > 0, target,
                                          source="client_reply", actor=actor)
            log(conn, actor, "SUSPENSE_CLEAR", entity_type="transaction", entity_id=txn_id,
                old=settings.suspense_ledger, new=target, detail={"remember_rule": remember})
            total.created += 1
        else:
            total.errors += 1
            total.messages.append(f"Line {txn_id}: {'; '.join(result.messages)}")
    for (qid,) in conn.execute("SELECT DISTINCT q.id FROM client_queries q JOIN client_query_items i ON i.query_id = q.id "
                               "WHERE q.client_id = ? AND q.status = 'answered'", (client_id,)).fetchall():
        left = conn.execute("SELECT COUNT(*) FROM client_query_items i JOIN transactions t ON t.id = i.transaction_id "
                            "WHERE i.query_id = ? AND t.status != 'cleared'", (qid,)).fetchone()[0]
        if not left:
            conn.execute("UPDATE client_queries SET status = 'closed' WHERE id = ?", (qid,))
    return total


def set_resolved_ledger(conn: sqlite3.Connection, txn_id: int, ledger: str, actor: str = "staff") -> None:
    txn = conn.execute("SELECT client_id FROM transactions WHERE id = ?", (txn_id,)).fetchone()
    names = {l.name for l in cached_ledgers(conn, txn["client_id"])} if txn else set()
    if ledger not in names and not ledger.startswith("NEW: "):
        raise ValueError(f"'{ledger}' is not a ledger in Tally for this client.")
    conn.execute("UPDATE transactions SET resolved_ledger = ? WHERE id = ? AND status = 'answered'", (ledger, txn_id))
    log(conn, actor, "set_resolved_ledger", {"txn_id": txn_id, "ledger": ledger})
