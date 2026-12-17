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
from caoffice.tally_connector import preflight
from caoffice.tally_connector.client import ImportResult, Ledger, TallyClient, TallyError, Voucher, ledger_name_problem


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


def line_key(client_id: int, bank_account_id: int, txn_date: str, debit: float, credit: float,
             balance: float | None, occurrence: int) -> str:
    """Version 2 of the line id. The bank reference is left out on purpose: the same line exported as
    PDF and as Excel often carries a differently cut reference, which made the old key see it as new.
    'occurrence' numbers lines that are otherwise identical within one statement (same day, amount and
    balance; or no balance column at all), so genuine repeats are kept and never silently merged."""
    raw = "|".join(["v2", str(client_id), str(bank_account_id), txn_date, f"{debit:.2f}", f"{credit:.2f}",
                    "" if balance is None else f"{balance:.2f}", str(occurrence)])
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
        formats = [{"signature": r["signature"], "name": r["name"], "column_map": json.loads(r["column_map"])}
                   for r in conn.execute("SELECT * FROM statement_formats")]
        data = statements.read_statement_bytes(vault.read(doc["stored_name"]), doc["original_name"], llm, passwords,
                                               bank_ledger, json.loads(cmap_row[0]) if cmap_row[0] else None,
                                               formats)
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


def previous_closing(conn, account_id: int, period_from: Optional[str], statement_id: Optional[int] = None):
    """Closing balance of the latest earlier statement of the same bank account that ENDS BEFORE this one
    starts (overlapping statements are skipped: their lines are de-duplicated instead)."""
    if not period_from:
        return None
    return conn.execute(
        "SELECT id, closing_balance, period_to FROM statements WHERE bank_account_id = ? AND gate = 'passed' "
        "AND closing_balance IS NOT NULL AND period_to < ? AND id != ? ORDER BY period_to DESC, id DESC LIMIT 1",
        (account_id, period_from, statement_id or -1)).fetchone()


def _fix_first_direction(txns, anchor: float) -> bool:
    """If the first line only fits the proven opening balance with debit and credit the other way round
    (readers that infer direction from the balance cannot know it for line 1), swap it."""
    from caoffice.parsers.verify import paise
    if not txns or txns[0].balance is None:
        return False
    t = txns[0]
    a, bal, amt = paise(anchor), paise(t.balance), paise(t.debit or t.credit)
    if t.debit and a + amt == bal:
        t.debit, t.credit = 0.0, t.debit
        return True
    if t.credit and a - amt == bal:
        t.credit, t.debit = 0.0, t.credit
        return True
    return False


def opening_issues(conn, account_id: int, period_from: Optional[str], opening: Optional[float],
                   printed_opening: Optional[float], statement_id: Optional[int] = None) -> tuple[list, str]:
    """The balance gate alone cannot prove the FIRST line: with no printed opening balance the opening is
    worked back from line 1, so a missing first line or a deposit read as a withdrawal would still
    'balance'. The opening must be anchored on the bank's printed opening, the previous statement's
    closing, or a figure a person typed from the statement. Returns (issues, source)."""
    from caoffice.parsers.verify import Issue, paise, rupees
    if opening is None:
        return [], ""
    prev = previous_closing(conn, account_id, period_from, statement_id)
    issues = []
    if prev is not None and paise(prev["closing_balance"]) != paise(opening):
        issues.append(Issue(-1, None, None,
                            f"Opening balance {rupees(paise(opening))} does not match the closing balance "
                            f"{rupees(paise(prev['closing_balance']))} of the previous statement (to {prev['period_to']}). "
                            "A statement or some lines may be missing."))
        return issues, ""
    if printed_opening is not None:
        return [], "printed"
    if prev is not None:
        return [], "previous statement"
    issues.append(Issue(-1, None, None,
                        f"Opening balance {rupees(paise(opening))} is not proven (the bank did not print one and "
                        "there is no earlier statement for this account). Type the opening balance printed on "
                        "the statement, or a partner accepts it."))
    return issues, ""


def _save_statement(conn, client, document_id: int, account_id: int, bank_ledger: str,
                    data: statements.StatementData, actor: str) -> tuple[int, statements.StatementData]:
    from collections import Counter

    client_id = client["id"]
    start, end = data.period
    now = datetime.now().isoformat(timespec="seconds")
    # Anchor the opening balance (see opening_issues).
    source = ""
    if data.passed:
        prev = previous_closing(conn, account_id, start and start.isoformat())
        if data.printed_opening is None and prev is not None and data.opening_balance is not None \
                and abs(prev["closing_balance"] - data.opening_balance) >= 0.005 \
                and _fix_first_direction(data.txns, prev["closing_balance"]):
            statements.check_balances(data)
            data.balance_check += " (first line's debit/credit set from the previous statement's closing)"
        extra, source = opening_issues(conn, account_id, start and start.isoformat(), data.opening_balance,
                                       data.printed_opening)
        if extra:
            data.issues.extend(extra)
            data.problems.extend(i.problem for i in extra)
            data.balance_check = f"HALTED: {extra[0].problem}"
    gate = "passed" if data.passed else "halted"
    statement_id = conn.execute(
        """INSERT INTO statements (client_id, document_id, bank_account_id, bank_ledger, parser, period_from, period_to,
               opening_balance, closing_balance, printed_opening, printed_closing, total_debits, total_credits,
               balance_check, gate, uploaded_at, opening_source)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (client_id, document_id, account_id, bank_ledger, data.parser, start and start.isoformat(),
         end and end.isoformat(), data.opening_balance, data.closing_balance, data.printed_opening, data.printed_closing,
         round(sum(t.debit for t in data.txns), 2), round(sum(t.credit for t in data.txns), 2),
         data.balance_check, gate, now, source or None)).lastrowid
    conn.execute("UPDATE documents SET status = ? WHERE id = ?", ("parsed" if gate == "passed" else "halted", document_id))
    added = 0
    seen: Counter = Counter()
    for t in data.txns:
        d = t.txn_date.isoformat()
        ident = (d, round(t.debit, 2), round(t.credit, 2), None if t.balance is None else round(t.balance, 2))
        seen[ident] += 1
        key = line_key(client_id, account_id, d, t.debit, t.credit, t.balance, seen[ident])
        legacy = idem_key(client_id, account_id, d, t.debit, t.credit, t.reference, t.balance)
        if gate == "halted":
            # Audit fixes A2/A6: a statement on hold keeps ALL its lines (so 'Check again' sees the whole
            # statement) and gives them no key yet (so a corrected file for the same period is not refused
            # as 'already imported'). Keys are given, and repeats dropped, when it is released (_release).
            key = None
        elif conn.execute("SELECT 1 FROM transactions WHERE idem_key IN (?, ?)", (key, legacy)).fetchone():
            continue                      # already taken from an earlier (overlapping) statement
        conn.execute(
            """INSERT INTO transactions (statement_id, client_id, fy_id, bank_account_id, txn_date, value_date,
                   narration, reference, debit, credit, balance, source_page, source_row, idem_key, status, prepared_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (statement_id, client_id, financial_year_for(conn, client_id, t.txn_date), account_id, d,
             t.value_date and t.value_date.isoformat(), t.narration, t.reference, t.debit, t.credit, t.balance,
             t.source_page, t.source_row, key, "needs_review" if gate == "passed" else "halted", actor))
        added += 1
    skipped = len(data.txns) - added
    conn.execute("UPDATE statements SET duplicates_skipped = ? WHERE id = ?", (skipped, statement_id))
    for issue in data.issues:
        conn.execute("INSERT INTO statement_issues (statement_id, source_page, source_row, problem) VALUES (?, ?, ?, ?)",
                     (statement_id, issue.source_page, issue.source_row, issue.problem))
    log(conn, actor, "STATEMENT_READ", entity_type="statement", entity_id=statement_id, detail=
        {"client_id": client_id, "document_id": document_id, "parser": data.parser, "rows": len(data.txns),
         "new": added, "already_imported": skipped, "gate": gate, "issues": len(data.issues),
         "opening_source": source})
    if gate == "passed":
        _supersede_held(conn, account_id, statement_id, start and start.isoformat(), end and end.isoformat(), actor)
    return statement_id, data


def _supersede_held(conn, account_id: int, statement_id: int, period_from: Optional[str],
                    period_to: Optional[str], actor: str) -> None:
    """Audit fix A2: a statement that passed the gate and covers the whole period of a statement still on
    hold for the same bank account replaces it. The old lines can then never be released by mistake
    (including the misread line), and its good lines have already come in from the corrected file."""
    if not period_from or not period_to:
        return
    for old in conn.execute(
            "SELECT id FROM statements WHERE bank_account_id = ? AND gate = 'halted' AND superseded_by IS NULL "
            "AND id != ? AND period_from >= ? AND period_to <= ?",
            (account_id, statement_id, period_from, period_to)).fetchall():
        conn.execute("UPDATE statements SET superseded_by = ?, balance_check = ? WHERE id = ?",
                     (statement_id, f"Replaced by the corrected statement {statement_id}", old["id"]))
        conn.execute("UPDATE transactions SET status = 'superseded' WHERE statement_id = ? AND status = 'halted'",
                     (old["id"],))
        log(conn, actor, "STATEMENT_SUPERSEDED", entity_type="statement", entity_id=old["id"],
            new={"replaced_by": statement_id})


def _not_superseded(st) -> None:
    if st is not None and st["superseded_by"]:
        raise ValueError(f"This statement was replaced by the corrected statement {st['superseded_by']}; "
                         "it can no longer be changed or released.")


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
    _not_superseded(conn.execute("SELECT * FROM statements WHERE id = ?", (r["statement_id"],)).fetchone())
    old = {"debit": r["debit"], "credit": r["credit"], "balance": r["balance"]}
    # The line key is given when the statement is released (audit fixes A2/A11), not here.
    conn.execute("UPDATE transactions SET debit = ?, credit = ?, balance = ? WHERE id = ?",
                 (round(debit, 2), round(credit, 2), round(balance, 2), txn_id))
    log(conn, actor, "ROW_FIX", entity_type="transaction", entity_id=txn_id, old=old,
        new={"debit": debit, "credit": credit, "balance": balance}, reason=reason)


def recheck_statement(conn: sqlite3.Connection, statement_id: int, actor: str) -> list:
    """Run the balance gate again on the (corrected) lines. Releases the statement if it now passes."""
    from caoffice.parsers.verify import verify

    from caoffice.parsers.verify import paise

    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    _not_superseded(st)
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
    if not issues:
        extra, source = opening_issues(conn, st["bank_account_id"], st["period_from"], opening, st["printed_opening"],
                                       statement_id)
        issues += extra
        conn.execute("UPDATE statements SET opening_source = ? WHERE id = ?", (source or None, statement_id))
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


def set_opening(conn: sqlite3.Connection, statement_id: int, opening: float, actor: str, reason: str) -> list:
    """Staff type the opening balance printed on the statement. If line 1 only fits it with debit and
    credit the other way round, line 1 is corrected (logged). Then the gate runs again."""
    from caoffice.parsers.verify import paise
    if len(reason.strip()) < 5:
        raise ValueError("Say where the figure comes from (e.g. 'printed on page 1').")
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    if st is None or st["gate"] != "halted":
        raise ValueError("Only a statement on hold can be changed here.")
    _not_superseded(st)
    conn.execute("UPDATE statements SET printed_opening = ? WHERE id = ?", (round(opening, 2), statement_id))
    log(conn, actor, "OPENING_SET", entity_type="statement", entity_id=statement_id,
        old=st["printed_opening"], new=round(opening, 2), reason=reason)
    first = conn.execute("SELECT * FROM transactions WHERE statement_id = ? ORDER BY id LIMIT 1",
                         (statement_id,)).fetchone()
    if first is not None and first["balance"] is not None:
        rows = statement_rows(conn, statement_id)
        if _fix_first_direction(rows, opening):
            t = rows[0]
            conn.execute("UPDATE transactions SET debit = ?, credit = ? WHERE id = ?", (t.debit, t.credit, first["id"]))
            log(conn, actor, "ROW_FIX", entity_type="transaction", entity_id=first["id"],
                old={"debit": first["debit"], "credit": first["credit"]}, new={"debit": t.debit, "credit": t.credit},
                reason="debit/credit of line 1 set from the confirmed opening balance")
    return recheck_statement(conn, statement_id, actor)


def accept_statement(conn: sqlite3.Connection, statement_id: int, user, reason: str) -> str:
    """Partner/manager override with a mandatory reason. Returns 'released' or 'waiting_second'.
    Audit fix A4: a statement with NO running balance column can be accepted by one partner or manager
    (there is nothing more to check). When the statement HAS a balance column, the balance does not prove
    the lines, so a second, different partner or manager must also accept before any line is released."""
    actor = _require(user, "approve")
    if len(reason.strip()) < 10:
        raise ValueError("Write a proper reason (at least 10 characters).")
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (statement_id,)).fetchone()
    if st is None or st["gate"] != "halted":
        raise ValueError("Only a statement on hold can be accepted.")
    _not_superseded(st)
    has_balance = conn.execute("SELECT 1 FROM transactions WHERE statement_id = ? AND balance IS NOT NULL LIMIT 1",
                               (statement_id,)).fetchone() is not None
    if has_balance and not st["accept_requested_by"]:
        conn.execute("UPDATE statements SET accept_requested_by = ?, accept_reason = ? WHERE id = ?",
                     (actor, reason.strip(), statement_id))
        log(conn, actor, "STATEMENT_ACCEPT_REQUEST", entity_type="statement", entity_id=statement_id, reason=reason)
        return "waiting_second"
    if has_balance and st["accept_requested_by"] == actor:
        raise ValueError("You already asked to accept this statement. Another partner or manager must accept it, "
                         "because its balance check does not pass.")
    check = "accepted by " + actor + (f" and {st['accept_requested_by']}" if has_balance else "")
    _release(conn, statement_id, check)
    log(conn, actor, "STATEMENT_ACCEPT", entity_type="statement", entity_id=statement_id, reason=reason,
        new={"first_approver": st["accept_requested_by"], "balance_column": has_balance})
    return "released"


def _release(conn, statement_id: int, check: str) -> None:
    """Release a statement from hold. Each line now gets its line key; a line that an earlier or a
    corrected statement already brought in is marked 'duplicate' and never posted (audit fix A2)."""
    from collections import Counter

    conn.execute("UPDATE statements SET gate = 'passed', balance_check = ? WHERE id = ?", (check, statement_id))
    seen: Counter = Counter()
    dups = 0
    for r in conn.execute("SELECT * FROM transactions WHERE statement_id = ? ORDER BY id", (statement_id,)).fetchall():
        bal = None if r["balance"] is None else round(r["balance"], 2)
        ident = (r["txn_date"], round(r["debit"], 2), round(r["credit"], 2), bal)
        seen[ident] += 1
        if r["status"] != "halted":
            continue
        key = line_key(r["client_id"], r["bank_account_id"], r["txn_date"], r["debit"], r["credit"], r["balance"],
                       seen[ident])
        legacy = idem_key(r["client_id"], r["bank_account_id"], r["txn_date"], r["debit"], r["credit"],
                          r["reference"], r["balance"])
        if conn.execute("SELECT 1 FROM transactions WHERE idem_key IN (?, ?) AND id != ?",
                        (key, legacy, r["id"])).fetchone():
            conn.execute("UPDATE transactions SET status = 'duplicate', idem_key = NULL WHERE id = ?", (r["id"],))
            dups += 1
        else:
            conn.execute("UPDATE transactions SET status = 'needs_review', idem_key = ? WHERE id = ?", (key, r["id"]))
    conn.execute("UPDATE statements SET duplicates_skipped = ? WHERE id = ?", (dups, statement_id))
    conn.execute("UPDATE documents SET status = 'parsed' WHERE id = (SELECT document_id FROM statements WHERE id = ?)",
                 (statement_id,))


def save_column_map(conn: sqlite3.Connection, client_id: int, bank_ledger: str, cmap: dict, actor: str,
                    header_cells: Optional[list] = None, format_name: str = "") -> None:
    statements.ColumnMap(**cmap)          # validates
    if header_cells:
        sig = statements.header_signature(header_cells)
        if sig:
            layout = {k: v for k, v in cmap.items() if k != "header_row"}
            conn.execute("INSERT INTO statement_formats (signature, name, column_map, created_by, created_at) "
                         "VALUES (?, ?, ?, ?, ?) ON CONFLICT (signature) DO UPDATE SET column_map = excluded.column_map",
                         (sig, format_name or bank_ledger, json.dumps(layout), actor,
                          datetime.now().isoformat(timespec="seconds")))
            log(conn, actor, "FORMAT_LEARNED", entity_type="statement_format", entity_id=sig[:60],
                new={"name": format_name or bank_ledger, "map": layout})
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
    proposals = classify.propose(conn, llm, st["client_id"], st["bank_ledger"], ledgers, lines, client["entity_type"],
                                 client["receipts_ledger"] or "", client["receipts_max"] or 0.0,
                                 client["payments_ledger"] or "", client["payments_max"] or 0.0)
    counts = {"rule": 0, "ai": 0, "suspense": 0}
    for txn_id, p in proposals.items():
        conn.execute(
            """UPDATE transactions SET ledger = ?, voucher_type = ?, confidence = ?, reason = ?,
                   source = ?, in_suspense = ?, needs_client_query = ?, draft_question = ?,
                   ledger_set_by = NULL WHERE id = ?""",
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


POLICY_REASON = "Small UPI "      # reasons written by the small-receipts / small-payments policies


def bulk_approvable(conn: sqlite3.Connection, txn: sqlite3.Row) -> bool:
    """Audit fix A3: what 'Approve confident' may approve in one press. Only lines matched by the client's
    own past entries or a fixed bank entry, under the amount limit, at 90% or more. Never a ledger a
    person typed (that needs a second person), an AI guess, a policy line, a Suspense line, or a line
    with an open red flag (TDS, 269ST, duplicate...). Those are approved one by one."""
    if needs_person(txn) or txn["source"] != "rule" or txn["in_suspense"]:
        return False
    if (txn["reason"] or "").startswith(POLICY_REASON):
        return False
    return conn.execute("SELECT 1 FROM audit_flags WHERE transaction_id = ? AND status = 'open'",
                        (txn["id"],)).fetchone() is None


def set_by_same_person(conn: sqlite3.Connection, txn_ids: list[int], actor: str) -> list[int]:
    """Lines whose ledger this same person set by hand: they need another approver (audit fix A3)."""
    if not settings.second_person_approval or not txn_ids:
        return []
    marks = ",".join("?" * len(txn_ids))
    return [r[0] for r in conn.execute(
        f"SELECT id FROM transactions WHERE id IN ({marks}) AND status = 'needs_review' AND ledger_set_by = ?",
        (*txn_ids, actor))]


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
               confidence = 1.0, reason = 'Set by staff', ledger_set_by = ? WHERE id = ?""",
        (ledger, vtype, int(in_suspense), actor, txn_id))
    if not in_suspense:
        classify.learn_from_staff(conn, txn["client_id"], txn["narration"], txn["debit"] > 0, ledger)
    log(conn, actor, "set_ledger", {"txn_id": txn_id, "ledger": ledger, "bank": st["bank_ledger"]})


def _require(user, permission: str) -> str:
    if user is None or not user.can(permission):
        raise PermissionDenied(f"Only a partner can {permission} entries.")
    return user.username


def approve(conn: sqlite3.Connection, txn_ids: list[int], user) -> int:
    """Approve lines for posting. A line whose ledger this same person set by hand is left for another
    approver (audit fix A3); set_by_same_person() tells the screen which ones."""
    actor = _require(user, "approve")
    own = set(set_by_same_person(conn, txn_ids, actor))
    n = 0
    for txn_id in txn_ids:
        if txn_id in own:
            continue
        n += conn.execute(
            "UPDATE transactions SET status = 'approved', approved_by = ? "
            "WHERE id = ? AND status = 'needs_review' AND ledger IS NOT NULL",
            (actor, txn_id)).rowcount
    log(conn, actor, "approve", {"count": n, "ids": txn_ids, "left_for_second_person": sorted(own),
                                 "second_person_rule": settings.second_person_approval})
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


def voucher_tag(txn: sqlite3.Row, kind: str = "") -> str:
    """Short marker put in the Tally narration, so a voucher can always be found again by our own key."""
    key = (txn["idem_key"] or f"id{txn['id']}")[:12]
    return f"[CAO{kind}:{key}]"


def _tally_voucher_for(txn: sqlite3.Row, company: str) -> Voucher:
    v = classify.build_voucher(txn, txn["bank_ledger"], txn["ledger"], txn["voucher_type"])
    tag = voucher_tag(txn)
    v.narration = f"{v.narration[:480]} {tag}"
    v.remote_id = f"caoffice:{company}:{txn['idem_key'] or txn['id']}"
    return v


def _index_by_tag(tally: TallyClient, company: str, days: list[date]) -> dict[str, "TallyVoucher"]:
    import re as _re
    if not days:
        return {}
    out = {}
    for tv in tally.voucher_index(company, min(days), max(days)):
        if tv.cancelled:
            continue
        for tag in _re.findall(r"\[CAO(?:-C)?:[0-9a-f]{1,12}\]|\[CAO(?:-C)?:id\d+\]", tv.narration):
            out[tag] = tv
    return out


def post_approved(conn: sqlite3.Connection, tally: TallyClient, client_id: int, user) -> ImportResult:
    """Stage 5. Pre-flight, then one voucher per approved line, each carrying our key so it can never be
    posted twice; Tally's MASTERID is stored; then the bank balance in Tally is tied out to the statement."""
    actor = _require(user, "post")
    client = get_client(conn, client_id)
    company = client["tally_company"]
    rows = conn.execute(
        """SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
           WHERE t.client_id = ? AND t.status = 'approved' ORDER BY t.txn_date, t.id""",
        (client_id,)).fetchall()
    total = ImportResult(0, 0, 0, [])
    if not rows:
        return total
    if any(r["in_suspense"] for r in rows):
        ensure_suspense_ledger(conn, tally, client_id)
    vouchers = {r["id"]: _tally_voucher_for(r, company) for r in rows}
    pf = preflight.check(tally, company, list(vouchers.values()), {r["bank_ledger"] for r in rows})
    if not pf.ok:
        log(conn, actor, "POST_BLOCKED", entity_type="client", entity_id=client_id, new={"problems": pf.problems})
        total.errors = len(rows)
        total.messages = ["Nothing was posted. " + p for p in pf.problems]
        return total

    problems = opening_tie_in(conn, tally, company, rows)
    if problems:
        log(conn, actor, "POST_BLOCKED", entity_type="client", entity_id=client_id, new={"problems": problems})
        total.errors = len(rows)
        total.messages = ["Nothing was posted. " + p for p in problems]
        return total

    days = [date.fromisoformat(r["txn_date"]) for r in rows]
    already = _index_by_tag(tally, company, days)
    now = datetime.now().isoformat(timespec="seconds")
    sent: list[int] = []
    pairs = transfer_pairs(conn, client_id, rows)
    for r in rows:
        if r["id"] in pairs:
            continue        # own-account transfer: the other bank's line carries the one Contra (see below)
        tag = voucher_tag(r)
        if tag in already:          # in Tally from an earlier run that stopped half-way: never post twice
            tv = already[tag]
            conn.execute("UPDATE transactions SET status = 'posted', tally_result = 'already in Tally', "
                         "tally_master_id = ?, tally_voucher_no = ?, posted_at = ? WHERE id = ?",
                         (tv.master_id, tv.voucher_number, now, r["id"]))
            total.altered += 1
            continue
        result = tally.import_vouchers(company, [vouchers[r["id"]]])
        if result.ok:
            conn.execute("UPDATE transactions SET status = 'posted', tally_result = 'created', tally_master_id = ?, "
                         "posted_at = ? WHERE id = ?", (str(result.last_vch_id or ""), now, r["id"]))
            total.created += result.created or 1
            sent.append(r["id"])
            conn.commit()          # each voucher Tally accepted is recorded at once (crash-safe, frees the lock)
        else:
            msg = "; ".join(result.messages) or "rejected by Tally"
            conn.execute("UPDATE transactions SET tally_result = ? WHERE id = ?", (msg, r["id"]))
            total.errors += 1
            total.messages.append(f"Line {r['id']}: {msg}")

    # Own-account transfers (audit fix A5): the second bank's line is marked posted only once the Contra
    # from its partner line is really in Tally. If that Contra was refused, the line stays approved and
    # is tried again with its partner on the next post.
    for skip_id, partner_line in pairs.items():
        partner = conn.execute("SELECT status FROM transactions WHERE id = ?", (partner_line,)).fetchone()
        if partner is not None and partner["status"] in ("posted", "query_sent", "answered", "cleared"):
            conn.execute("UPDATE transactions SET status = 'posted', paired_with = ?, posted_at = ?, "
                         "tally_result = ? WHERE id = ?",
                         (partner_line, now, f"Transfer: one Contra voucher is posted from line {partner_line}",
                          skip_id))
            log(conn, actor, "TRANSFER_PAIRED", entity_type="transaction", entity_id=skip_id,
                new={"paired_with": partner_line})
        else:
            conn.execute("UPDATE transactions SET tally_result = ? WHERE id = ?",
                         (f"Transfer: waiting for the Contra voucher from line {partner_line}, "
                          "which Tally has not accepted yet", skip_id))
        conn.commit()

    # Post-sync read-back: every line we sent must be found in Tally by its key.
    if sent:
        found = _index_by_tag(tally, company, days)
        missing = 0
        for r in rows:
            if r["id"] not in sent:
                continue
            tv = found.get(voucher_tag(r))
            if tv is None:
                missing += 1
                conn.execute("UPDATE transactions SET tally_result = 'created, but not found when read back' "
                             "WHERE id = ?", (r["id"],))
            else:
                conn.execute("UPDATE transactions SET tally_master_id = ?, tally_voucher_no = ? WHERE id = ?",
                             (tv.master_id, tv.voucher_number, r["id"]))
        if missing:
            total.messages.append(f"{missing} line(s) were accepted by Tally but could not be read back. "
                                  "Check the Day Book before posting again.")
    log(conn, actor, "POST_TO_TALLY", entity_type="client", entity_id=client_id,
        new={"created": total.created, "already_in_tally": total.altered, "errors": total.errors})
    for (sid,) in {(r["statement_id"],) for r in rows}:
        try:
            t = tie_out(conn, tally, sid, actor)
        except TallyError as exc:
            total.messages.append(f"Bank balance tie-out not done: {exc}")
            continue
        if t and t["diff"] is not None and abs(t["diff"]) >= 0.01:
            total.messages.append(
                f"Tie-out: {t['bank_ledger']} in Tally on {t['date']} is Rs {t['tally']:,.2f}, the statement says "
                f"Rs {t['statement']:,.2f} (difference Rs {t['diff']:,.2f}). Check opening balance and other entries.")
    return total


def opening_tie_in(conn: sqlite3.Connection, tally: TallyClient, company: str, rows) -> list[str]:
    """Before posting, the bank ledger in Tally must stand at the statement's opening balance on the
    statement's first day. If it does not (opening not entered in Tally, an earlier month missing, or
    entries made by hand), posting would leave Tally wrong by that difference, so nothing is posted.
    Checked once per bank, on the earliest statement in this batch."""
    from caoffice.parsers.verify import paise, rupees
    problems = []
    first_by_bank: dict[str, sqlite3.Row] = {}
    for sid in {r["statement_id"] for r in rows}:
        st = conn.execute("SELECT * FROM statements WHERE id = ?", (sid,)).fetchone()
        if st is None or not st["period_from"] or st["opening_balance"] is None:
            continue
        cur = first_by_bank.get(st["bank_ledger"])
        if cur is None or st["period_from"] < cur["period_from"]:
            first_by_bank[st["bank_ledger"]] = st
    for bank, st in first_by_bank.items():
        day = date.fromisoformat(st["period_from"])
        # Lines of this bank already in Tally dated on/after the first day would be counted twice.
        posted_earlier = conn.execute(
            "SELECT 1 FROM transactions WHERE bank_account_id = ? AND status IN ('posted','query_sent','answered',"
            "'cleared') AND txn_date >= ? AND statement_id != ? LIMIT 1",
            (st["bank_account_id"], st["period_from"], st["id"])).fetchone()
        if posted_earlier:
            continue
        try:
            in_tally = tally.ledger_balance_before(company, bank, day)
        except TallyError as exc:
            problems.append(f"Could not read '{bank}' balance from Tally: {exc}")
            continue
        if in_tally is None:
            continue
        if paise(in_tally) != paise(st["opening_balance"]):
            problems.append(
                f"'{bank}' in Tally stands at Rs {rupees(paise(in_tally))} at the start of {day:%d-%m-%Y}, but the "
                f"statement opens at Rs {rupees(paise(st['opening_balance']))} (difference "
                f"Rs {rupees(paise(st['opening_balance']) - paise(in_tally))}). Enter the bank's opening balance in "
                "Tally, or the missing earlier entries, then post again.")
    return problems


def transfer_pairs(conn: sqlite3.Connection, client_id: int, rows) -> dict[int, int]:
    """Money moved between two of the client's own bank accounts appears on BOTH statements. Posting
    both lines would enter the transfer twice. For each Contra line whose counter ledger is another bank
    account of this client, find the matching opposite line (same amount, within 5 days, booked against
    this bank). Returns {line_to_skip: line_that_posts}; the withdrawal side posts the voucher."""
    skip: dict[int, int] = {}
    banks = {r[0] for r in conn.execute("SELECT tally_ledger FROM bank_accounts WHERE client_id = ?", (client_id,))}
    for r in rows:
        if r["id"] in skip or r["ledger"] not in banks or r["ledger"] == r["bank_ledger"]:
            continue
        other = conn.execute(
            """SELECT t.id, t.status, t.debit FROM transactions t JOIN statements s ON s.id = t.statement_id
               WHERE t.client_id = ? AND s.bank_ledger = ? AND t.ledger = ? AND round(t.debit, 2) = ?
                 AND round(t.credit, 2) = ? AND abs(julianday(t.txn_date) - julianday(?)) <= 5
                 AND t.status IN ('approved', 'posted') AND t.paired_with IS NULL AND t.id != ?
               ORDER BY abs(julianday(t.txn_date) - julianday(?)), t.id LIMIT 1""",
            (client_id, r["ledger"], r["bank_ledger"], round(r["credit"], 2), round(r["debit"], 2),
             r["txn_date"], r["id"], r["txn_date"])).fetchone()
        if other is None or other["id"] in skip or r["id"] in skip.values():
            continue
        if other["status"] == "posted":
            skip[r["id"]] = other["id"]                  # its voucher is already in Tally
        elif r["debit"]:
            skip[other["id"]] = r["id"]                  # this (withdrawal) side posts
        else:
            skip[r["id"]] = other["id"]
    return skip


def tie_out(conn: sqlite3.Connection, tally: TallyClient, statement_id: int, actor: str = "system") -> dict | None:
    """Compare the bank ledger's closing balance in Tally with the statement's closing balance (to the paisa)."""
    st = conn.execute("SELECT s.*, c.tally_company FROM statements s JOIN clients c ON c.id = s.client_id "
                      "WHERE s.id = ?", (statement_id,)).fetchone()
    last = conn.execute("SELECT MIN(txn_date), MAX(txn_date) FROM transactions WHERE statement_id = ?",
                        (statement_id,)).fetchone()
    if st is None or last[1] is None or st["closing_balance"] is None:
        return None
    end = date.fromisoformat(st["period_to"] or last[1])
    fy_start = date(end.year if end.month >= 4 else end.year - 1, 4, 1)
    in_tally = tally.ledger_closing(st["tally_company"], st["bank_ledger"], fy_start, end)
    diff = None if in_tally is None else round(in_tally - st["closing_balance"], 2)
    conn.execute("UPDATE statements SET tally_closing = ?, tieout_diff = ?, tieout_at = ? WHERE id = ?",
                 (in_tally, diff, datetime.now().isoformat(timespec="seconds"), statement_id))
    log(conn, actor, "TIE_OUT", entity_type="statement", entity_id=statement_id,
        new={"tally": in_tally, "statement": st["closing_balance"], "diff": diff})
    return {"bank_ledger": st["bank_ledger"], "date": end.strftime("%d-%m-%Y"), "tally": in_tally or 0.0,
            "statement": st["closing_balance"], "diff": diff}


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
    company = client["tally_company"]
    rows = [r for r in (conn.execute("SELECT * FROM transactions WHERE id = ? AND client_id = ? AND status = 'answered'",
                                     (i, client_id)).fetchone() for i in txn_ids) if r is not None]
    total = ImportResult(0, 0, 0, [])
    if not rows:
        return total
    new_ledgers = {}
    for r in rows:
        target = r["resolved_ledger"] or ""
        if target.startswith("NEW: "):
            name, _, group = target[5:].rpartition(" [")
            new_ledgers[name.strip()] = group.rstrip("]").strip()
    plan = []
    cash_bank = {l.name for l in cached_ledgers(conn, client_id) if l.parent.lower() in classify.BANK_GROUPS}
    for r in rows:
        target = r["resolved_ledger"] or ""
        if target.startswith("NEW: "):
            target = target[5:].rpartition(" [")[0].strip()
        if target in cash_bank:
            total.errors += 1
            total.messages.append(f"Line {r['id']}: '{target}' is a cash/bank ledger. Tally does not accept it in a "
                                  "Journal; alter the original voucher in Tally (or post a Contra), then mark it done.")
            continue
        v = suspense.clearing_journal(r, target)
        v.narration = f"{v.narration[:480]} {voucher_tag(r, '-C')}"
        v.remote_id = f"caoffice:{company}:{r['idem_key'] or r['id']}:clear"
        plan.append((r, target, v))
    pf = preflight.check(tally, company, [v for _, _, v in plan], allow_missing=set(new_ledgers))
    if not pf.ok:
        log(conn, actor, "POST_BLOCKED", entity_type="client", entity_id=client_id, new={"problems": pf.problems})
        total.errors = len(rows)
        total.messages = ["Nothing was posted. " + p for p in pf.problems]
        return total

    # New ledgers: only a partner may create them, and only under a group that exists in Tally.
    created_ok: set[str] = set()
    if new_ledgers:
        groups = set(tally.groups(company))
        for name, group in new_ledgers.items():
            if name in pf.live_ledgers:
                created_ok.add(name)
                continue
            if user.role != "partner":
                total.messages.append(f"New ledger '{name}' needs a partner's approval; those lines were skipped.")
                continue
            if group not in groups:
                total.messages.append(f"Group '{group}' for new ledger '{name}' is not in Tally; those lines were skipped.")
                continue
            problem = ledger_name_problem(name)
            if problem:
                total.messages.append(f"New ledger '{name}' was not created: {problem}. Rename it; those lines were skipped.")
                continue
            created = tally.create_ledger(company, name, group)
            if not created.ok:
                total.messages.append(f"Could not create ledger {name}: {created.messages}")
                continue
            conn.execute("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)", (client_id, name, group))
            log(conn, actor, "LEDGER_CREATE", entity_type="ledger", entity_id=name, new={"group": group},
                reason="approved by partner while clearing Suspense")
            created_ok.add(name)

    already = _index_by_tag(tally, company, [v.date for _, _, v in plan])
    for r, target, v in plan:
        txn_id = r["id"]
        if target not in pf.live_ledgers and target not in created_ok:
            total.errors += 1
            if target not in new_ledgers:
                total.messages.append(f"Line {txn_id}: ledger '{target}' not found")
            continue
        tag = voucher_tag(r, "-C")
        if tag in already:
            master_id, result_ok = already[tag].master_id, True
            total.altered += 1
        else:
            result = tally.import_vouchers(company, [v])
            master_id, result_ok = str(result.last_vch_id or ""), result.ok
            if not result_ok:
                total.errors += 1
                total.messages.append(f"Line {txn_id}: {'; '.join(result.messages) or 'rejected by Tally'}")
                continue
            total.created += 1
        conn.execute("UPDATE transactions SET status = 'cleared', resolved_ledger = ?, clear_master_id = ? WHERE id = ?",
                     (target, master_id, txn_id))
        remember = remember_ids is None or txn_id in remember_ids
        if remember:
            classify.learn_from_staff(conn, client_id, r["narration"], r["debit"] > 0, target,
                                      source="client_reply", actor=actor)
        log(conn, actor, "SUSPENSE_CLEAR", entity_type="transaction", entity_id=txn_id,
            old=settings.suspense_ledger, new=target, detail={"remember_rule": remember, "tally_master_id": master_id})
        conn.commit()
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
