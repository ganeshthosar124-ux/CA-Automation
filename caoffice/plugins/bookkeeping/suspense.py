"""Stage 4: the client query list and the suspense clearance loop.

1. Open Suspense lines are GROUPED by counterparty (e.g. 12 UPI transfers to the same person become
   one question) into client_queries.
2. The query sheet is an Excel file whose transaction columns are locked; the client can type only in
   the answer and bill-reference columns. A short WhatsApp/email text goes with it.
3. The filled sheet (or a typed / forwarded reply) is read by the local AI, which maps each answer to an
   exact Tally ledger (or proposes a new ledger). Every answer applies to all lines of its group.
4. A partner/manager ticks the answers; journals move the amounts out of Suspense. "Remember this
   counterparty" teaches tier 1 for next month.
"""
from __future__ import annotations

import io
import sqlite3
from collections import OrderedDict
from datetime import date, datetime
from typing import Optional

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill, Protection
from pydantic import BaseModel, Field

from caoffice.ai_engine.classify import narration_key, upi_name, upi_vpa
from caoffice.ai_engine.ollama import LLM, text_block
from caoffice.core.config import settings
from caoffice.tally_connector.client import Ledger, LedgerLine, Voucher

SHEET_COLUMNS = ["Q No", "Date(s)", "Entries", "Total (Rs)", "Money", "Bank narration", "Our question",
                 "Your answer: what was it for? (please fill)", "Party name / bill no. (please fill)"]
ANSWER_COLS = (8, 9)


def open_items(conn: sqlite3.Connection, client_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
           WHERE t.client_id = ? AND t.in_suspense = 1 AND t.status IN ('posted', 'query_sent')
           ORDER BY t.txn_date, t.id""",
        (client_id,),
    ).fetchall()


def group_key(r) -> str:
    party = upi_vpa(r["narration"]) or narration_key(r["narration"]) or f"line-{r['id']}"
    return f"{'dr' if r['debit'] else 'cr'}:{party}"


def _question(items: list) -> str:
    if len(items) == 1:
        r = items[0]
        if r["draft_question"]:
            return r["draft_question"]
        amount = r["debit"] or r["credit"]
        verb = "paid out" if r["debit"] else "received"
        return f"On {date.fromisoformat(r['txn_date']):%d %b %Y} Rs {amount:,.2f} was {verb}. What was it for, and who was the party?"
    total = sum(i["debit"] or i["credit"] for i in items)
    first, last = items[0]["txn_date"], items[-1]["txn_date"]
    verb = "payments to" if items[0]["debit"] else "receipts from"
    vpa = upi_vpa(items[0]["narration"])
    name = upi_name(items[0]["narration"])
    who = (f"{name} ({vpa})" if name and vpa else name or vpa or narration_key(items[0]["narration"])
           or "the same party")
    when = (f"On {date.fromisoformat(first):%d %b %Y}" if first == last else
            f"Between {date.fromisoformat(first):%d %b} and {date.fromisoformat(last):%d %b %Y}")
    return f"{when} there were {len(items)} {verb} {who} totalling Rs {total:,.2f}. What were these for?"


def build_queries(conn: sqlite3.Connection, client_id: int) -> list[int]:
    """Group open suspense lines that are not yet in an open query. Returns new query ids."""
    asked = {r[0] for r in conn.execute(
        "SELECT i.transaction_id FROM client_query_items i JOIN client_queries q ON q.id = i.query_id "
        "WHERE q.client_id = ? AND q.status IN ('draft','sent','answered')", (client_id,))}
    groups: "OrderedDict[str, list]" = OrderedDict()
    for r in open_items(conn, client_id):
        if r["id"] not in asked:
            groups.setdefault(group_key(r), []).append(r)
    now = datetime.now().isoformat(timespec="seconds")
    new_ids = []
    for key, items in groups.items():
        qid = conn.execute("INSERT INTO client_queries (client_id, group_key, question, created_at) VALUES (?, ?, ?, ?)",
                           (client_id, key, _question(items), now)).lastrowid
        conn.executemany("INSERT INTO client_query_items (query_id, transaction_id) VALUES (?, ?)",
                         [(qid, i["id"]) for i in items])
        new_ids.append(qid)
    return new_ids


def queries_with_items(conn: sqlite3.Connection, client_id: int, statuses=("draft", "sent")) -> list[dict]:
    out = []
    for q in conn.execute(f"SELECT * FROM client_queries WHERE client_id = ? AND status IN "
                          f"({','.join('?' * len(statuses))}) ORDER BY id", (client_id, *statuses)):
        items = conn.execute("SELECT t.* FROM client_query_items i JOIN transactions t ON t.id = i.transaction_id "
                             "WHERE i.query_id = ? ORDER BY t.txn_date, t.id", (q["id"],)).fetchall()
        out.append({"q": q, "items": items})
    return out


def _text(value) -> str:
    """Bank narrations (UPI remarks are typed by whoever pays) must never become Excel formulas."""
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def question_sheet(queries: list[dict], client_name: str) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Please answer"
    ws.append([_text(f"{client_name}: please tell us what these bank entries were for")])
    ws["A1"].font = Font(bold=True, size=12)
    ws.append(["Type only in the yellow columns. One answer covers all the entries of that question."])
    ws.append(SHEET_COLUMNS)
    for cell in ws[3]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DDEBF7")
    for g in queries:
        items = g["items"]
        dates = ", ".join(sorted({date.fromisoformat(i["txn_date"]).strftime("%d-%m-%Y") for i in items}))
        total = sum(i["debit"] or i["credit"] for i in items)
        ws.append([g["q"]["id"], dates, len(items), round(total, 2), "Paid out" if items[0]["debit"] else "Received",
                   _text(items[0]["narration"]), _text(g["q"]["question"]), _text(g["q"]["answer"]), ""])
    for col, width in zip("ABCDEFGHI", (7, 22, 8, 14, 10, 45, 50, 40, 30)):
        ws.column_dimensions[col].width = width
    for row in ws.iter_rows(min_row=4):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        for c in ANSWER_COLS:
            row[c - 1].fill = PatternFill("solid", fgColor="FFF2CC")
            row[c - 1].protection = Protection(locked=False)
    ws.protection.sheet = True                    # everything else is locked
    ws.protection.formatColumns = False
    ws.protection.formatRows = False

    detail = wb.create_sheet("Entries")
    detail.append(["Q No", "Date", "Amount (Rs)", "Money", "Bank narration"])
    for g in queries:
        for i in g["items"]:
            detail.append([g["q"]["id"], date.fromisoformat(i["txn_date"]).strftime("%d-%m-%Y"), i["debit"] or i["credit"],
                           "Paid out" if i["debit"] else "Received", _text(i["narration"])])
    detail.column_dimensions["E"].width = 70
    detail.protection.sheet = True
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def question_message(queries: list[dict], client_name: str, limit: int = 15) -> str:
    n = len(queries)
    lines = [f"Dear {client_name}, we need your help with {n} question{'s' if n != 1 else ''} about your bank entries. "
             "Please reply with the Q number and what it was for (e.g. 'Q12 - rent for October'):", ""]
    for g in queries[:limit]:
        lines.append(f"Q{g['q']['id']}: {g['q']['question']}")
    if n > limit:
        lines.append(f"...and {n - limit} more in the attached sheet.")
    lines += ["", "Thank you."]
    return "\n".join(lines)


def read_answer_sheet(data: bytes) -> dict[int, str]:
    ws = load_workbook(io.BytesIO(data), data_only=True)["Please answer"]
    answers: dict[int, str] = {}
    for row in ws.iter_rows(min_row=4, values_only=True):
        if not row or row[0] is None:
            continue
        try:
            ref = int(row[0])
        except (TypeError, ValueError):
            continue
        what = str(row[ANSWER_COLS[0] - 1] or "").strip()
        party = str(row[ANSWER_COLS[1] - 1] or "").strip()
        if what or party:
            answers[ref] = " | ".join(x for x in (what, party) if x)
    return answers


class Resolution(BaseModel):
    ref: int = Field(description="the question number (Q No)")
    client_said: str = Field(description="the client's answer for this item, in their words")
    ledger: Optional[str] = Field(None, description="exact existing ledger name, or null if a new ledger is needed")
    new_ledger_name: Optional[str] = Field(None, description="if no ledger fits: a proper ledger name to create")
    new_ledger_group: Optional[str] = Field(None, description="Tally group for the new ledger, e.g. Indirect Expenses, Sundry Creditors")
    confidence: float = Field(ge=0, le=1)
    note: str = Field("", description="anything staff should check, e.g. may be capital expense, TDS applicable, GST bill needed")


class Resolutions(BaseModel):
    items: list[Resolution]
    unanswered_refs: list[int] = Field(default_factory=list)


RESOLVE_SYSTEM = """You are the bookkeeping assistant of an Indian CA firm. A client has answered our questions
about bank entries parked in Suspense. Each question (Q No) may cover several entries with the same party.
Match each answer to the right Tally ledger from the list.
- Use an existing ledger name exactly as written when one fits.
- If none fits, propose a new ledger with a clear name and the correct Tally group.
- Flag in 'note' anything a CA should check: capital vs revenue, TDS deduction, GST input credit,
  personal drawings, loans from directors or relatives, cash deposits.
- If the client did not answer an item, list its ref in unanswered_refs. Do not guess."""


def resolve_answers(llm: LLM, queries: list[dict], ledgers: list[Ledger], entity_type: str = "",
                    sheet_answers: dict[int, str] | None = None, free_text: str = "") -> Resolutions:
    q_text = "\n".join(
        f"Q{g['q']['id']}: {'PAID' if g['items'][0]['debit'] else 'RECEIVED'} {len(g['items'])} entr(y/ies), total "
        f"{sum(i['debit'] or i['credit'] for i in g['items']):.2f} | {g['items'][0]['narration']} | asked: {g['q']['question']}"
        + (f"\n   Client's answer in sheet: {sheet_answers[g['q']['id']]}" if sheet_answers and g['q']['id'] in sheet_answers else "")
        for g in queries
    )
    ledger_text = "\n".join(f"- {l.name} [{l.parent}]" for l in ledgers)
    msg = f"Client is a {entity_type.replace('_', ' ') or 'business'}.\n\nLedgers:\n{ledger_text}\n\nOpen questions:\n{q_text}"
    if free_text.strip():
        msg += f"\n\nClient's message:\n{free_text.strip()}"
    return llm.extract(Resolutions, RESOLVE_SYSTEM, [text_block(msg)])


def clearing_journal(txn: sqlite3.Row, ledger: str, suspense_ledger: str | None = None) -> Voucher:
    """Move a suspense amount to the right ledger.
    Payment parked as Dr Suspense / Cr Bank  -> Journal Dr Ledger / Cr Suspense.
    Receipt parked as Dr Bank / Cr Suspense  -> Journal Dr Suspense / Cr Ledger."""
    suspense_ledger = suspense_ledger or settings.suspense_ledger
    amount = txn["debit"] or txn["credit"]
    if txn["debit"] > 0:
        lines = [LedgerLine(ledger, -amount), LedgerLine(suspense_ledger, amount)]
    else:
        lines = [LedgerLine(suspense_ledger, -amount), LedgerLine(ledger, amount)]
    narration = f"Suspense cleared as per client: {txn['client_answer'] or ''} (bank: {txn['narration'][:200]})"
    return Voucher("Journal", date.fromisoformat(txn["txn_date"]), narration, lines)
