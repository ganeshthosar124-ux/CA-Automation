"""The suspense loop with the client.

1. Lines posted to Suspense become a simple question sheet (Excel) and a WhatsApp/email message.
2. The client's answers (filled sheet, or a typed/forwarded message) are read by Claude and matched
   to Tally ledgers.
3. After staff approval, a journal moves each amount out of Suspense to the right ledger.
"""
from __future__ import annotations

import io
import sqlite3
from datetime import date
from typing import Optional

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from pydantic import BaseModel, Field

from caoffice.core.config import settings
from caoffice.ai_engine.ollama import LLM, text_block
from caoffice.tally_connector.client import Ledger, LedgerLine, Voucher

SHEET_COLUMNS = ["Ref", "Date", "Amount (Rs)", "Money", "Bank narration",
                 "What was this for? (please fill)", "Party name / bill no. (please fill)"]


def open_items(conn: sqlite3.Connection, client_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
           WHERE t.client_id = ? AND t.in_suspense = 1 AND t.status IN ('posted', 'query_sent')
           ORDER BY t.txn_date""",
        (client_id,),
    ).fetchall()


def question_sheet(rows: list[sqlite3.Row], client_name: str) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Please answer"
    ws.append([f"{client_name}: please tell us what these bank entries were for"])
    ws["A1"].font = Font(bold=True, size=12)
    ws.append([])
    ws.append(SHEET_COLUMNS)
    for cell in ws[3]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DDEBF7")
    for r in rows:
        amount = r["debit"] or r["credit"]
        ws.append([r["id"], date.fromisoformat(r["txn_date"]).strftime("%d-%m-%Y"), amount,
                   "Paid out" if r["debit"] else "Received", r["narration"], "", ""])
    for col, width in zip("ABCDEFG", (8, 12, 14, 11, 55, 40, 32)):
        ws.column_dimensions[col].width = width
    for row in ws.iter_rows(min_row=4):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        row[5].fill = PatternFill("solid", fgColor="FFF2CC")
        row[6].fill = PatternFill("solid", fgColor="FFF2CC")
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def question_message(rows: list[sqlite3.Row], client_name: str, limit: int = 15) -> str:
    """Short WhatsApp/email text listing the open items."""
    lines = [f"Dear {client_name}, we need your help with {len(rows)} bank entr{'y' if len(rows) == 1 else 'ies'} "
             "we could not identify. Please reply with what each was for (e.g. '12 - rent for October'):", ""]
    for r in rows[:limit]:
        amount = r["debit"] or r["credit"]
        direction = "paid" if r["debit"] else "received"
        lines.append(f"Ref {r['id']}: {date.fromisoformat(r['txn_date']):%d-%b} Rs {amount:,.2f} {direction} - {r['narration'][:60]}")
    if len(rows) > limit:
        lines.append(f"...and {len(rows) - limit} more in the attached sheet.")
    lines += ["", "Thank you."]
    return "\n".join(lines)


def read_answer_sheet(data: bytes) -> dict[int, str]:
    ws = load_workbook(io.BytesIO(data), data_only=True).active
    answers: dict[int, str] = {}
    for row in ws.iter_rows(min_row=4, values_only=True):
        if not row or row[0] is None:
            continue
        try:
            ref = int(row[0])
        except (TypeError, ValueError):
            continue
        what = str(row[5] or "").strip()
        party = str(row[6] or "").strip()
        if what or party:
            answers[ref] = " | ".join(x for x in (what, party) if x)
    return answers


class Resolution(BaseModel):
    ref: int
    client_said: str = Field(description="the client's answer for this item, in their words")
    ledger: Optional[str] = Field(None, description="exact existing ledger name, or null if a new ledger is needed")
    new_ledger_name: Optional[str] = Field(None, description="if no ledger fits: a proper ledger name to create")
    new_ledger_group: Optional[str] = Field(None, description="Tally group for the new ledger, e.g. Indirect Expenses, Sundry Creditors")
    confidence: float = Field(ge=0, le=1)
    note: str = Field("", description="anything staff should check, e.g. may be capital expense, TDS applicable, GST bill needed")


class Resolutions(BaseModel):
    items: list[Resolution]
    unanswered_refs: list[int] = Field(default_factory=list)


RESOLVE_SYSTEM = """You are the bookkeeping assistant of an Indian CA firm. A client has explained bank
entries that were parked in Suspense. Match each answer to the right Tally ledger from the list.
- Use an existing ledger name exactly as written when one fits.
- If none fits, propose a new ledger with a clear name and the correct Tally group.
- Flag in 'note' anything a CA should check: capital vs revenue, TDS deduction, GST input credit,
  personal drawings, loans from directors or relatives, cash deposits.
- If the client did not answer an item, list its ref in unanswered_refs. Do not guess."""


def resolve_answers(llm: LLM, items: list[sqlite3.Row], ledgers: list[Ledger],
                    sheet_answers: dict[int, str] | None = None, free_text: str = "") -> Resolutions:
    item_text = "\n".join(
        f"Ref {r['id']}: {r['txn_date']} {'PAID' if r['debit'] else 'RECEIVED'} {r['debit'] or r['credit']:.2f} | {r['narration']}"
        + (f"\n   Client's answer in sheet: {sheet_answers[r['id']]}" if sheet_answers and r['id'] in sheet_answers else "")
        for r in items
    )
    ledger_text = "\n".join(f"- {l.name} [{l.parent}]" for l in ledgers)
    msg = f"Ledgers:\n{ledger_text}\n\nOpen suspense items:\n{item_text}"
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
