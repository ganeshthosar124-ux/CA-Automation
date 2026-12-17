"""Runs the audit reports, keeps them in the (encrypted) database and writes the Excel workbook."""
from __future__ import annotations

import io
import json
from datetime import date, datetime
from typing import Optional

from openpyxl import Workbook
from openpyxl.styles import Font

from caoffice.plugins.gst.service import _safe, _sheet
from caoffice.security import audit_log as audit
from caoffice.tally_connector.books import read_books
from caoffice.tally_connector.client import TallyClient, TallyError

from . import reports

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_runs (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    from_date TEXT NOT NULL, to_date TEXT NOT NULL,
    result TEXT NOT NULL,                 -- JSON: warnings, counts and the reports
    created_by TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_runs_client ON audit_runs (client_id, id);
"""


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)


def make(client, tally: TallyClient, start: date, end: date) -> dict:
    """Reads Tally (slow), without holding the database."""
    if start > end:
        raise TallyError("The from date is after the to date.")
    year_end = date(start.year + (start.month >= 4), 3, 31)
    if end > year_end:
        raise TallyError("Please choose dates inside one financial year (April to March).")
    books = read_books(tally, client["tally_company"], start, end)
    return {"warnings": books.warnings, "vouchers": len(books.entries), "ledgers": len(books.ledgers),
            "reports": reports.build_all(books, client["entity_type"])}


def save(conn, client_id: int, start: date, end: date, result: dict, actor: str) -> int:
    rid = conn.execute("INSERT INTO audit_runs (client_id, from_date, to_date, result, created_by, created_at) "
                       "VALUES (?, ?, ?, ?, ?, ?)",
                       (client_id, start.isoformat(), end.isoformat(), json.dumps(result), actor,
                        datetime.now().isoformat(timespec="seconds"))).lastrowid
    audit.log(conn, actor, "AUDIT_REPORTS", entity_type="audit_run", entity_id=rid,
              new={"client_id": client_id, "from": start.isoformat(), "to": end.isoformat(),
                   "vouchers": result["vouchers"]})
    return rid


def get(conn, client_id: int, rid: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM audit_runs WHERE id = ? AND client_id = ?", (rid, client_id)).fetchone()
    return {**dict(row), "result": json.loads(row["result"])} if row else None


def excel(run: dict, client_name: str) -> bytes:
    res = run["result"]
    wb = Workbook()
    ws = wb.active
    ws.title = "Index"
    ws.append([_safe(f"{client_name}: audit working papers")])
    ws["A1"].font = Font(bold=True, size=13)
    ws.append([f"{run['from_date']} to {run['to_date']}. {res['vouchers']} vouchers read from Tally."])
    ws.append(["Every line is a point to check, not a finding."])
    for w in res["warnings"]:
        ws.append([_safe("CHECK: " + w)])
    ws.append([])
    ws.append(["Report", "Lines", "About"])
    for cell in ws[ws.max_row]:
        cell.font = Font(bold=True)
    for r in res["reports"]:
        ws.append([r["title"], len(r["rows"]), r["note"]])
    ws.column_dimensions["A"].width = 52
    ws.column_dimensions["C"].width = 120
    names = {"clause44": "Clause 44", "cash_paid": "Cash paid 40A(3)", "cash_received": "Cash received 269ST",
             "cash_loans": "Loans clause 31", "variance": "Month by month", "masters": "No GSTIN or PAN",
             "journals": "Journals"}
    for r in res["reports"]:
        _sheet(wb, names.get(r["key"], r["title"])[:31], r["columns"], r["rows"], set(r["money"]))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
