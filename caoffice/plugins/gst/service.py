"""Runs a reconciliation from uploaded files, keeps the result in the (encrypted) database, writes the Excel."""
from __future__ import annotations

import hashlib
import io
import json
from datetime import date, datetime
from typing import Optional

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

from caoffice.security import audit_log as audit

from . import readers, recon
from .readers import HEADS, GstFileError, Loaded

SCHEMA = """
CREATE TABLE IF NOT EXISTS gst_recons (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id),
    kind TEXT NOT NULL CHECK (kind IN ('2b','outward')),
    period TEXT NOT NULL,
    files TEXT NOT NULL,                  -- JSON: name and SHA-256 of every file used
    result TEXT NOT NULL,                 -- JSON, amounts in paise
    created_by TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_gst_recons_client ON gst_recons (client_id, id);
"""
Files = list[tuple[str, bytes]]
LABELS = {recon.MATCHED: "Matched", recon.DIFFERS: "Amount differs", recon.PROBABLE: "Probable match (confirm)",
          recon.ONLY_PORTAL: "Only in portal", recon.ONLY_BOOKS: "Only in books"}


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)


def _combine(files: Files, read) -> tuple[Loaded, list]:
    """Several months together. The same month given twice is refused."""
    out, totals = Loaded(), []
    for name, raw in files:
        result = read(raw, name)
        part, extra = result if isinstance(result, tuple) else (result, [])
        twice = out.periods & part.periods
        if twice:
            raise GstFileError(f"{name}: the month {', '.join(sorted(twice))} was given twice.")
        out.docs += part.docs
        out.warnings += part.warnings
        out.periods |= part.periods
        out.gstins |= part.gstins
        totals += extra
    return out, totals


def _check_gstin(client_gstin: Optional[str], loaded: list[Loaded]) -> list[str]:
    found = set().union(*(x.gstins for x in loaded))
    if len(found) > 1:
        raise GstFileError(f"The files belong to different GSTINs: {', '.join(sorted(found))}.")
    own = (client_gstin or "").strip().upper()
    if found and own and own not in found:
        raise GstFileError(f"These files belong to {found.pop()}, but this client's GSTIN is {own}.")
    if not own:
        return ["This client has no GSTIN saved, so the files could not be checked against the client."]
    return [] if found else ["The portal file does not say whose GSTIN it is. Please check it is this client's."]


def _save(conn, client_id: int, result: dict, files: Files, actor: str) -> int:
    periods = result["periods"]
    period = "not stated" if not periods else periods[0] if len(periods) == 1 else f"{periods[0]} to {periods[-1]}"
    used = [{"name": n, "sha256": hashlib.sha256(raw).hexdigest()} for n, raw in files]
    rid = conn.execute("INSERT INTO gst_recons (client_id, kind, period, files, result, created_by, created_at) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (client_id, result["kind"], period, json.dumps(used), json.dumps(result), actor,
                        datetime.now().isoformat(timespec="seconds"))).lastrowid
    audit.log(conn, actor, "GST_RECON", entity_type="gst_recon", entity_id=rid,
              new={"client_id": client_id, "kind": result["kind"], "period": period, "files": used})
    return rid


def run_2b(conn, client, portal: Files, books: Files, actor: str, as_of: Optional[date] = None) -> int:
    p, _ = _combine(portal, readers.read_2b)
    b, _ = _combine(books, lambda raw, name: readers.read_books(raw, name, "purchase"))
    notes = _check_gstin(client["gstin"], [p])
    result = recon.reconcile_2b(p, b, as_of or date.today())
    result["warnings"] = notes + result["warnings"]
    return _save(conn, client["id"], result, portal + books, actor)


def run_outward(conn, client, gstr1: Files, gstr3b: Files, books: Files, actor: str,
                as_of: Optional[date] = None) -> int:
    if not gstr3b and not books:
        raise GstFileError("Give GSTR-3B, the sales register, or both, to compare with GSTR-1.")
    g1, t1 = _combine(gstr1, lambda raw, name: readers.read_gstr1(raw))
    g3, t3 = _combine(gstr3b, lambda raw, name: readers.read_3b(raw))
    b, _ = _combine(books, lambda raw, name: readers.read_books(raw, name, "sales"))
    notes = _check_gstin(client["gstin"], [g1, g3])
    result = recon.reconcile_outward(g1, t1, g3 if gstr3b else None, t3, b if books else None, as_of or date.today())
    result["warnings"] = notes + result["warnings"]
    return _save(conn, client["id"], result, gstr1 + gstr3b + books, actor)


def get(conn, client_id: int, rid: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM gst_recons WHERE id = ? AND client_id = ?", (rid, client_id)).fetchone()
    return {**dict(row), "result": json.loads(row["result"]), "files": json.loads(row["files"])} if row else None


# ---------------------------------------------------------------- Excel
def _safe(value):
    """Party names and invoice numbers come from outside: never let them become Excel formulas."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _rs(value):
    return None if value is None else value / 100


def _sheet(wb: Workbook, title: str, headings: list[str], rows: list[list], money: set[int]) -> None:
    ws = wb.create_sheet(title)
    ws.append(headings)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="E3E8F1")
    for row in rows:
        ws.append([_safe(v) for v in row])
    for i, head in enumerate(headings, 1):
        ws.column_dimensions[get_column_letter(i)].width = min(44, max(13, len(head) + 2))
        if i - 1 in money:
            for cell in ws[get_column_letter(i)][1:]:
                cell.number_format = "#,##0.00"
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


def _pair_rows(rows: list[dict]) -> list[list]:
    out = []
    for r in rows:
        p, b = r["portal"], r["books"]
        doc = p or b
        line = [doc["gstin"], (p and p["name"]) or (b and b["name"]) or "", doc["kind"]]
        for d in (p, b):
            line += [d["number"], d["date"]] + [_rs(d[h]) for h in HEADS] if d else [None] * 7
        out.append(line + [_rs((p["tax"] if p else 0) - (b["tax"] if b else 0)), r["remark"]])
    return out


PAIR_HEADS = (["GSTIN", "Party", "Type"]
              + [f"{side} {x}" for side in ("Portal", "Books") for x in
                 ("number", "date", "taxable", "IGST", "CGST", "SGST", "cess")] + ["Tax difference", "Remark"])
PAIR_MONEY = {5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 17}


def _summary(ws, rec: dict, client_name: str) -> None:
    res = rec["result"]
    ws.title = "Summary"
    title = "GSTR-2B against purchase books" if rec["kind"] == "2b" else "GSTR-1 against GSTR-3B and sales books"
    ws.append([_safe(f"{client_name}: {title}")])
    ws["A1"].font = Font(bold=True, size=13)
    ws.append(["Period", rec["period"]])
    ws.append(["Prepared by", rec["created_by"], "on", rec["created_at"][:16].replace("T", " ")])
    ws.append([])
    if rec["kind"] == "2b":
        ws.append(["Result", "Documents", "Tax as per GSTR-2B", "Tax as per books"])
        parts = [res["summary"][s] for s in recon.STATUSES]
        for s, x in zip(recon.STATUSES, parts):
            ws.append([LABELS[s], x["count"], _rs(x["portal_tax"]), _rs(x["books_tax"])])
        ws.append(["Total", sum(x["count"] for x in parts), _rs(sum(x["portal_tax"] for x in parts)),
                   _rs(sum(x["books_tax"] for x in parts))])
        ws.append(["ITC marked not available in GSTR-2B", None, _rs(res["itc_not_available"])])
        for row in ws.iter_rows(min_row=6, min_col=3, max_col=4):
            for cell in row:
                cell.number_format = "#,##0.00"
    elif res["rows"]:
        ws.append(["GSTR-1 invoices against books", "Documents"])
        for s in recon.STATUSES:
            ws.append([LABELS[s], res["summary"][s]])
    ws.append([])
    for w in res["warnings"]:
        ws.append(["Check: " + w])
    ws.column_dimensions["A"].width = 40
    for col in "BCD":
        ws.column_dimensions[col].width = 22


def _outward_sheets(wb: Workbook, res: dict) -> None:
    for key, title, other, name in (("lines", "GSTR-1 vs 3B", "gstr3b", "GSTR-3B"),
                                    ("months", "GSTR-1 vs books", "books", "Books")):
        if res[key]:
            heads = ["Month", "Supply"] + [f"{s} {h}" for s in ("GSTR-1", name, "Difference") for h in HEADS]
            _sheet(wb, title, heads + ["Result"],
                   [[x["period"], recon.BUCKETS.get(x.get("bucket"), "All sales")]
                    + [_rs(x[s][h]) for s in ("gstr1", other, "diff") for h in HEADS]
                    + ["Agrees" if x["ok"] else "DIFFERS"] for x in res[key]], set(range(2, 17)))


def _purchase_sheets(wb: Workbook, res: dict) -> None:
    parties: dict[str, dict] = {}
    for r in res["rows"]:
        d = r["portal"] or r["books"]
        x = parties.setdefault(d["gstin"] or d["name"],
                               {"gstin": d["gstin"], "name": d["name"], "p": 0, "b": 0, "open": 0})
        x["name"] = x["name"] or d["name"]
        x["p"] += r["portal"]["tax"] if r["portal"] else 0
        x["b"] += r["books"]["tax"] if r["books"] else 0
        x["open"] += r["status"] != recon.MATCHED
    _sheet(wb, "Supplier-wise", ["GSTIN", "Supplier", "Tax in GSTR-2B", "Tax in books", "Difference", "Open items"],
           [[x["gstin"], x["name"], _rs(x["p"]), _rs(x["b"]), _rs(x["p"] - x["b"]), x["open"]]
            for x in sorted(parties.values(), key=lambda x: -abs(x["p"] - x["b"]))], {2, 3, 4})
    c = res["compliance"]
    base = ["GSTIN", "Party", "Number", "Date", "Type", "Taxable", "Tax"]

    def start(x: dict) -> list:
        return [x["gstin"], x["name"], x["number"], x["date"], x["kind"], _rs(x["taxable"]), _rs(x["tax"])]
    _sheet(wb, "Sec 16(4) last date", base + ["Last date", "Days left", "State", "Where"],
           [start(x) + [x["last_date"], x["days_left"], x["state"], x["where"]] for x in c["deadline"]], {5, 6})
    _sheet(wb, "Rule 37 (180 days)", base + ["180 days ended", "Unpaid", "ITC to reverse", "State"],
           [start(x) + [x["due"], _rs(x["unpaid"]), _rs(x["reverse"]), x["state"]] for x in c["rule37"]], {5, 6, 8, 9})
    _sheet(wb, "Reverse charge", base + ["IGST", "CGST", "SGST", "Cess", "Where"],
           [start(x) + [_rs(x[h]) for h in HEADS[1:]] + [x["where"]] for x in c["rcm"]], {5, 6, 7, 8, 9, 10})


def excel(rec: dict, client_name: str) -> bytes:
    res = rec["result"]
    wb = Workbook()
    _summary(wb.active, rec, client_name)
    if rec["kind"] == "outward":
        _outward_sheets(wb, res)
    for s in recon.STATUSES:
        rows = [r for r in res["rows"] if r["status"] == s]
        if rows:
            _sheet(wb, LABELS[s], PAIR_HEADS, _pair_rows(rows), PAIR_MONEY)
    if rec["kind"] == "2b":
        _purchase_sheets(wb, res)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
