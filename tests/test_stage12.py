"""Stages 1-2: intake (Vault_Inbox watcher, Dropbox read-only scan, PDF passwords) and the
statement readers with the zero-tolerance balance gate."""
from __future__ import annotations

import io
from datetime import date
from pathlib import Path

import pandas as pd
import pikepdf
import pymupdf
import pytest
from openpyxl import Workbook

from caoffice.core import db
from caoffice.core.config import settings
from caoffice.core.inbox import Ingestor, ensure_client_folders
from caoffice.parsers import banks, statements
from caoffice.parsers.verify import verify
from caoffice.plugins.bookkeeping import workflow
from caoffice.security.auth import User

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)
STAFF = User(2, "ravi", "Ravi", "staff", False)


def csv_bytes(text: str) -> bytes:
    return text.encode()


GOOD_CSV = (
    "SBI Account statement, IFSC SBIN0001234\n"
    "\"Opening Balance : 1,00,000.00\"\n\n"
    "Txn Date,Value Date,Description,Ref No./Cheque No.,Debit,Credit,Balance\n"
    "01-09-2026,01-09-2026,NEFT/RAJESH TRADERS,N1,5000.00,,95000.00\n"
    "02-09-2026,02-09-2026,UPI/MEHTA ENTERPRISES,U1,,20000.00,115000.00\n"
    "03-09-2026,03-09-2026,SMS CHARGES,,17.70,,114982.30\n"
)


# ---------------------------------------------------------------- the gate
def test_one_paisa_error_halts_with_exact_row():
    bad = GOOD_CSV.replace("114982.30", "114982.31")
    data = statements.read_statement_bytes(csv_bytes(bad), "sbi.csv", None)
    assert not data.passed and data.balance_check.startswith("HALTED")
    assert data.issues[0].source_row == 7 and "difference 0.01" in data.issues[0].problem


def test_good_statement_passes_and_reads_fields():
    data = statements.read_statement_bytes(csv_bytes(GOOD_CSV), "sbi.csv", None)
    assert data.passed and data.parser == "table:SBI"
    t = data.txns[0]
    assert (t.reference, t.value_date, t.source_row, t.debit) == ("N1", date(2026, 9, 1), 5, 5000.0)
    assert data.opening_balance == 100000.0 and data.closing_balance == 114982.30


def test_totals_check_against_printed_balances():
    txns = statements.read_statement_bytes(csv_bytes(GOOD_CSV), "x.csv", None).txns
    assert verify(txns, 100000.00, 114982.30) == []
    issues = verify(txns, 100000.00, 114982.00)
    assert issues and "closing balance is 1,14,982.00" not in issues[-1].problem and "114,982.00" in issues[-1].problem


def test_missing_running_balance_halts():
    csv = "Date,Narration,Debit,Credit\n01/09/2026,A,100,\n02/09/2026,B,,50\n"
    data = statements.read_statement_bytes(csv_bytes(csv), "x.csv", None)
    assert not data.passed and "no running balance" in data.issues[0].problem


def test_multiline_narration_and_repeated_header_after_page_break():
    csv = (
        "Date,Narration,Withdrawal,Deposit,Balance\n"
        "01/09/2026,NEFT/RAJESH,1000.00,,9000.00\n"
        ",TRADERS INV 210,,,\n"
        "Date,Narration,Withdrawal,Deposit,Balance\n"          # page break in the export
        "02/09/2026,RENT SEPT,5000.00,,4000.00\n"
    )
    data = statements.read_statement_bytes(csv_bytes(csv), "x.csv", None)
    assert data.passed and len(data.txns) == 2
    assert data.txns[0].narration == "NEFT/RAJESH TRADERS INV 210"


def test_merged_narration_cells_in_excel(tmp_path):
    wb = Workbook()
    ws = wb.active
    ws.append(["Date", "Narration", "Debit", "Credit", "Balance"])
    ws.append(["01/09/2026", "UPI/PAYMENT TO", 250, None, 750])
    ws.append([None, "SHARMA STORES", None, None, None])
    ws.merge_cells("A2:A3")
    ws.append(["02/09/2026", "INTEREST", None, 10, 760])
    buf = io.BytesIO()
    wb.save(buf)
    data = statements.read_statement_bytes(buf.getvalue(), "x.xlsx", None)
    assert data.passed and data.txns[0].narration == "UPI/PAYMENT TO SHARMA STORES"


def test_bank_detection():
    assert banks.detect("IFSC: ICIC0001234 ...").code == "ICICI"
    assert banks.detect("", "HDFC_statement_sep.pdf").code == "HDFC"
    assert banks.detect("", "", "Bank of Baroda CA 1234").code == "BOB"
    assert banks.detect("Co-operative bank Ltd").code == "OTHER"


def _table_pdf(rows_by_page: list[list[list[str]]]) -> bytes:
    """A real PDF whose transactions are a ruled table, split over pages (like a bank download)."""
    doc = pymupdf.open()
    widths = [70, 200, 70, 70, 80]
    for rows in rows_by_page:
        page = doc.new_page()
        y = 60
        for r in rows:
            x = 40
            for w, text in zip(widths, r):
                page.draw_rect(pymupdf.Rect(x, y, x + w, y + 18), color=(0, 0, 0), width=0.5)
                page.insert_text((x + 3, y + 13), text, fontsize=8)
                x += w
            y += 18
    out = doc.tobytes()
    doc.close()
    return out


HEAD = ["Date", "Narration", "Withdrawal", "Deposit", "Balance"]


def test_pdf_table_reader_reports_pages():
    pdf = _table_pdf([
        [HEAD, ["01/09/2026", "NEFT RAJESH", "1,000.00", "", "9,000.00"],
         ["02/09/2026", "SALARY", "", "500.00", "9,500.00"]],
        [HEAD, ["03/09/2026", "RENT", "2,000.00", "", "7,500.00"]],
    ])
    data = statements.read_statement_bytes(pdf, "axis.pdf", None)
    assert data.passed and data.parser.startswith("pdf-table")
    assert [(t.source_page, t.source_row) for t in data.txns] == [(1, 2), (1, 3), (2, 2)]

    broken = _table_pdf([[HEAD, ["01/09/2026", "A", "1,000.00", "", "9,000.00"],
                          ["02/09/2026", "B", "", "500.00", "9,600.00"]]])
    data = statements.read_statement_bytes(broken, "axis.pdf", None)
    assert not data.passed and (data.issues[0].source_page, data.issues[0].source_row) == (1, 3)


# ---------------------------------------------------------------- workflow: hold, fix, recheck, accept
@pytest.fixture
def setup(tmp_path, vault):
    conn = db.connect(tmp_path / "w.db")
    cid = workflow.add_client(conn, vault, "Demo", "Demo Co")
    conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, 'SBI Current', 'Bank Accounts')", (cid,))
    return conn, cid


def test_halted_statement_fix_and_recheck(setup, vault):
    conn, cid = setup
    bad = GOOD_CSV.replace("114982.30", "114982.31")
    sid, data = workflow.import_statement(conn, vault, None, cid, "SBI Current", "sbi.csv", csv_bytes(bad), actor="ravi")
    assert conn.execute("SELECT gate FROM statements WHERE id = ?", (sid,)).fetchone()[0] == "halted"
    assert {r[0] for r in conn.execute("SELECT status FROM transactions")} == {"halted"}
    assert workflow.classify_statement(conn, None, sid) == {"rule": 0, "ai": 0, "suspense": 0}   # never reaches AI
    issue = conn.execute("SELECT * FROM statement_issues").fetchone()
    assert issue["source_row"] == 7

    last = conn.execute("SELECT id FROM transactions ORDER BY id DESC").fetchone()[0]
    with pytest.raises(ValueError):
        workflow.fix_row(conn, last, 17.70, 0, 114982.30, "ravi", "")          # reason required
    workflow.fix_row(conn, last, 17.70, 0, 114982.30, "ravi", "PDF page 1 shows .30")
    assert workflow.recheck_statement(conn, sid, "ravi") == []
    assert {r[0] for r in conn.execute("SELECT status FROM transactions")} == {"needs_review"}
    log = conn.execute("SELECT * FROM audit_logs WHERE action = 'ROW_FIX'").fetchone()
    assert "114982.31" in log["old_value"] and log["reason"] == "PDF page 1 shows .30"


def test_accept_without_balance_needs_partner_and_reason(setup, vault):
    conn, cid = setup
    csv = "Date,Narration,Debit,Credit\n01/09/2026,A,100,\n"
    sid, _ = workflow.import_statement(conn, vault, None, cid, "SBI Current", "x.csv", csv_bytes(csv))
    with pytest.raises(workflow.PermissionDenied):
        workflow.accept_statement(conn, sid, STAFF, "bank gives no balance column")
    with pytest.raises(ValueError):
        workflow.accept_statement(conn, sid, PARTNER, "ok")
    workflow.accept_statement(conn, sid, PARTNER, "Bank gives no balance column; totals tallied by hand")
    assert conn.execute("SELECT status FROM transactions").fetchone()[0] == "needs_review"


def test_password_pdf_kept_and_opened_later(setup, vault):
    conn, cid = setup
    plain = _table_pdf([[HEAD, ["01/09/2026", "A", "1,000.00", "", "9,000.00"],
                         ["02/09/2026", "B", "", "500.00", "9,500.00"]]])
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(plain)) as p:
        p.save(buf, encryption=pikepdf.Encryption(owner="o", user="AB1234"))
    with pytest.raises(workflow.NeedsPassword) as exc:
        workflow.import_statement(conn, vault, None, cid, "SBI Current", "locked.pdf", buf.getvalue())
    did = exc.value.document_id
    assert conn.execute("SELECT status FROM documents WHERE id = ?", (did,)).fetchone()[0] == "needs_password"
    with pytest.raises(workflow.NeedsPassword):
        workflow.parse_document(conn, vault, None, did, extra_password="wrong")
    sid, data = workflow.parse_document(conn, vault, None, did, extra_password="AB1234", remember_password=True)
    assert len(data.txns) == 2
    # No opening balance printed and no earlier statement: held until staff confirm the opening.
    assert not data.passed and "not proven" in data.issues[-1].problem
    assert workflow.set_opening(conn, sid, 10000.00, "ravi", "printed on page 1") == []
    client = workflow.get_client(conn, cid)
    assert "AB1234" not in client["pdf_passwords"] and workflow.pdf_passwords(vault, client) == ["AB1234"]


def test_column_map_fallback(setup, vault):
    conn, cid = setup
    odd = "Posted On,What,Out,In,Left\n01/09/2026,A,100,,900\n02/09/2026,B,,50,950\n"
    with pytest.raises(workflow.DocumentFailed) as exc:
        workflow.import_statement(conn, vault, None, cid, "SBI Current", "coop.csv", csv_bytes(odd))
    did = exc.value.document_id
    assert conn.execute("SELECT status FROM documents WHERE id = ?", (did,)).fetchone()[0] == "failed"
    workflow.save_column_map(conn, cid, "SBI Current",
                             {"header_row": 0, "date": 0, "narration": 1, "debit": 2, "credit": 3, "balance": 4}, "ravi")
    sid, data = workflow.parse_document(conn, vault, None, did)
    assert data.parser == "saved-column-map" and len(data.txns) == 2
    assert workflow.set_opening(conn, sid, 1000.00, "ravi", "printed on page 1") == []
    # Next month: same bank reads by itself, and its opening is proven by September's closing
    nxt = "Posted On,What,Out,In,Left\n01/10/2026,C,10,,940\n"
    sid2, d2 = workflow.import_statement(conn, vault, None, cid, "SBI Current", "coop-oct.csv", csv_bytes(nxt))
    assert d2.passed and len(d2.txns) == 1


def test_overlapping_statements_add_no_duplicates(setup, vault):
    conn, cid = setup
    workflow.import_statement(conn, vault, None, cid, "SBI Current", "a.csv", csv_bytes(GOOD_CSV))
    more = GOOD_CSV + "04-09-2026,04-09-2026,RENT,,1000.00,,113982.30\n"
    workflow.import_statement(conn, vault, None, cid, "SBI Current", "b.csv", csv_bytes(more))
    assert conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 4


# ---------------------------------------------------------------- intake: Vault_Inbox and Dropbox
@pytest.fixture
def live_client(vault):
    with db.session() as conn:
        import uuid
        cid = workflow.add_client(conn, vault, f"Inbox Client {uuid.uuid4().hex[:8]}", "IC")
        conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, 'SBI Current', 'Bank Accounts')", (cid,))
        code = conn.execute("SELECT code FROM clients WHERE id = ?", (cid,)).fetchone()[0]
    return cid, code


def test_vault_inbox_takes_file_and_deletes_plain_copy(live_client, vault, monkeypatch):
    import caoffice.core.inbox as inbox
    monkeypatch.setattr(inbox, "_wait_until_stable", lambda p: True)
    cid, code = live_client
    folder = ensure_client_folders(code)
    f = folder / "sbi sept.csv"
    f.write_bytes(csv_bytes(GOOD_CSV))
    ing = Ingestor(vault, lambda: None)
    r = ing.handle_inbox_file(f)
    assert r["ok"] and r["gate"] == "passed" and not f.exists()
    with db.session() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE client_id = ?", (cid,)).fetchone()
        assert doc["source"] == "inbox" and doc["ingested_by"] == "watcher"
    # Same file again -> refused, kept for staff with the reason
    f.write_bytes(csv_bytes(GOOD_CSV))
    r = ing.handle_inbox_file(f)
    assert not r["ok"] and Path(r["moved_to"]).exists()
    assert "already received" in Path(r["moved_to"] + ".why.txt").read_text()


def test_unknown_client_code_goes_to_needs_staff(vault, monkeypatch):
    import caoffice.core.inbox as inbox
    monkeypatch.setattr(inbox, "_wait_until_stable", lambda p: True)
    folder = settings.inbox_dir / "C999" / "Bank_Statements"
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / "x.csv"
    f.write_bytes(b"x")
    r = Ingestor(vault, lambda: None).handle_inbox_file(f)
    assert not r["ok"] and "C999" in r["reason"] and not f.exists()


def test_dropbox_folder_is_read_only(live_client, vault, tmp_path):
    cid, code = live_client
    drop = tmp_path / "Dropbox" / "Client A" / "Bank"
    drop.mkdir(parents=True)
    f = drop / "SBI Current" / "sept.csv"
    f.parent.mkdir()
    f.write_bytes(csv_bytes(GOOD_CSV.replace("RAJESH", "RAJESH2")))
    before = (f.read_bytes(), f.stat().st_mtime)
    with db.session() as conn:
        conn.execute("UPDATE clients SET source_folder = ? WHERE id = ?", (str(drop), cid))
    ing = Ingestor(vault, lambda: None)
    out = ing.scan_sources()
    mine = [r for r in out if r.get("file") == str(f)]
    assert mine and mine[0]["ok"] and mine[0]["gate"] == "passed"
    assert f.exists() and (f.read_bytes(), f.stat().st_mtime) == before          # untouched
    assert not [r for r in ing.scan_sources() if r.get("file") == str(f)]       # not taken twice


def test_live_watcher_picks_up_dropped_file(live_client, vault):
    import time
    from caoffice.core.inbox import start_watcher

    cid, code = live_client
    folder = ensure_client_folders(code)
    observer = start_watcher(Ingestor(vault, lambda: None))
    try:
        f = folder / "sbi oct.csv"
        f.write_bytes(csv_bytes(GOOD_CSV.replace("RAJESH", "RAJESH3")))
        for _ in range(40):
            if not f.exists():
                break
            time.sleep(0.25)
        time.sleep(0.5)
    finally:
        observer.stop()
        observer.join()
    assert not f.exists()
    with db.session() as conn:
        assert conn.execute("SELECT COUNT(*) FROM documents WHERE client_id = ? AND source = 'inbox'",
                            (cid,)).fetchone()[0] >= 1


def test_gate_refuses_negative_or_empty_amounts():
    from caoffice.parsers.verify import verify
    from types import SimpleNamespace as T
    rows = [T(debit=-100.0, credit=0.0, balance=1100.0, source_page=1, source_row=2),
            T(debit=0.0, credit=0.0, balance=1100.0, source_page=1, source_row=3)]
    problems = " ".join(i.problem for i in verify(rows, 1000.0, 1100.0))
    assert "negative amount" in problems and "no amount" in problems
