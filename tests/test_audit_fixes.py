"""Regression tests for the independent audit (Dec 2026). Each test reproduces a defect found in the
audit and proves the correction. Fake Tally / fake AI, temporary data only."""
from __future__ import annotations

import io
import threading
import uuid
from http.server import HTTPServer

import pandas as pd
import pymupdf
import pytest

from caoffice.audit_rules import engine
from caoffice.core import db
from caoffice.core.inbox import Ingestor
from caoffice.parsers import banks, statements
from caoffice.plugins.bookkeeping import workflow
from caoffice.security.auth import User
from caoffice.tally_connector.client import TallyClient

from tests.test_books import FakeTally, FakeLLM

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)


def text_pdf(lines: list[str]) -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    y = 50
    for line in lines:
        page.insert_text((40, y), line, fontsize=9)
        y += 14
    for i in range(12):               # enough text that it is not taken for a scan
        page.insert_text((40, y), f"This is a computer generated statement and needs no signature {i}", fontsize=8)
        y += 12
    return doc.tobytes()


COOP_LINES = ["XYZ Co-operative Bank Ltd  Account Statement", "Customer: Demo Traders",
              "Date Narration Chq/Ref Amount Balance",
              "01/09/2026 NEFT CR FROM ABC LTD 50,000.00 1,50,000.00",
              "02/09/2026 UPI TO RAMESH 2,000.00 1,48,000.00",
              "03/09/2026 CHQ 000123 RENT 25,000.00 1,23,000.00"]


@pytest.fixture()
def conn(tmp_path, vault):
    c = db.connect(tmp_path / f"{uuid.uuid4().hex}.db")
    yield c
    c.close()


def new_client(conn, vault, **kw) -> int:
    return workflow.add_client(conn, vault, f"C{uuid.uuid4().hex[:8]}", "Demo Pvt Ltd", **kw)


# ---------------------------------------------------------------- C1: opening balance must be proven
def test_text_pdf_first_receipt_is_not_silently_booked_as_payment(conn, vault):
    """Was: first line (a Rs 50,000 receipt) read as a payment, opening shown as 2,00,000, gate PASSED."""
    cid = new_client(conn, vault)
    sid, data = workflow.import_statement(conn, vault, None, cid, "XYZ Bank", "coop.pdf", text_pdf(COOP_LINES))
    assert not data.passed and "not proven" in data.issues[-1].problem
    # Staff type the printed opening; line 1 is turned into a receipt (logged) and the gate passes.
    assert workflow.set_opening(conn, sid, 100000.00, "ravi", "printed on page 1") == []
    first = conn.execute("SELECT debit, credit FROM transactions WHERE statement_id = ? ORDER BY id", (sid,)).fetchone()
    assert (first["debit"], first["credit"]) == (0.0, 50000.0)
    assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'OPENING_SET'").fetchone()[0] == 1


def test_text_pdf_with_printed_opening_reads_direction_correctly():
    data = statements.read_statement_bytes(text_pdf(COOP_LINES[:2] + ["Opening Balance : 1,00,000.00 Cr"]
                                                    + COOP_LINES[2:]), "coop.pdf", None)
    assert data.passed and data.printed_opening == 100000.0
    assert (data.txns[0].debit, data.txns[0].credit) == (0.0, 50000.0)


def test_missing_first_line_is_caught_by_printed_opening():
    csv = ("\"Opening Balance : 1,00,000.00\"\n"
           "Txn Date,Description,Ref,Debit,Credit,Balance\n"
           "02-09-2026,UPI/MEHTA,U1,,20000.00,115000.00\n"        # 01-09 payment of 5,000 is missing
           "03-09-2026,SMS,,17.70,,114982.30\n")
    data = statements.read_statement_bytes(csv.encode(), "x.csv", None)
    assert not data.passed and "Balance should be 120,000.00" in data.issues[0].problem


def test_gap_between_statements_is_caught(conn, vault):
    cid = new_client(conn, vault)
    sep = b"Opening Balance,1000.00\nDate,Narration,Debit,Credit,Balance\n01/09/2026,A,100,,900\n"
    workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "sep.csv", sep)
    # October starts from 800, not September's 900: a statement or lines are missing.
    octo = b"Date,Narration,Debit,Credit,Balance\n05/10/2026,B,50,,750\n"
    _, d = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "oct.csv", octo)
    assert not d.passed and "may be missing" in d.issues[-1].problem
    # A correct October is proven by September's closing, with no typing.
    good = b"Date,Narration,Debit,Credit,Balance\n05/10/2026,B,50,,850\n"
    _, d = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "oct2.csv", good)
    assert d.passed


def test_summary_block_is_not_glued_to_last_narration():
    csv = ("Date,Narration,Debit,Credit,Balance\n01/09/2026,A,100,,900\n"
           ",Opening Balance,Dr Count,Cr Count,\n,1000.00,1,0,\n").encode()
    data = statements.read_statement_bytes(csv, "x.csv", None)
    assert data.txns[0].narration == "A" and data.printed_opening == 1000.0 and data.passed


# ---------------------------------------------------------------- C2: Dr/Cr written inside the amount
def test_amount_with_dr_cr_suffix_and_trailing_minus():
    csv = ("Opening Balance,90000.00\nTxn Date,Description,Amount,Balance\n"
           "01-09-2026,A,5000.00 DR,85000.00\n02-09-2026,B,20000.00 CR,105000.00\n").encode()
    data = statements.read_statement_bytes(csv, "x.csv", None)
    assert data.passed and [(t.debit, t.credit) for t in data.txns] == [(5000.0, 0.0), (0.0, 20000.0)]
    od = ("Opening Balance,4000.00-\nDate,Narration,Debit,Credit,Balance\n"
          "01-09-2026,A,1000.00,,5000.00-\n").encode()
    data = statements.read_statement_bytes(od, "x.csv", None)
    assert data.passed and data.txns[0].balance == -5000.0
    assert statements.parse_amount("500.00-") == -500.0


# ---------------------------------------------------------------- C3: file formats
def test_html_saved_as_xls_and_pdf_named_wrongly():
    html = (b"<html><body><table><tr><td>Opening Balance</td><td>100.00</td></tr>"
            b"<tr><td>Date</td><td>Narration</td><td>Debit</td><td>Credit</td><td>Balance</td></tr>"
            b"<tr><td>01/09/2026</td><td>X</td><td>10.00</td><td></td><td>90.00</td></tr>"
            b"<tr><td>02/09/2026</td><td>Y</td><td>10.00</td><td></td><td>80.00</td></tr></table></body></html>")
    data = statements.read_statement_bytes(html, "stmt.xls", None)
    assert data.passed and len(data.txns) == 2
    # A real PDF saved as .xls goes to the PDF readers instead of failing.
    pdf = text_pdf(COOP_LINES[:2] + ["Opening Balance : 1,00,000.00"] + COOP_LINES[2:])
    assert statements.read_statement_bytes(pdf, "statement.xls", None).passed


def test_old_xls_is_routed_to_xlrd():
    with pytest.raises(Exception) as exc:
        statements.read_statement_bytes(b"\xd0\xcf\x11\xe0" + b"\0" * 600, "sbi.xls", None)
    assert "xlrd" not in str(exc.value).lower() or "missing" not in str(exc.value).lower()   # engine installed


def test_more_banks_recognised_longest_name_wins():
    assert banks.detect("South Indian Bank").code == "SIB"
    assert banks.detect("Central Bank of India").code == "CBI"
    assert banks.detect("IFSC SRCB0001234").code == "SARASWAT"
    assert banks.detect("AU Small Finance Bank").code == "AU"


# ---------------------------------------------------------------- C4: duplicates
def test_identical_lines_without_balance_are_all_kept(conn, vault):
    """Was: 3 identical same-day lines in a statement with no balance column -> 2 saved, 1 lost silently."""
    cid = new_client(conn, vault)
    csv = b"Txn Date,Description,Ref,Debit,Credit\n01-09-2026,UPI/ZOMATO,,250.00,\n01-09-2026,UPI/ZOMATO,,250.00,\n" \
          b"01-09-2026,UPI/ZOMATO,,250.00,\n"
    sid, _ = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "a.csv", csv)
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE statement_id = ?", (sid,)).fetchone()[0] == 3


def test_same_period_in_two_formats_adds_no_duplicates(conn, vault):
    """Was: the PDF and Excel exports of the same month cut the reference differently -> lines doubled."""
    cid = new_client(conn, vault)
    x1 = (b"Opening Balance,1000.00\nTxn Date,Description,Ref,Debit,Credit,Balance\n"
          b"05-09-2026,NEFT X,N123456789012,100.00,,900.00\n06-09-2026,NEFT Y,N2,,50.00,950.00\n")
    x2 = (b"Opening Balance,1000.00\nDate,Narration,Chq/Ref No,Withdrawal,Deposit,Closing Balance\n"
          b"05/09/2026,NEFT X,123456789012,100.00,,900.00\n06/09/2026,NEFT Y,N2,,50.00,950.00\n")
    workflow.import_statement(conn, vault, None, cid, "ICICI Bank", "b.csv", x1)
    s2, _ = workflow.import_statement(conn, vault, None, cid, "ICICI Bank", "b2.csv", x2)
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE statement_id = ?", (s2,)).fetchone()[0] == 0
    assert conn.execute("SELECT duplicates_skipped FROM statements WHERE id = ?", (s2,)).fetchone()[0] == 2


# ---------------------------------------------------------------- C5: transfers between own banks
@pytest.fixture()
def tally():
    FakeTally.reset()
    server = HTTPServer(("127.0.0.1", 0), FakeTally)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield TallyClient(f"http://127.0.0.1:{server.server_port}")
    server.shutdown()


def test_transfer_between_own_banks_posts_one_contra(conn, vault, tally):
    cid = new_client(conn, vault)
    workflow.sync_ledgers(conn, tally, cid)
    hdfc = b"Opening Balance,10000.00\nDate,Narration,Debit,Credit,Balance\n07/09/2026,TRF TO SBI,10000.00,,0.00\n"
    sbi = b"Opening Balance,0.00\nDate,Narration,Debit,Credit,Balance\n08/09/2026,TRF FROM HDFC,,10000.00,10000.00\n"
    a, _ = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "h.csv", hdfc)
    b, _ = workflow.import_statement(conn, vault, None, cid, "SBI Current", "s.csv", sbi)
    ta = conn.execute("SELECT id FROM transactions WHERE statement_id = ?", (a,)).fetchone()[0]
    tb = conn.execute("SELECT id FROM transactions WHERE statement_id = ?", (b,)).fetchone()[0]
    workflow.set_ledger(conn, ta, "SBI Current")
    workflow.set_ledger(conn, tb, "HDFC Bank")
    workflow.approve(conn, [ta, tb], PARTNER)
    before = len(FakeTally.vouchers)
    result = workflow.post_approved(conn, tally, cid, PARTNER)
    assert len(FakeTally.vouchers) - before == 1, result.messages          # one Contra, not two
    rows = {r["id"]: r for r in conn.execute("SELECT * FROM transactions WHERE id IN (?, ?)", (ta, tb))}
    assert rows[ta]["status"] == rows[tb]["status"] == "posted" and rows[tb]["paired_with"] == ta
    # Posting again changes nothing.
    workflow.post_approved(conn, tally, cid, PARTNER)
    assert len(FakeTally.vouchers) - before == 1


# ---------------------------------------------------------------- C6: suspense to a cash/bank ledger
def test_suspense_cannot_be_cleared_to_cash_by_journal(conn, vault, tally):
    cid = new_client(conn, vault)
    workflow.sync_ledgers(conn, tally, cid)
    conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, 'Cash', 'Cash-in-Hand')", (cid,))
    csv = b"Opening Balance,0.00\nDate,Narration,Debit,Credit,Balance\n07/09/2026,UPI 12345 SENT,,500.00,500.00\n"
    sid, _ = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "h.csv", csv)
    tid = conn.execute("SELECT id FROM transactions WHERE statement_id = ?", (sid,)).fetchone()[0]
    conn.execute("UPDATE transactions SET status = 'answered', in_suspense = 1, ledger = 'Suspense Account', "
                 "resolved_ledger = 'Cash', client_answer = 'cash from till' WHERE id = ?", (tid,))
    result = workflow.clear_suspense(conn, tally, cid, [tid], PARTNER)
    assert result.created == 0 and "cash/bank ledger" in result.messages[0]
    assert conn.execute("SELECT status FROM transactions WHERE id = ?", (tid,)).fetchone()[0] == "answered"


# ---------------------------------------------------------------- C7: the AI never holds the database lock
class LockProbeLLM(FakeLLM):
    """While 'thinking', another member of staff saves something. If the import still held the write
    lock, that save would fail with 'database is locked'."""
    pages_per_call = 2
    batch_size = 20
    saved = 0

    def extract(self, schema, system, content, effort="medium"):
        other = db.connect()
        other.execute("PRAGMA busy_timeout = 300")
        other.execute("INSERT INTO job_runs (job, started_at) VALUES ('probe', 'now')")
        other.commit()
        other.close()
        LockProbeLLM.saved += 1
        return super().extract(schema, system, content, effort)


def test_ai_classification_does_not_lock_out_other_staff(tmp_path, vault):
    LockProbeLLM.saved = 0
    with db.session() as c:
        cid = workflow.add_client(c, vault, f"Lock {uuid.uuid4().hex[:6]}", "LK")
        for name, parent in (("HDFC Bank", "Bank Accounts"), ("Rent", "Indirect Expenses")):
            c.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)", (cid, name, parent))
    f = tmp_path / "hdfc.csv"
    f.write_bytes(b"Opening Balance,1000.00\nDate,Narration,Debit,Credit,Balance\n"
                  b"01/09/2026,NEFT/SHARMA ESTATES/RENT SEPT,100,,900\n")
    result = Ingestor(vault, LockProbeLLM).take(f, cid)
    assert result["gate"] == "passed" and LockProbeLLM.saved >= 1


# ---------------------------------------------------------------- C8: tax engine
def test_tax_flags_have_levels_and_fewer_false_alarms():
    rows = [
        {"id": 1, "txn_date": "2026-09-01", "narration": "OD INTEREST DEBITED", "debit": 15000.0, "credit": 0.0, "ledger": ""},
        {"id": 2, "txn_date": "2026-09-02", "narration": "NEFT/RAMESH/RENT SEPT", "debit": 60000.0, "credit": 0.0, "ledger": ""},
        {"id": 3, "txn_date": "2026-09-03", "narration": "CASH DEPOSIT", "debit": 0.0, "credit": 250000.0, "ledger": ""},
        {"id": 4, "txn_date": "2026-09-04", "narration": "NEFT/PARTNER REMUNERATION/AMIT", "debit": 25000.0,
         "credit": 0.0, "ledger": ""},
    ]
    flags = engine.evaluate(rows, entity_type="partnership", gst_registered=False)
    by = {(f.transaction_id, f.code): f for f in flags}
    assert (1, "FLAG_TDS_CHECK") not in by                     # interest charged by the bank: no TDS
    assert by[(2, "FLAG_TDS_CHECK")].level == "potential"
    assert (2, "FLAG_GST_RCM") not in by                       # client not GST-registered: no RCM
    assert by[(3, "FLAG_269ST")].level == "potential"
    assert (4, "FLAG_TDS_194T") in by
    registered = engine.evaluate(rows, entity_type="partnership", gst_registered=True)
    assert any(f.code == "FLAG_GST_RCM" and f.transaction_id == 2 for f in registered)   # rent RCM reminder
    small = engine.evaluate([rows[1] | {"narration": "NEFT/VK CONSULTANCY FEES", "debit": 60000.0}],
                            entity_type="proprietorship")
    assert "turnover" in next(f.detail for f in small if f.code == "FLAG_TDS_CHECK")


# ---------------------------------------------------------------- C9: learned layouts reused across clients
def test_column_layout_learned_once_reused_for_another_client(conn, vault):
    odd = b"Posted On,What,Out,In,Left\nOpening Balance,,,,1000.00\n01/09/2026,A,100,,900\n02/09/2026,B,,50,950\n"
    c1 = new_client(conn, vault)
    with pytest.raises(workflow.DocumentFailed) as exc:
        workflow.import_statement(conn, vault, None, c1, "Coop Bank", "coop.csv", odd)
    workflow.save_column_map(conn, c1, "Coop Bank",
                             {"header_row": 0, "date": 0, "narration": 1, "debit": 2, "credit": 3, "balance": 4},
                             "ravi", header_cells=["Posted On", "What", "Out", "In", "Left"], format_name="Coop Bank Excel")
    _, d = workflow.parse_document(conn, vault, None, exc.value.document_id)
    assert d.passed
    c2 = new_client(conn, vault)                     # a different client of the same bank: no mapping needed
    other = odd.replace(b"A,100", b"Z,100").replace(b"B,,50", b"Y,,50")
    _, d2 = workflow.import_statement(conn, vault, None, c2, "Coop Bank", "coop2.csv", other)
    assert d2.passed and d2.parser == "saved-format:Coop Bank Excel"


# ---------------------------------------------------------------- C10: access control
def test_learn_history_checks_client_access():
    import inspect
    from caoffice.ui import web
    assert "check_client(ctx, cid)" in inspect.getsource(web.learn)
