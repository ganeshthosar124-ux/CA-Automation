"""Milestone 4: rule tiers, ambiguity gate, audit red flags, grouped client questions."""
from __future__ import annotations

import io
import uuid

import pytest
from openpyxl import load_workbook

from caoffice.ai_engine import classify
from caoffice.audit_rules import engine
from caoffice.core import db
from caoffice.plugins.bookkeeping import suspense, workflow
from caoffice.security.auth import User
from caoffice.tally_connector.client import Ledger

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)
VIEWER = User(3, "v", "V", "viewer", False)


def line(i, day, narration, debit=0.0, credit=0.0, ledger=""):
    return {"id": i, "txn_date": f"2026-{day}", "narration": narration, "debit": debit, "credit": credit, "ledger": ledger}


def codes(flags, txn_id):
    return {f.code for f in flags if f.transaction_id == txn_id}


# ---------------------------------------------------------------- classification tiers
def test_ambiguous_narrations():
    for n in ("UPI/TRANSFER", "ATM WDL 12345", "CASH DEPOSIT", "CHQ PAID TO SELF", "NEFT 123456"):
        assert classify.is_ambiguous(n), n
    assert not classify.is_ambiguous("NEFT/RAJESH TRADERS/INV 100")


def test_rules_by_upi_id_and_fuzzy_party(tmp_path, vault):
    conn = db.connect(tmp_path / "t.db")
    cid = workflow.add_client(conn, vault, f"C{uuid.uuid4().hex[:6]}", "X")
    classify.learn_from_staff(conn, cid, "UPI/4123/RAJESH TRADERS/rajesh@okhdfcbank/pay", True, "Rajesh Traders")
    # Same UPI id, different words: exact UPI hit, high confidence.
    led, conf, _ = classify.rule_match(conn, cid, "UPI/9999/R T/rajesh@okhdfcbank/goods", True)
    assert led == "Rajesh Traders" and conf >= 0.85
    # Misspelt party, no UPI id: fuzzy match.
    m = classify.rule_match(conn, cid, "NEFT/RAJESH TRADRS", True)
    assert m and m[0] == "Rajesh Traders"
    # Other direction is not matched.
    assert classify.rule_match(conn, cid, "UPI/9999/R T/rajesh@okhdfcbank/goods", False) is None


def test_ambiguous_line_goes_to_suspense_without_ai(tmp_path, vault):
    conn = db.connect(tmp_path / "t.db")
    cid = workflow.add_client(conn, vault, f"C{uuid.uuid4().hex[:6]}", "X")

    class NoCall:
        def extract(self, *a, **k):
            raise AssertionError("AI must not see ambiguous lines")

    p = classify.propose(conn, NoCall(), cid, "HDFC Bank", [Ledger("Rent", "Indirect Expenses")],
                         [{"id": 1, "date": "2026-09-01", "narration": "ATM WDL 5521", "debit": 5000.0, "credit": 0.0}])
    assert p[1].in_suspense and p[1].needs_client_query and "5,000.00" in p[1].draft_question


# ---------------------------------------------------------------- audit red flags
def test_cash_40a3_and_transport_limit():
    f = engine.evaluate([line(1, "09-01", "CASH WDL", debit=6000), line(2, "09-01", "CASH WDL", debit=5000)])
    assert codes(f, 1) == {"FLAG_CASH_40A3"} and codes(f, 2) == {"FLAG_CASH_40A3"}
    f = engine.evaluate([line(1, "09-01", "CASH PAID TRANSPORT", debit=30000)])
    assert "FLAG_CASH_40A3" not in codes(f, 1)           # Rs 35,000 limit for goods carriages


def test_269st_and_269ss():
    f = engine.evaluate([line(1, "09-01", "CASH DEPOSIT", credit=150000), line(2, "09-01", "CASH DEPOSIT", credit=60000)])
    assert "FLAG_269ST" in codes(f, 1) and "FLAG_269SS_269T" in codes(f, 1)
    f = engine.evaluate([line(1, "09-01", "NEFT LOAN FROM RAMESH", credit=500000)])
    assert codes(f, 1) == set()                           # loan by bank transfer is fine


def test_tds_rent_per_month_and_contractor_aggregate():
    f = engine.evaluate([line(1, "09-01", "NEFT VINOD RENT", debit=60000)])
    assert "FLAG_TDS_CHECK" in codes(f, 1)
    f = engine.evaluate([line(1, "09-01", "NEFT VINOD RENT", debit=40000)])
    assert "FLAG_TDS_CHECK" not in codes(f, 1)
    hist = [line(i, f"0{i}-05", "NEFT SHARMA LABOUR CONTRACT", debit=25000) for i in range(4, 8)]
    f = engine.evaluate([line(20, "09-05", "NEFT SHARMA LABOUR CONTRACT", debit=25000)], hist)
    assert "FLAG_TDS_CHECK" in codes(f, 20)               # 1.25 lakh in the year > 1 lakh
    f = engine.evaluate([line(1, "09-01", "SB INTEREST CREDIT", credit=20000)])
    assert codes(f, 1) == set()


def test_rcm_personal_emi_capex_duplicate():
    f = engine.evaluate([
        line(1, "09-01", "NEFT ABC ROADWAYS FREIGHT", debit=8000),
        line(2, "09-02", "UPI/SWIGGY/swiggy@icici", debit=800),
        line(3, "09-05", "ACH D BAJAJ FIN EMI", debit=12000),
        line(4, "09-06", "NEFT CROMA LAPTOP", debit=65000),
        line(5, "09-10", "NEFT MEHTA ENTERPRISES", debit=10000),
        line(6, "09-14", "NEFT MEHTA ENTERPRISES", debit=10000),
        line(7, "09-30", "NEFT MEHTA ENTERPRISES", debit=10000),
    ])
    assert "FLAG_GST_RCM" in codes(f, 1)
    assert "FLAG_DRAWINGS_PERSONAL" in codes(f, 2)
    assert "FLAG_EMI_SPLIT" in codes(f, 3)
    assert "FLAG_CAPEX_CHECK" in codes(f, 4)
    assert "FLAG_DUPLICATE_TXN" in codes(f, 5) and "FLAG_DUPLICATE_TXN" in codes(f, 6)
    assert "FLAG_DUPLICATE_TXN" not in codes(f, 7)        # 16 days later: not a duplicate


def test_flags_saved_and_closed_with_reason(tmp_path, vault):
    conn = db.connect(tmp_path / "t.db")
    cid = workflow.add_client(conn, vault, f"C{uuid.uuid4().hex[:6]}", "X")
    csv = ("Opening Balance,100000.00\n"
           "Date,Narration,Debit,Credit,Balance\n"
           "01/09/2026,CASH WDL,15000,,85000\n"
           "02/09/2026,NEFT VINOD RENT,60000,,25000\n").encode()
    conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, 'HDFC Bank', 'Bank Accounts')", (cid,))
    sid, data = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "s.csv", csv)
    assert data.passed, data.issues
    workflow.classify_statement(conn, None, sid)
    flags = conn.execute("SELECT * FROM audit_flags ORDER BY id").fetchall()
    assert {f["code"] for f in flags} >= {"FLAG_CASH_40A3", "FLAG_TDS_CHECK"}
    assert engine.run_for_statement(conn, sid) == 0      # re-run adds no duplicates
    with pytest.raises(ValueError):
        engine.close_flag(conn, flags[0]["id"], "dismissed", PARTNER, "")
    with pytest.raises(PermissionError):
        engine.close_flag(conn, flags[0]["id"], "dismissed", VIEWER, "petty cash to many staff")
    engine.close_flag(conn, flags[0]["id"], "dismissed", PARTNER, "petty cash to many staff")
    row = conn.execute("SELECT * FROM audit_flags WHERE id = ?", (flags[0]["id"],)).fetchone()
    assert row["status"] == "dismissed" and row["closed_by"] == "ganesh"
    assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'FLAG_DISMISS'").fetchone()[0] == 1


# ---------------------------------------------------------------- grouped questions
def test_repeated_upi_payee_becomes_one_question():
    a = {"id": 1, "narration": "UPI/1/RAJU/raju@ybl/x", "debit": 500.0, "credit": 0.0}
    b = {"id": 2, "narration": "UPI/2/RAJU K/raju@ybl/y", "debit": 700.0, "credit": 0.0}
    c = {"id": 3, "narration": "UPI/3/RAJU K/raju@ybl/y", "debit": 0.0, "credit": 700.0}
    assert suspense.group_key(a) == suspense.group_key(b) != suspense.group_key(c)


def test_answer_sheet_reads_only_answer_columns():
    q = {"q": {"id": 7, "question": "What was this for?", "answer": None},
         "items": [{"id": 1, "txn_date": "2026-09-01", "narration": "UPI/raju@ybl", "debit": 500.0, "credit": 0.0,
                    "reference": "", "bank_ledger": "HDFC Bank"}]}
    raw = suspense.question_sheet([q], "Demo")
    wb = load_workbook(io.BytesIO(raw))
    ws = wb["Please answer"]
    assert ws.protection.sheet
    ws.cell(4, 8).value = "tea and snacks"
    ws.cell(4, 9).value = "Raju tea stall"
    buf = io.BytesIO()
    wb.save(buf)
    assert suspense.read_answer_sheet(buf.getvalue()) == {7: "tea and snacks | Raju tea stall"}


def test_narration_cannot_become_excel_formula():
    q = {"q": {"id": 1, "question": "=1+1", "answer": None},
         "items": [{"id": 1, "txn_date": "2026-09-01", "narration": '=HYPERLINK("http://x","click")',
                    "debit": 5.0, "credit": 0.0, "reference": "", "bank_ledger": "HDFC Bank"}]}
    wb = load_workbook(io.BytesIO(suspense.question_sheet([q], "=cmd")))
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                assert c.data_type != "f", (ws.title, c.coordinate, c.value)
