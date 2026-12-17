"""Tests for the fixes from the second audit (16 Dec 2026). Each test failed on abb8d83."""
from caoffice.ai_engine.classify import bank_item, learn_from_staff, propose
from caoffice.core import db
from caoffice.tally_connector.client import Ledger

LEDGERS = [Ledger("Bank Charges", "Indirect Expenses"), Ledger("Professional Fees Received", "Indirect Incomes"),
           Ledger("Freight Inward", "Direct Expenses"), Ledger("HDFC Bank", "Bank Accounts")]


# ---------------------------------------------------------------- A1 'charges' rule
def test_a1_customer_receipt_for_professional_charges_is_not_bank_charges():
    assert bank_item("NEFT CR-ABCD0001234-SHARMA TRADERS-PROFESSIONAL CHARGES OCT", False, LEDGERS) is None


def test_a1_supplier_freight_charges_payment_is_not_bank_charges():
    assert bank_item("UPI/412345678901/FREIGHT CHARGES/ramlogistics@okaxis", True, LEDGERS) is None


def test_a1_plain_receipt_mentioning_charges_is_not_bank_charges():
    assert bank_item("BY CLG CHARGES RECOVERED FROM MEHTA", False, LEDGERS) is None


def test_a1_real_bank_charges_still_found_and_reversals_too():
    assert bank_item("SMS CHRG FOR QTR", True, LEDGERS)[0] == "Bank Charges"
    assert bank_item("IMPS CHARGES INCL GST", True, LEDGERS)[0] == "Bank Charges"
    assert bank_item("RVSL AMB CHRG AUG26", False, LEDGERS)[0] == "Bank Charges"


def test_a1_bank_charges_need_a_person_and_party_rule_wins(tmp_path, vault):
    conn = db.connect(tmp_path / "t.db")
    conn.execute("INSERT INTO clients (code, name, tally_company, created_at) VALUES ('C1', 'D', 'D', 'x')")
    cid = conn.execute("SELECT id FROM clients").fetchone()[0]
    led = LEDGERS + [Ledger("Kumar Transport", "Sundry Creditors")]
    # staff booked last month's freight cheque to the transporter; the same narration comes again
    learn_from_staff(conn, cid, "CHQ PAID KUMAR TRANSPORT FREIGHT CHARGES", True, "Kumar Transport")
    lines = [{"id": 1, "date": "2026-09-03", "narration": "SMS CHRG FOR QTR", "debit": 17.7, "credit": 0},
             {"id": 2, "date": "2026-09-04", "narration": "CHQ PAID KUMAR TRANSPORT FREIGHT CHARGES", "debit": 900,
              "credit": 0}]
    p = propose(conn, None, cid, "HDFC Bank", led, lines)
    assert p[1].ledger == "Bank Charges" and p[1].confidence < 0.9          # shown to a person
    assert p[2].ledger == "Kumar Transport"
