"""Tests for the fixes from the second audit (16 Dec 2026). Each test failed on the trial copy (abb8d83), except the two marked as guards, which check that a fix did not break what already worked."""
import pandas as pd
import pytest

from caoffice.ai_engine.classify import bank_item, learn_from_staff, propose
from caoffice.core import db
from caoffice.plugins.bookkeeping import workflow
from caoffice.security.auth import User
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


def test_a1_real_bank_charges_still_found_and_reversals_too():  # guard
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


# ---------------------------------------------------------------- A2 corrected re-upload of a statement on hold

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)
MANAGER = User(3, "shan", "Shan", "manager", False)
STAFF = User(2, "ravi", "Ravi", "staff", False)

ROWS = [
    ["HDFC BANK Ltd.", None, None, None, None, None, None],
    [None] * 7,
    ["Date", "Narration", "Chq./Ref.No.", "Value Dt", "Withdrawal Amt.", "Deposit Amt.", "Closing Balance"],
    ["01/09/26", "NEFT/RAJESH TRADERS/INV 210", "N123", "01/09/26", "5,000.00", None, "95,000.00"],
    ["02/09/26", "UPI/412398/MEHTA ENTERPRISES/mehta@okaxis", "U1", "02/09/26", None, "20,000.00", "1,15,000.00"],
    ["03/09/26", "SMS CHRG FOR QTR", "", "03/09/26", "17.70", None, "1,14,982.30"],
    [None] * 7,
    ["STATEMENT SUMMARY", None, None, None, None, None, None],
    ["Opening Balance", "Dr Count", "Cr Count", "Debits", "Credits", "Closing Bal", None],
    ["1,00,000.00", "2", "1", "5,017.70", "20,000.00", "1,14,982.30", None],
]


def _xlsx(tmp_path, name, rows):
    p = tmp_path / name
    pd.DataFrame(rows).to_excel(p, header=False, index=False)
    return p.read_bytes()


def _client(tmp_path, vault):
    conn = db.connect(tmp_path / "t.db")
    cid = workflow.add_client(conn, vault, "Demo", "Demo Pvt Ltd")
    conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, 'HDFC Bank', 'Bank Accounts')", (cid,))
    return conn, cid


def _misread():
    bad = [r[:] for r in ROWS]
    bad[5] = ["03/09/26", "SMS CHRG FOR QTR", "", "03/09/26", "71.70", None, "1,14,982.30"]
    return bad


def test_a2_corrected_reupload_brings_in_every_line(tmp_path, vault):
    conn, cid = _client(tmp_path, vault)
    sid1, d1 = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "v1.xlsx", _xlsx(tmp_path, "v1.xlsx", _misread()))
    assert not d1.passed
    sid2, d2 = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "v2.xlsx", _xlsx(tmp_path, "v2.xlsx", ROWS))
    assert d2.passed
    new_in_v2 = conn.execute("SELECT COUNT(*) FROM transactions WHERE statement_id = ? AND status = 'needs_review'",
                             (sid2,)).fetchone()[0]
    assert new_in_v2 == 3
    old = conn.execute("SELECT * FROM statements WHERE id = ?", (sid1,)).fetchone()
    assert old["superseded_by"] == sid2
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE status = 'halted'").fetchone()[0] == 0
    # the old statement, with its misread line, can no longer be released by anyone
    with pytest.raises(ValueError):
        workflow.accept_statement(conn, sid1, PARTNER, "bank confirmed the figures by phone")
    with pytest.raises(ValueError):
        workflow.recheck_statement(conn, sid1, "ravi")


def test_a2_a6_held_statement_overlapping_an_earlier_one_can_pass_check_again(tmp_path, vault):
    """A held statement keeps all its lines, so 'Check again' can pass; lines already taken from the
    earlier statement are marked as repeats when it is released, never posted twice."""
    conn, cid = _client(tmp_path, vault)
    first = ROWS[:4] + ROWS[6:8] + [ROWS[8], ["1,00,000.00", "1", "0", "5,000.00", "0.00", "95,000.00", None]]
    sid0, d0 = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "aug.xlsx", _xlsx(tmp_path, "a.xlsx", first))
    assert d0.passed
    sid1, d1 = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "v1.xlsx",
                                         _xlsx(tmp_path, "v1.xlsx", _misread()))
    assert not d1.passed
    lines = conn.execute("SELECT * FROM transactions WHERE statement_id = ? ORDER BY id", (sid1,)).fetchall()
    assert len(lines) == 3                      # nothing dropped while on hold
    workflow.fix_row(conn, lines[2]["id"], 17.70, 0, 114982.30, "ravi", "checked PDF page 1")
    assert workflow.recheck_statement(conn, sid1, "ravi") == []
    st = {r["status"]: r["n"] for r in conn.execute(
        "SELECT status, COUNT(*) n FROM transactions WHERE statement_id = ? GROUP BY status", (sid1,))}
    assert st == {"duplicate": 1, "needs_review": 2}


# ---------------------------------------------------------------- A3 'Approve confident' and second person
def _review_lines(tmp_path, vault):
    conn, cid = _client(tmp_path, vault)
    for n, p in (("Rajesh Traders", "Sundry Creditors"), ("Mehta Enterprises", "Sundry Debtors"),
                 ("Bank Charges", "Indirect Expenses"), ("Sales", "Sales Accounts")):
        conn.execute("INSERT INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)", (cid, n, p))
    sid, d = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "s.xlsx", _xlsx(tmp_path, "s.xlsx", ROWS))
    assert d.passed
    ids = [r[0] for r in conn.execute("SELECT id FROM transactions WHERE statement_id = ? ORDER BY id", (sid,))]
    return conn, cid, ids


def _set(conn, tid, **cols):
    conn.execute(f"UPDATE transactions SET {', '.join(k + ' = ?' for k in cols)} WHERE id = ?", (*cols.values(), tid))


def _bulk(conn, cid):
    return [r["id"] for r in conn.execute("SELECT * FROM transactions WHERE client_id = ? AND status = 'needs_review'",
                                          (cid,)).fetchall() if workflow.bulk_approvable(conn, r)]


def test_a3_approve_confident_takes_only_rule_lines_without_red_flags(tmp_path, vault):
    conn, cid, (a, b, c) = _review_lines(tmp_path, vault)
    _set(conn, a, ledger="Rajesh Traders", voucher_type="Payment", confidence=0.97, source="rule",
         reason="Same party posted to this ledger 5 time(s) before")
    _set(conn, b, ledger="Mehta Enterprises", voucher_type="Receipt", confidence=0.95, source="ai", reason="named")
    _set(conn, c, ledger="Bank Charges", voucher_type="Payment", confidence=0.95, source="rule", reason="bank")
    assert _bulk(conn, cid) == [a, c]
    conn.execute("INSERT INTO audit_flags (transaction_id, code, detail, level) VALUES (?, 'FLAG_TDS_CHECK', 'x', "
                 "'potential')", (a,))
    assert _bulk(conn, cid) == [c]
    _set(conn, c, reason="Small UPI payment (up to Rs 2,000): client's small-payments policy")
    assert _bulk(conn, cid) == []


def test_a3_line_set_by_hand_is_never_bulk_approved_and_needs_a_second_person(tmp_path, vault):
    conn, cid, (a, b, c) = _review_lines(tmp_path, vault)
    workflow.set_ledger(conn, a, "Rajesh Traders", actor="ganesh")
    assert a not in _bulk(conn, cid)
    assert workflow.set_by_same_person(conn, [a], "ganesh") == [a]
    assert workflow.approve(conn, [a], PARTNER) == 0          # ganesh set it, ganesh cannot approve it
    assert workflow.approve(conn, [a], MANAGER) == 1          # a second person can
    workflow.set_ledger(conn, b, "Mehta Enterprises", actor="ravi")
    assert workflow.approve(conn, [b], PARTNER) == 1          # staff prepared, partner approves: normal flow


# ---------------------------------------------------------------- A5 transfer pair when Tally refuses the Contra
def test_a5_transfer_partner_not_marked_posted_when_contra_is_refused(tmp_path, vault, monkeypatch):
    import threading
    from http.server import HTTPServer

    from caoffice.tally_connector.client import ImportResult, TallyClient
    from tests.test_books import FakeTally

    FakeTally.reset()
    server = HTTPServer(("127.0.0.1", 0), FakeTally)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tally = TallyClient(f"http://127.0.0.1:{server.server_port}")
    try:
        conn = db.connect(tmp_path / "t.db")
        cid = workflow.add_client(conn, vault, "T", "Demo Pvt Ltd")
        workflow.sync_ledgers(conn, tally, cid)
        hdfc = b"Opening Balance,10000.00\nDate,Narration,Debit,Credit,Balance\n07/09/2026,TRF TO SBI,10000.00,,0.00\n"
        sbi = b"Opening Balance,0.00\nDate,Narration,Debit,Credit,Balance\n08/09/2026,TRF FROM HDFC,,10000.00,10000.00\n"
        a, _ = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "h.csv", hdfc)
        b, _ = workflow.import_statement(conn, vault, None, cid, "SBI Current", "s.csv", sbi)
        ta = conn.execute("SELECT id FROM transactions WHERE statement_id = ?", (a,)).fetchone()[0]
        tb = conn.execute("SELECT id FROM transactions WHERE statement_id = ?", (b,)).fetchone()[0]
        workflow.set_ledger(conn, ta, "SBI Current", actor="ravi")
        workflow.set_ledger(conn, tb, "HDFC Bank", actor="ravi")
        workflow.approve(conn, [ta, tb], PARTNER)
        FakeTally.openings = {"HDFC Bank": -10000.0, "SBI Current": 0.0}
        real = TallyClient.import_vouchers
        monkeypatch.setattr(TallyClient, "import_vouchers",
                            lambda self, company, vouchers: ImportResult(0, 0, 1, ["Voucher date is out of range"]))
        workflow.post_approved(conn, tally, cid, PARTNER)
        st = {r["id"]: r["status"] for r in conn.execute("SELECT id, status FROM transactions WHERE id IN (?, ?)", (ta, tb))}
        assert st == {ta: "approved", tb: "approved"}           # neither side shows posted with nothing in Tally
        monkeypatch.setattr(TallyClient, "import_vouchers", real)
        before = len(FakeTally.vouchers)
        workflow.post_approved(conn, tally, cid, PARTNER)
        assert len(FakeTally.vouchers) - before == 1
        st = {r["id"]: r["status"] for r in conn.execute("SELECT id, status FROM transactions WHERE id IN (?, ?)", (ta, tb))}
        assert st == {ta: "posted", tb: "posted"}
    finally:
        server.shutdown()


# ---------------------------------------------------------------- A4 'Accept anyway'
def test_a4_statement_whose_balance_does_not_prove_needs_two_approvers(tmp_path, vault):
    conn, cid = _client(tmp_path, vault)
    sid, d = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "v1.xlsx",
                                       _xlsx(tmp_path, "v1.xlsx", _misread()))
    assert not d.passed
    assert workflow.accept_statement(conn, sid, PARTNER, "client confirmed by phone") == "waiting_second"
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE statement_id = ? AND status = 'halted'",
                        (sid,)).fetchone()[0] == 3
    with pytest.raises(ValueError):
        workflow.accept_statement(conn, sid, PARTNER, "client confirmed by phone again")
    assert workflow.accept_statement(conn, sid, MANAGER, "checked the PDF with Ganesh") == "released"
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE statement_id = ? AND status = 'needs_review'",
                        (sid,)).fetchone()[0] == 3


def test_a4_statement_without_balance_column_is_accepted_by_one_approver(tmp_path, vault):
    conn, cid = _client(tmp_path, vault)
    nobal = b"Date,Narration,Debit,Credit\n01/09/2026,NEFT RAJESH,5000,\n02/09/2026,UPI MEHTA,,20000\n"
    sid, d = workflow.import_statement(conn, vault, None, cid, "HDFC Bank", "n.csv", nobal)
    if d.passed:
        pytest.skip("reader passed a statement without balances")
    assert workflow.accept_statement(conn, sid, PARTNER, "no balance column in this bank's export") == "released"


# ---------------------------------------------------------------- S1 office certificate is not an authority
def test_s1_office_certificate_cannot_vouch_for_other_sites():
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from caoffice.security import tls

    cert_file, key_file = tls.cert_paths()
    names, ips = tls._names()
    # an old-style certificate (a certificate authority) for the same names, as made before the fix
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old")])
    now = datetime.now(timezone.utc)
    old = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
           .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=3000))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] +
                                                      [x509.IPAddress(i) for i in ips]), critical=False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
           .sign(key, hashes.SHA256()))
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    cert_file.write_bytes(old.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    tls.ensure_certificate()
    cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign is False


def test_s2_backup_never_writes_the_plain_zip_with_the_master_key_to_disk(tmp_path, vault, monkeypatch):
    import zipfile
    from caoffice.security import backup
    from caoffice.security.vault import load_or_create_key
    written_to = []

    class Spy(zipfile.ZipFile):
        def __init__(self, file, *a, **k):
            written_to.append(file)
            super().__init__(file, *a, **k)

    monkeypatch.setattr(backup.zipfile, "ZipFile", Spy)
    priv = tmp_path / "usb" / "backup_private.pem"
    backup.make_backup_keys(priv, "correct horse battery")
    out = backup.make_backup([tmp_path / "b1"], keep=2)
    writes = [f for f in written_to if isinstance(f, (str, __import__("os").PathLike))]
    assert writes == [], f"a plain zip file was written to disk: {writes}"
    assert load_or_create_key() not in out[0].read_bytes()
    assert "Backup OK" in backup.verify_backup(out[0], priv, "correct horse battery")


def test_s2_backup_spread_over_many_chunks_still_restores(tmp_path, vault, monkeypatch):  # guard
    from caoffice.security import backup
    monkeypatch.setattr(backup, "CHUNK", 1000)       # force dozens of chunks
    vault.store(bytes(range(256)) * 200, "big.pdf")
    priv = tmp_path / "usb" / "backup_private.pem"
    backup.make_backup_keys(priv, "correct horse battery")
    out = backup.make_backup([tmp_path / "b1"], keep=2)
    assert "Backup OK" in backup.verify_backup(out[0], priv, "correct horse battery")


def test_t1_ledger_name_with_a_quote_never_reaches_tally():
    import xml.etree.ElementTree as ET
    from caoffice.tally_connector.client import TallyClient, TallyError
    sent = []
    c = TallyClient.__new__(TallyClient)
    c._post = lambda body: sent.append(body) or ET.fromstring("<R><CREATED>1</CREATED></R>")
    with pytest.raises(TallyError):
        c.create_ledger("Co", 'Rent" ACTION="Alter', "Indirect Expenses")
    assert sent == []
    c.create_ledger("Co", "Rent & <Maintenance>", "Indirect Expenses")     # ordinary odd characters still work
    led = ET.fromstring(sent[0]).find(".//LEDGER")
    assert led.get("NAME") == "Rent & <Maintenance>" and led.get("ACTION") == "Create"
