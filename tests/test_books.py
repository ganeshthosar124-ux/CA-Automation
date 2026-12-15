"""End-to-end bookkeeping tests with a fake Tally server and a fake local AI: no real books are touched."""
from __future__ import annotations

import io
import re
import threading
from xml.sax.saxutils import escape
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pandas as pd
import pytest
from openpyxl import load_workbook

from caoffice.core import db
from caoffice.ai_engine import classify
from caoffice.parsers import statements
from caoffice.plugins.bookkeeping import suspense
from caoffice.plugins.bookkeeping import workflow
from caoffice.plugins.bookkeeping.suspense import Resolution, Resolutions
from caoffice.ai_engine.classify import AIChoice, AIChoices
from caoffice.tally_connector.client import LedgerLine, TallyClient, Voucher
from caoffice.security.auth import User

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)
STAFF = User(2, "ravi", "Ravi", "staff", False)

LEDGERS = [
    ("HDFC Bank", "Bank Accounts"), ("SBI Current", "Bank Accounts"), ("Rent", "Indirect Expenses"),
    ("Bank Charges", "Indirect Expenses"), ("Rajesh Traders", "Sundry Creditors"),
    ("Mehta Enterprises", "Sundry Debtors"), ("Salary", "Indirect Expenses"), ("Office Expenses", "Indirect Expenses"),
]


# ---------------------------------------------------------------- fake Tally
class FakeTally(BaseHTTPRequestHandler):
    """A small stateful stand-in for TallyPrime's XML server: it keeps the ledgers and vouchers it is
    sent, gives each voucher a MASTERID, treats a repeated REMOTEID as an alteration (like Tally),
    and answers the collections the tool asks for."""
    received: list[str] = []
    ledgers: dict[str, str] = {}
    vouchers: dict[str, dict] = {}      # remote id -> voucher
    next_id = 100
    books_from = "20260401"
    openings: dict[str, float] = {}         # extra opening balances set by a test (Tally sign: debit negative)

    @classmethod
    def reset(cls):
        cls.received = []
        cls.ledgers = dict(LEDGERS)
        cls.vouchers = {}
        cls.next_id = 100
        cls.openings = {}

    def log_message(self, *a):  # silence
        pass

    def _vouchers_between(self, body):
        f = re.search(r"<SVFROMDATE>(\d+)</SVFROMDATE>", body)
        t = re.search(r"<SVTODATE>(\d+)</SVTODATE>", body)
        lo, hi = (f.group(1) if f else "0"), (t.group(1) if t else "99999999")
        return [v for v in FakeTally.vouchers.values() if lo <= v["date"] <= hi]

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        FakeTally.received.append(body)
        if "<ID>OpenCompanies</ID>" in body:
            out = '<ENVELOPE><BODY><DATA><COLLECTION><COMPANY NAME="Demo Pvt Ltd"><NAME>Demo Pvt Ltd</NAME></COMPANY></COLLECTION></DATA></BODY></ENVELOPE>'
        elif "<ID>CompanyInfo</ID>" in body:
            out = (f'<ENVELOPE><COMPANY NAME="Demo Pvt Ltd"><STARTINGFROM>{self.books_from}</STARTINGFROM>'
                   f'<BOOKSFROM>{self.books_from}</BOOKSFROM></COMPANY></ENVELOPE>')
        elif "<ID>GroupList</ID>" in body:
            groups = ["Indirect Expenses", "Sundry Creditors", "Sundry Debtors", "Bank Accounts", "Suspense A/c"]
            out = "<ENVELOPE>" + "".join(f'<GROUP NAME="{g}"/>' for g in groups) + "</ENVELOPE>"
        elif "<ID>VchTypeList</ID>" in body:
            out = "<ENVELOPE>" + "".join(f'<VOUCHERTYPE NAME="{t}"/>' for t in ("Payment", "Receipt", "Contra", "Journal")) + "</ENVELOPE>"
        elif "<ID>LedgerList</ID>" in body:
            items = "".join(f'<LEDGER NAME="{escape(n)}"><PARENT>{p}</PARENT></LEDGER>' for n, p in FakeTally.ledgers.items())
            out = f"<ENVELOPE><BODY><DATA><COLLECTION>{items}</COLLECTION></DATA></BODY></ENVELOPE>"
        elif "<ID>LedgerBalances</ID>" in body:
            bal: dict[str, float] = {}
            for v in self._vouchers_between(body):
                for name, amt in v["lines"]:
                    bal[name] = bal.get(name, 0.0) + amt
            opening = {"HDFC Bank": -100000.0}           # opening Dr 1,00,000 (debit is negative in Tally)
            opening.update(FakeTally.openings)
            items = "".join(f'<LEDGER NAME="{escape(n)}"><CLOSINGBALANCE>{bal.get(n, 0.0) + opening.get(n, 0.0):.2f}'
                            f'</CLOSINGBALANCE><OPENINGBALANCE>{opening.get(n, 0.0):.2f}</OPENINGBALANCE></LEDGER>'
                            for n in FakeTally.ledgers)
            out = f"<ENVELOPE>{items}</ENVELOPE>"
        elif "<ID>VchIndex</ID>" in body:
            items = "".join(f'<VOUCHER><DATE>{v["date"]}</DATE><MASTERID>{v["id"]}</MASTERID><VOUCHERNUMBER>{v["id"] - 99}'
                            f'</VOUCHERNUMBER><VOUCHERTYPENAME>{v["type"]}</VOUCHERTYPENAME><NARRATION>{v["narration"]}'
                            f'</NARRATION></VOUCHER>' for v in self._vouchers_between(body))
            out = f"<ENVELOPE>{items}</ENVELOPE>"
        elif "<ID>VchHistory</ID>" in body:
            vch = []
            for i in range(3):
                vch.append(
                    '<VOUCHER VCHTYPE="Payment"><DATE>2026080' + str(i + 1) + '</DATE><VOUCHERTYPENAME>Payment</VOUCHERTYPENAME>'
                    '<NARRATION>NEFT/RAJESH TRADERS/INV ' + str(100 + i) + '</NARRATION>'
                    '<ALLLEDGERENTRIES.LIST><LEDGERNAME>Rajesh Traders</LEDGERNAME><AMOUNT>-5000.00</AMOUNT></ALLLEDGERENTRIES.LIST>'
                    '<ALLLEDGERENTRIES.LIST><LEDGERNAME>HDFC Bank</LEDGERNAME><AMOUNT>5000.00</AMOUNT></ALLLEDGERENTRIES.LIST></VOUCHER>')
            out = f"<ENVELOPE><BODY><DATA><COLLECTION>{''.join(vch)}</COLLECTION></DATA></BODY></ENVELOPE>"
        elif "Import Data" in body:
            created = altered = 0
            for name, parent in re.findall(r'<LEDGER NAME="(.*?)" ACTION="Create"><NAME>.*?</NAME><PARENT>(.*?)</PARENT>', body):
                FakeTally.ledgers[name.replace("&amp;", "&")] = parent
                created += 1
            last = 0
            for m in re.finditer(r"<VOUCHER( REMOTEID=\"(.*?)\")? VCHTYPE=\"(.*?)\".*?<DATE>(\d+)</DATE>.*?"
                                 r"<NARRATION>(.*?)</NARRATION>(.*?)</VOUCHER>", body, re.S):
                lines = [(n.replace("&amp;", "&"), float(a)) for n, a in
                         re.findall(r"<LEDGERNAME>(.*?)</LEDGERNAME>.*?<AMOUNT>(.*?)</AMOUNT>", m.group(6))]
                bad = [n for n, _ in lines if n not in FakeTally.ledgers]
                if bad:
                    out = (f"<RESPONSE><CREATED>0</CREATED><ALTERED>0</ALTERED><ERRORS>1</ERRORS>"
                           f"<LINEERROR>Ledger '{bad[0]}' does not exist!</LINEERROR></RESPONSE>")
                    break
                rid = m.group(2) or f"anon{len(FakeTally.vouchers)}"
                if rid in FakeTally.vouchers:
                    vid = FakeTally.vouchers[rid]["id"]
                    altered += 1
                else:
                    vid = FakeTally.next_id
                    FakeTally.next_id += 1
                    created += 1
                FakeTally.vouchers[rid] = {"id": vid, "type": m.group(3), "date": m.group(4),
                                           "narration": m.group(5), "lines": lines}
                last = vid
            else:
                out = (f"<RESPONSE><CREATED>{created}</CREATED><ALTERED>{altered}</ALTERED><LASTVCHID>{last}</LASTVCHID>"
                       f"<ERRORS>0</ERRORS><EXCEPTIONS>0</EXCEPTIONS></RESPONSE>")
        else:
            out = "<RESPONSE>unknown</RESPONSE>"
        data = out.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def tally_url():
    FakeTally.reset()
    server = HTTPServer(("127.0.0.1", 0), FakeTally)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


# ---------------------------------------------------------------- fake local AI
class FakeLLM:
    def __init__(self):
        self.calls = []

    def extract(self, schema, system, content, effort="medium"):
        text = " ".join(c.get("text", "") for c in content if c.get("type") == "text")
        self.calls.append(schema.__name__)
        if schema is AIChoices:
            choices = []
            for line_id, narration in re.findall(r"^(\d+): .*?\| (.*)$", text, re.M):
                def ch(ledger, conf, why, ask=False, q=""):
                    return AIChoice(line_id=int(line_id), voucher_type="Payment", suggested_ledger=ledger,
                                    confidence_score=conf, reasoning=why, needs_client_query=ask, draft_client_question=q)
                if "CHRG" in narration or "CHARGES" in narration:
                    choices.append(ch("Bank Charges", 0.95, "bank charge"))
                elif "MEHTA" in narration:
                    choices.append(ch("Mehta Enterprises", 0.92, "customer named"))
                else:
                    choices.append(ch("Suspense A/c", 0.2, "unclear", True, "What was this payment for?"))
            return AIChoices(choices=choices)
        if schema is Resolutions:
            refs = [int(x) for x in re.findall(r"^Q(\d+):", text, re.M)]
            items = []
            for ref in refs:
                if "stationery" in text.lower() and ref == refs[0]:
                    items.append(Resolution(ref=ref, client_said="printing and stationery", ledger=None,
                                            new_ledger_name="Printing & Stationery", new_ledger_group="Indirect Expenses",
                                            confidence=0.9))
                elif "rent" in text.lower() and ref == refs[-1]:
                    items.append(Resolution(ref=ref, client_said="office rent", ledger="Rent", confidence=0.95))
            return Resolutions(items=items, unanswered_refs=[r for r in refs if r not in {i.ref for i in items}])
        raise AssertionError(f"unexpected schema {schema}")


# ---------------------------------------------------------------- statement files
def hdfc_like_excel(path: Path) -> Path:
    rows = [
        ["HDFC BANK Ltd.", None, None, None, None, None, None],
        ["Statement of account", None, None, None, None, None, None],
        [None] * 7,
        ["Date", "Narration", "Chq./Ref.No.", "Value Dt", "Withdrawal Amt.", "Deposit Amt.", "Closing Balance"],
        ["01/09/26", "NEFT/RAJESH TRADERS/INV 210", "N123", "01/09/26", "5,000.00", None, "95,000.00"],
        ["02/09/26", "UPI/412398/MEHTA ENTERPRISES/mehta@okaxis", "U1", "02/09/26", None, "20,000.00", "1,15,000.00"],
        ["03/09/26", "SMS CHRG FOR QTR", "", "03/09/26", "17.70", None, "1,14,982.30"],
        ["05/09/26", "UPI/998877/PAYMENT FROM PHONE", "U2", "05/09/26", "2,500.00", None, "1,12,482.30"],
        ["07/09/26", "IMPS/556677/CASH DEP", "I9", "07/09/26", None, "10,000.00", "1,22,482.30"],
        [None] * 7,
        ["STATEMENT SUMMARY", None, None, None, None, None, None],
        ["Opening Balance", "Dr Count", "Cr Count", "Debits", "Credits", "Closing Bal", None],
        ["1,00,000.00", "3", "2", "7,517.70", "30,000.00", "1,22,482.30", None],
    ]
    pd.DataFrame(rows).to_excel(path, header=False, index=False)
    return path


def test_parse_hdfc_like_excel(tmp_path):
    data = statements.read_statement(hdfc_like_excel(tmp_path / "hdfc.xlsx"), llm=None)
    assert len(data.txns) == 5
    assert data.balance_check == "ok"
    assert data.opening_balance == 100000.0
    assert data.txns[0].debit == 5000.0 and data.txns[1].credit == 20000.0
    assert data.txns[0].txn_date == date(2026, 9, 1)


def test_parse_csv_single_amount_newest_first(tmp_path):
    csv = (
        "Account statement\n\n"
        "Txn Date,Description,Amount,Dr/Cr,Balance\n"
        "03-Sep-2026,BY TRANSFER MEHTA,1000.00,CR,12000.00\n"
        "02-Sep-2026,TO CHQ 445 RENT,9000.00,DR,11000.00\n"
        "01-Sep-2026,OPENING DEPOSIT,20000.00,CR,20000.00\n"
    )
    p = tmp_path / "sbi.csv"
    p.write_text(csv)
    data = statements.read_statement(p, llm=None)
    assert [t.txn_date.day for t in data.txns] == [1, 2, 3]   # reordered oldest first
    assert data.balance_check == "ok"
    assert data.txns[1].debit == 9000.0


def test_balance_mismatch_is_reported(tmp_path):
    csv = ("Date,Narration,Debit,Credit,Balance\n"
           "01/09/2026,A,100,,900\n02/09/2026,B,100,,700\n")
    p = tmp_path / "bad.csv"
    p.write_text(csv)
    data = statements.read_statement(p, llm=None)
    assert data.balance_check.startswith("HALTED") and not data.passed
    assert any(i.source_row == 3 and "should be 800.00" in i.problem for i in data.issues)


def test_narration_key():
    assert classify.narration_key("UPI/412345678901/RAJESH TRADERS/rajesh@okhdfcbank/Payment") == "rajesh traders"
    assert classify.narration_key("NEFT/RAJESH TRADERS/INV 100") == "rajesh traders inv"


def test_voucher_xml_balances():
    v = Voucher("Payment", date(2026, 9, 1), "rent & co", [LedgerLine("Rent", -100), LedgerLine("HDFC Bank", 100)])
    xml = TallyClient.voucher_xml(v)
    assert "<ISDEEMEDPOSITIVE>Yes</ISDEEMEDPOSITIVE><AMOUNT>-100.00</AMOUNT>" in xml
    assert "rent &amp; co" in xml
    with pytest.raises(ValueError):
        TallyClient.voucher_xml(Voucher("Payment", date(2026, 9, 1), "x", [LedgerLine("Rent", -100), LedgerLine("HDFC Bank", 90)]))


def test_full_bookkeeping_cycle(tmp_path, tally_url, vault):
    conn = db.connect(tmp_path / "t.db")
    tally = TallyClient(tally_url)
    llm = FakeLLM()
    assert tally.companies() == ["Demo Pvt Ltd"]

    cid = workflow.add_client(conn, vault, "Demo", "Demo Pvt Ltd", pdf_passwords=["ABCD1234"])
    client = workflow.get_client(conn, cid)
    assert "ABCD1234" not in client["pdf_passwords"]                 # stored encrypted
    assert workflow.pdf_passwords(vault, client) == ["ABCD1234"]
    assert workflow.sync_ledgers(conn, tally, cid) == len(LEDGERS)
    assert workflow.learn_history(conn, tally, cid, "HDFC Bank") >= 1

    raw = hdfc_like_excel(tmp_path / "s.xlsx").read_bytes()
    sid, data = workflow.import_statement(conn, vault, llm, cid, "HDFC Bank", "s.xlsx", raw, actor="ravi")
    counts = workflow.classify_statement(conn, llm, sid)
    # Rajesh from history; SMS charges as a bank entry (no AI needed); Mehta by AI; two unclear lines to Suspense.
    assert counts == {"rule": 2, "ai": 1, "suspense": 2}

    # The original file is kept encrypted, never in plain form.
    f = conn.execute("SELECT * FROM documents").fetchone()
    assert (vault.files_dir / f["stored_name"]).read_bytes()[:2] != b"PK"
    assert vault.read(f["stored_name"]) == raw

    # The same file twice is refused; a different file with overlapping lines adds nothing new.
    with pytest.raises(ValueError):
        workflow.import_statement(conn, vault, llm, cid, "HDFC Bank", "s.xlsx", raw)
    assert conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 5

    ids = [r["id"] for r in conn.execute("SELECT id FROM transactions")]
    # Maker-checker: staff cannot approve or post.
    with pytest.raises(workflow.PermissionDenied):
        workflow.approve(conn, ids, STAFF)
    assert workflow.approve(conn, ids, PARTNER) == 5
    assert conn.execute("SELECT DISTINCT approved_by FROM transactions").fetchone()[0] == "ganesh"
    # Approved lines are locked against edits.
    with pytest.raises(ValueError):
        workflow.set_ledger(conn, ids[0], "Rent")
    with pytest.raises(workflow.PermissionDenied):
        workflow.post_approved(conn, tally, cid, STAFF)
    result = workflow.post_approved(conn, tally, cid, PARTNER)
    assert result.created == 5 and result.errors == 0
    posted = FakeTally.received[-1]
    assert "<SVCURRENTCOMPANY>Demo Pvt Ltd</SVCURRENTCOMPANY>" in posted

    sheet, message, n = workflow.suspense_pack(conn, cid)
    assert n == 2 and "Q" in message
    wb = load_workbook(io.BytesIO(sheet))
    ws = wb["Please answer"]
    assert ws.protection.sheet                                      # client can only type answers
    assert not ws.cell(4, 8).protection.locked and ws.cell(4, 1).protection.locked
    qnos = [ws.cell(r, 1).value for r in range(4, ws.max_row + 1) if isinstance(ws.cell(r, 1).value, int)]
    assert len(qnos) == 2
    ws.cell(4, 8).value = "bought stationery"
    ws.cell(5, 8).value = "office rent September"
    buf = io.BytesIO()
    wb.save(buf)

    res = workflow.record_answers(conn, llm, cid, buf.getvalue())
    assert len(res.items) == 2
    refs = [r["id"] for r in conn.execute("SELECT id FROM transactions WHERE status = 'answered' ORDER BY id")]
    assert len(refs) == 2
    with pytest.raises(ValueError):
        workflow.set_resolved_ledger(conn, refs[1], "No Such Ledger")
    result = workflow.clear_suspense(conn, tally, cid, refs, PARTNER)
    assert result.created == 2, result.messages
    journals = [b for b in FakeTally.received if 'VCHTYPE="Journal"' in b]
    assert journals and "Suspense Account" in journals[-1]
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE status = 'cleared'").fetchone()[0] == 2

    rule = classify.rule_match(conn, cid, "IMPS/556677/CASH DEP", False)
    assert rule is not None

    from caoffice.security import audit_log as audit
    ok, _ = audit.verify(conn)
    assert ok


def test_suspense_clearing_directions():
    row = {"debit": 0.0, "credit": 500.0, "txn_date": "2026-09-01", "narration": "x", "client_answer": "y"}
    v = suspense.clearing_journal(row, "Mehta Enterprises", "Suspense A/c")
    assert [(l.ledger, l.amount) for l in v.lines] == [("Suspense A/c", -500.0), ("Mehta Enterprises", 500.0)]
