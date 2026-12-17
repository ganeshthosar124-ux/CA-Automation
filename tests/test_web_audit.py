"""Audit reports on a made-up company. The stand-in Tally refuses anything that is not a read."""
from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
from datetime import date
from xml.sax.saxutils import escape, quoteattr

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from caoffice.core import db
from caoffice.plugins.audit import reports
from caoffice.security import auth as security
from caoffice.tally_connector.books import read_books
from caoffice.tally_connector.client import TallyClient, TallyError
from caoffice.ui import web

COMPANY = "Dummy & Sons"
GROUPS = {"Site Costs": "Direct Expenses", "Staff Creditors": "Sundry Creditors", "Unsecured Loans": "Loans (Liability)"}
# name: (group, opening Dr+ in rupees, PAN, GSTIN, GST type)
LEDGERS = {
    "Cash": ("Cash-in-Hand", 50000), "HDFC": ("Bank Accounts", 900000), "Purchase": ("Purchase Accounts", 0),
    "Sales": ("Sales Accounts", 0), "Labour Contract": ("Site Costs", 0), "Audit Fee": ("Indirect Expenses", 0),
    "Office Rent": ("Indirect Expenses", 0), "Tea": ("Indirect Expenses", 0), "Freight": ("Direct Expenses", 0),
    "Ravi Contractor": ("Staff Creditors", 0, "ABCPR1234F", "", ""), "Dummy CA": ("Sundry Creditors", 0, "", "", ""),
    "Steel Co": ("Sundry Creditors", -10000, "ABCCS1234F", "27ABCCS1234F1Z5", "Regular"),
    "Old Party": ("Sundry Debtors", 7000), "Buyer": ("Sundry Debtors", 0), "Uncle Loan": ("Unsecured Loans", -15000),
    "TDS 194C": ("Duties & Taxes", 0), "TDS Payable": ("Duties & Taxes", 0), "Input CGST": ("Duties & Taxes", 0),
    "Suspense": ("Suspense A/c", 0), "Capital": ("Capital Account", -932000)}
# (date, type, number, narration, {ledger: rupees, debit plus})
VOUCHERS = [
    ("20250410", "Journal", "1", "work done", {"Labour Contract": 150000, "Ravi Contractor": -150000}),
    ("20250411", "Journal", "2", "tds", {"Ravi Contractor": 1000, "TDS 194C": -1000}),
    ("20250415", "Journal", "3", "", {"Audit Fee": 60000, "Dummy CA": -54000, "TDS Payable": -6000}),
    ("20250505", "Payment", "1", "part 1", {"Steel Co": 6000, "Cash": -6000}),
    ("20250505", "Payment", "2", "part 2", {"Steel Co": 5000, "Cash": -5000}),
    ("20250506", "Payment", "3", "exactly the limit", {"Tea": 10000, "Cash": -10000}),
    ("20250507", "Payment", "4", "lorry", {"Freight": 30000, "Cash": -30000}),
    ("20250601", "Receipt", "1", "hand loan", {"Cash": 5000, "Uncle Loan": -5000}),
    ("20250602", "Receipt", "2", "by cheque", {"HDFC": 90000, "Uncle Loan": -90000}),
    ("20250701", "Receipt", "3", "cash sale", {"Cash": 200000, "Buyer": -200000}),
    ("20250702", "Receipt", "3", "same number", {"HDFC": 100, "Buyer": -100}),
    ("20250801", "Payment", "5", "rent", {"Office Rent": 60000, "HDFC": -60000}),
    ("20250901", "Payment", "6", "tds paid", {"TDS 194C": 1000, "HDFC": -1000}),
    ("20250902", "Payment", "7", "unknown", {"Suspense": 500, "HDFC": -500}),
]
ITEM_INVOICE = ('<VOUCHER VCHTYPE="Purchase"><DATE>20250610</DATE><MASTERID>900</MASTERID><VOUCHERNUMBER>P1</VOUCHERNUMBER>'
                '<VOUCHERTYPENAME>Purchase</VOUCHERTYPENAME>'
                '<ALLLEDGERENTRIES.LIST><LEDGERNAME>Steel Co</LEDGERNAME><AMOUNT>1090.00</AMOUNT></ALLLEDGERENTRIES.LIST>'
                '<ALLLEDGERENTRIES.LIST><LEDGERNAME>Input CGST</LEDGERNAME><AMOUNT>-90.00</AMOUNT></ALLLEDGERENTRIES.LIST>'
                '<ALLINVENTORYENTRIES.LIST><ACCOUNTINGALLOCATIONS.LIST><LEDGERNAME>Purchase</LEDGERNAME>'
                '<AMOUNT>-1000.00</AMOUNT></ACCOUNTINGALLOCATIONS.LIST></ALLINVENTORYENTRIES.LIST></VOUCHER>')


class ReadOnlyTally(TallyClient):
    skip = ""                                            # leave out one voucher number, to test the proof

    def __init__(self):
        super().__init__("http://localhost:9000")
        self.asked = []

    def _post(self, body):
        assert "<TALLYREQUEST>Export</TALLYREQUEST>" in body and "Import" not in body, "the audit must only read"
        self.asked.append(body)
        if "OpenCompanies" in body:
            return ET.fromstring(f"<E><COMPANY NAME={quoteattr(COMPANY)}/></E>")
        if "AuditGroups" in body:
            return ET.fromstring("<E>" + "".join(f"<GROUP NAME={quoteattr(g)}><PARENT>{escape(p)}</PARENT></GROUP>"
                                                 for g, p in GROUPS.items()) + "</E>")
        if "AuditLedgers" in body:
            closing = {n: x[1] for n, x in LEDGERS.items()}
            for *_, lines in VOUCHERS:
                for n, a in lines.items():
                    closing[n] += a
            for n, a in (("Steel Co", -1090), ("Input CGST", 90), ("Purchase", 1000)):
                closing[n] += a
            out = ""
            for n, x in LEDGERS.items():
                pan, gstin, kind = x[2:] if len(x) > 2 else ("", "", "")
                out += (f"<LEDGER NAME={quoteattr(n)}><PARENT>{escape(x[0])}</PARENT><INCOMETAXNUMBER>{pan}</INCOMETAXNUMBER>"
                        f"<PARTYGSTIN>{gstin}</PARTYGSTIN><GSTREGISTRATIONTYPE>{kind}</GSTREGISTRATIONTYPE>"
                        f"<OPENINGBALANCE>{-x[1]}.00</OPENINGBALANCE><CLOSINGBALANCE>{-closing[n]}.00</CLOSINGBALANCE></LEDGER>")
            return ET.fromstring(f"<E>{out}</E>")
        # Like some Tally releases, this one ignores the dates and always sends everything.
        out = ITEM_INVOICE
        for i, (day, kind, no, text, lines) in enumerate(VOUCHERS, 1):
            if f"{kind}{no}" == self.skip:
                continue
            entries = "".join(f"<{t}><LEDGERNAME>{n}</LEDGERNAME><AMOUNT>{-a}.00</AMOUNT></{t}>"
                              for t in ("ALLLEDGERENTRIES.LIST", "LEDGERENTRIES.LIST") for n, a in lines.items())
            out += (f"<VOUCHER><DATE>{day}</DATE><MASTERID>{i}</MASTERID><VOUCHERNUMBER>{no}</VOUCHERNUMBER>"
                    f"<VOUCHERTYPENAME>{kind}</VOUCHERTYPENAME><NARRATION>{text}</NARRATION>{entries}</VOUCHER>")
        out += "<VOUCHER><DATE>20250410</DATE><MASTERID>999</MASTERID><ISCANCELLED>Yes</ISCANCELLED></VOUCHER>"
        return ET.fromstring(f"<E>{out}</E>")


@pytest.fixture(scope="module")
def books():
    return read_books(ReadOnlyTally(), COMPANY, date(2025, 4, 1), date(2026, 3, 31))


def test_books_are_complete_and_proved(books):
    assert books.warnings == [] and len(books.entries) == 15          # no doubles, no cancelled voucher
    assert books.main("Labour Contract") == "Direct Expenses"         # through the client's own group
    tb = reports.trial_balance(books)["rows"]
    assert round(sum(r[3] for r in tb), 2) == 0 and round(sum(r[6] for r in tb), 2) == 0
    assert sum(r[4] for r in tb) == sum(r[5] for r in tb)


def test_missing_voucher_is_noticed():
    tally = ReadOnlyTally()
    tally.skip = "Payment5"
    b = read_books(tally, COMPANY, date(2025, 4, 1), date(2026, 3, 31))
    assert "2 ledger(s) do not agree" in b.warnings[0] and "Office Rent" in b.warnings[0]


def test_company_must_be_open():
    with pytest.raises(TallyError, match="not open"):
        read_books(ReadOnlyTally(), "Other", date(2025, 4, 1), date(2026, 3, 31))


def test_cash_reports(books):
    # 6,000 + 5,000 to one party in a day is over. Exactly 10,000 is not. A transporter may get 35,000.
    assert [(r[1], r[4]) for r in reports.cash_payments(books)["rows"]] == [("Steel Co", 11000)]
    assert [(r[1], r[4]) for r in reports.cash_receipts(books)["rows"]] == [("Buyer", 200000)]
    # Only 5,000 in cash, but 15,000 was already owed, so it reaches the 20,000 limit. The cheque is fine.
    assert [(r[3], r[4], r[5], r[6], r[7]) for r in reports.cash_loans(books)["rows"]] == \
        [("Uncle Loan", "taken (269SS)", "cash", 5000, 15000)]
    # 50,000 - 11,000 - 10,000 - 30,000 = -1,000 on 7 May; 5,000 comes in on 1 June
    assert reports.negative_cash(books)["rows"] == [["2025-05-07", "Cash", -1000.0]]


def test_tds(books):
    rows = {r[0]: r for r in reports.tds(books)["rows"]}
    ravi = rows["Ravi Contractor"]                                    # individual PAN: 1% of 1,50,000
    assert ravi[2:10] == ["194C contractor", 150000, 150000, 1, 1500, 1000, 500, "Short"]
    ca = rows["Dummy CA"]
    assert ca[6:10] == [6000, 6000, 0, "OK"] and "no PAN" in ca[10]
    assert rows["(paid direct) Office Rent"][6:10] == [6000, 0, 6000, "Short"]
    assert len(rows) == 3


def test_other_reports(books):
    assert [(r[2], r[6]) for r in reports.journals(books)["rows"]] == [("1", "round amount"), ("3", "no narration, round amount")]
    assert [r[2] for r in reports.vouchers(books)["rows"]] == ["3"]
    why = {r[0]: r[3] for r in reports.balance_checks(books)["rows"]}
    assert "old balance" in why["Old Party"] and "suspense" in why["Suspense"] and "credit balance" in why["Buyer"]
    c44 = {r[0]: r for r in reports.clause44(books)["rows"]}
    assert c44["Purchase"][3] == 1000 and c44["Labour Contract"][5] == 150000 and c44["Office Rent"][6] == 60000
    assert c44["Total"][2] == 150000 + 60000 + 60000 + 10000 + 30000 + 1000
    assert "May 2025" in {r[0]: r for r in reports.variance(books)["rows"]}["Freight"][-1]


def test_screens(vault, monkeypatch):
    monkeypatch.setattr(web, "tally", ReadOnlyTally)
    with db.session() as conn:
        security.create_user(conn, "auditpartner", "Audit Partner", "partner", "Partner2026!x", actor="t", must_change=False)
        ids = [conn.execute("INSERT INTO clients (code, name, tally_company) VALUES (?, ?, ?)",
                            (f"A{n}", f"Audit Client {n}", COMPANY)).lastrowid for n in (1, 2)]
    c = TestClient(web.app)
    c.post("/login", data={"username": "auditpartner", "password": "Partner2026!x"})
    url = f"/client/{ids[0]}/audit"
    token = re.search(r'name="csrf" value="([^"]+)"', c.get(url).text).group(1)
    period = {"from_date": "2025-04-01", "to_date": "2026-03-31"}
    assert c.post(url, data=period).status_code == 403                # no form token
    r = c.post(url, data={**period, "csrf": token})
    assert "Audit reports ready" in r.text and "15 vouchers" in r.text
    rid = re.search(r"/audit/(\d+)/excel", r.text).group(1)
    for key in re.findall(r"\?show=(\w+)", r.text):
        assert c.get(f"{url}/{rid}?show={key}").status_code == 200
    assert "Ravi Contractor" in c.get(f"{url}/{rid}?show=tds").text
    book = load_workbook(io.BytesIO(c.get(f"{url}/{rid}/excel").content))
    assert len(book.sheetnames) == 14 and "Loans clause 31" in book.sheetnames
    assert c.get(f"/client/{ids[1]}/audit/{rid}").status_code == 404
    r = c.post(url, data={"from_date": "2025-04-01", "to_date": "2026-04-30", "csrf": token})
    assert "one financial year" in r.text
