"""GST reconciliation. All files here are made up, in the layout of the GST portal and of a Tally register."""
from __future__ import annotations

import io
import json
import re
import zipfile
from datetime import date

import pytest
from fastapi.testclient import TestClient
from openpyxl import Workbook, load_workbook

from caoffice.core import db
from caoffice.plugins.gst import readers, recon, service
from caoffice.security import auth as security
from caoffice.ui.web import app

A, B, C = "27AAAAA1111A1Z1", "27BBBBB2222B1Z2", "24CCCCC3333C1Z3"
OWN = "27DDDDD4444D1Z4"


def inv(no, day, taxable, igst=0, cgst=0, sgst=0, **more):
    return {"inum": no, "dt": day, "val": taxable + igst + cgst + sgst, "txval": taxable, "igst": igst, "cgst": cgst,
            "sgst": sgst, "cess": 0, "rev": "N", "itcavl": "Y", "rsn": "", **more}


def file_2b(b2b, period="092026", **sections):
    return json.dumps({"data": {"gstin": OWN, "rtnprd": period, "docdata": {"b2b": b2b, **sections}}}).encode()


def sample_2b():
    return file_2b(
        [{"ctin": A, "trdnm": "Alpha", "inv": [inv("INV/0012", "05-09-2026", 1000, cgst=90, sgst=90),
                                               inv("INV/13", "06-09-2026", 2000, cgst=180, sgst=180),
                                               inv("2026/77", "07-09-2026", 500, cgst=45, sgst=45)]},
         {"ctin": B, "trdnm": "Beta", "inv": [inv("B-9", "10-09-2026", 3000, cgst=270, sgst=270),
                                              inv("B-10", "11-09-2026", 100, cgst=9, sgst=9, rev="Y"),
                                              inv("B-11", "12-09-2026", 400, cgst=36, sgst=36, itcavl="N", rsn="POS")]}],
        cdnr=[{"ctin": A, "trdnm": "Alpha", "nt": [{"ntnum": "CN1", "typ": "C", "dt": "20-09-2026", "val": 118,
                                                    "txval": 100, "igst": 0, "cgst": 9, "sgst": 9, "cess": 0,
                                                    "rev": "N", "itcavl": "Y"}]}],
        impg=[{"boenum": "1"}])


BOOKS = f"""Sharma Traders
Purchase Register,1-Sep-2026 to 30-Sep-2026
Date,Particulars,Voucher Type,Voucher No.,Supplier Invoice No.,Supplier Invoice Date,GSTIN/UIN,Gross Total,Taxable Value,Input CGST 9%,Input SGST 9%,Input IGST 18%,Outstanding
05/09/2026,Alpha,Purchase,1,inv-12,05/09/2026,{A},708,600,54,54,,0
05/09/2026,Alpha,Purchase,1,inv-12,05/09/2026,{A},472,400,36,36,,0
06/09/2026,Alpha,Purchase,2,INV/13,06/09/2026,{A},2260,2000,130,130,,2260
07/09/2026,Alpha,Purchase,3,77,07/09/2026,{A},590,500,45,45,,0
10/09/2026,Beta,Purchase,4,B-9,10/09/2026,,3540,3000,270,270,,0
20/09/2026,Alpha,Debit Note,5,CN1,20/09/2026,{A},118,100,9,9,,0
01/02/2026,Gamma,Purchase,6,G-1,01/02/2026,{C},1180,1000,,,180,590
,Grand Total,,,,,,8868,7600,544,544,180,
""".encode()


def test_2b_matching_and_compliance():
    p, b = readers.read_2b(sample_2b(), "2b.json"), readers.read_books(BOOKS, "pr.csv", "purchase")
    assert p.periods == {"2026-09"} and p.gstins == {OWN}
    assert any("IMPG" in w for w in p.warnings)                    # never dropped in silence
    res = recon.reconcile_2b(p, b, date(2026, 12, 16))
    by = {s: [(r["portal"] or r["books"])["number"] for r in res["rows"] if r["status"] == s] for s in recon.STATUSES}
    assert sorted(by["matched"]) == ["CN1", "INV/0012"]            # two rate rows joined; note is negative
    assert by["differs"] == ["INV/13"]
    assert sorted(by["probable"]) == ["2026/77", "B-9"]            # number differs; GSTIN blank in the books
    assert sorted(by["only_portal"]) == ["B-10", "B-11"] and by["only_books"] == ["G-1"]
    assert sum(x["portal_tax"] for x in res["summary"].values()) == sum(d.tax for d in p.docs)
    assert res["itc_not_available"] == 7200
    c = res["compliance"]
    assert [x["number"] for x in c["rcm"]] == ["B-10"]
    # G-1 is of Feb 2026 (FY 2025-26): last date 30 Nov 2026 is over. B-11 is not eligible, so not listed.
    assert [(x["number"], x["last_date"], x["state"]) for x in c["deadline"]] == [("G-1", "2026-11-30", "expired")]
    # Only G-1 is past 180 days; half is unpaid, so half of the 180 ITC is reversed.
    assert [(x["number"], x["unpaid"], x["reverse"]) for x in c["rule37"]] == [("G-1", 59000, 9000)]


def test_ambiguous_amounts_are_not_paired():
    d = dict(gstin=A, taxable=10000, cgst=900, sgst=900)
    rows = recon.match([readers.Doc(number="X1", **d)], [readers.Doc(number="P", **d), readers.Doc(number="Q", **d)])
    assert sorted(r["status"] for r in rows) == ["only_books", "only_books", "only_portal"]


def test_tax_head_difference_is_reported():
    rows = recon.match([readers.Doc(gstin=A, number="1", taxable=10000, igst=1800)],
                       [readers.Doc(gstin=A, number="1", taxable=10000, cgst=900, sgst=900)])
    assert rows[0]["status"] == "differs" and "tax head" in rows[0]["remark"]


def test_last_claim_date():
    assert recon.last_claim_date("2026-03-31") == date(2026, 11, 30)
    assert recon.last_claim_date("2026-04-01") == date(2027, 11, 30)


def test_amended_invoice_replaces_original():
    aug = readers.read_2b(file_2b([{"ctin": A, "inv": [inv("1", "01-08-2026", 100, cgst=9, sgst=9)]}], "082026"), "a")
    sep = readers.read_2b(file_2b([], b2ba=[{"ctin": A, "inv": [inv("1A", "01-08-2026", 200, cgst=18, sgst=18,
                                                                    oinum="1")]}]), "s")
    kept, notes = recon.apply_amendments(aug.docs + sep.docs)
    assert [d.number for d in kept] == ["1A"] and "1 original" in notes[0]


def test_2b_portal_excel_two_row_heading():
    wb = Workbook()
    wb.active.title = "Read me"
    ws = wb.create_sheet("B2B")
    for row in (["Goods and Services Tax  - GSTR-2B"], [], [],
                ["GSTIN of supplier", "Trade/Legal name", "Invoice Details", None, None, None, "Place of supply",
                 "Supply Attract Reverse Charge", "Taxable Value (₹)", "Tax Amount", None, None, None,
                 "GSTR-1/IFF/GSTR-5 Period", "GSTR-1/IFF/GSTR-5 Filing Date", "ITC Availability", "Reason"],
                [None, None, "Invoice number", "Invoice type", "Invoice Date", "Invoice Value(₹)", None, None, None,
                 "Integrated Tax(₹)", "Central Tax(₹)", "State/UT Tax(₹)", "Cess(₹)"],
                [A, "Alpha", "INV/1", "Regular", "05/09/2026", 1180, "Maharashtra", "No", 1000, 0, 90, 90, 0,
                 "Sep'26", "11/10/2026", "Yes", None]):
        ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    d = readers.read_2b(buf.getvalue(), "2b.xlsx").docs[0]
    assert (d.gstin, d.number, d.date, d.taxable, d.igst, d.cgst, d.sgst, d.cess, d.itc, d.rcm, d.total) == \
        (A, "INV/1", "2026-09-05", 100000, 0, 9000, 9000, 0, "Y", False, 118000)


def item(taxable, i=0, c=0, s=0):
    return [{"num": 1, "itm_det": {"txval": taxable, "rt": 18, "iamt": i, "camt": c, "samt": s, "csamt": 0}}]


def gstr1(period="092026", **more):
    return json.dumps({
        "gstin": OWN, "fp": period,
        "b2b": [{"ctin": A, "inv": [{"inum": "S1", "idt": "02-09-2026", "val": 1180, "rchrg": "N", "inv_typ": "R",
                                     "itms": item(1000, c=90, s=90)},
                                    {"inum": "S2", "idt": "03-09-2026", "val": 500, "rchrg": "N", "inv_typ": "SEWOP",
                                     "itms": item(500)}]}],
        "b2cs": [{"txval": 2000, "iamt": 0, "camt": 180, "samt": 180, "csamt": 0}],
        "cdnr": [{"ctin": A, "nt": [{"ntty": "C", "nt_num": "C1", "nt_dt": "09-09-2026", "val": 118,
                                     "itms": item(100, c=9, s=9)}]}],
        "exp": [{"exp_typ": "WOPAY", "inv": [{"inum": "E1", "idt": "04-09-2026", "itms": [{"txval": 700, "iamt": 0}]}]}],
        "nil": {"inv": [{"sply_ty": "INTRAB2C", "nil_amt": 50, "expt_amt": 25, "ngsup_amt": 10}]},
        "at": [{"pos": "27", "itms": [{"ad_amt": 300, "camt": 27, "samt": 27}]}],
        "txpd": [{"pos": "27", "itms": [{"ad_amt": 100, "camt": 9, "samt": 9}]}], **more}).encode()


def gstr3b(taxable=3100, cgst=279, period="092026"):
    z = {"iamt": 0, "camt": 0, "samt": 0, "csamt": 0}
    return json.dumps({"gstin": OWN, "ret_period": period, "sup_details": {
        "osup_det": {**z, "txval": taxable, "camt": cgst, "samt": 279}, "osup_zero": {**z, "txval": 1200},
        "osup_nil_exmp": {"txval": 75}, "osup_nongst": {"txval": 10}}}).encode()


def test_outward_agrees_and_differs():
    g1, t1 = readers.read_gstr1(gstr1(b2ba=[{"ctin": A}]))
    assert any("B2BA" in w for w in g1.warnings)
    g3, t3 = readers.read_3b(gstr3b())
    res = recon.reconcile_outward(g1, t1, g3, t3, None, date(2026, 12, 16))
    # taxable: 1000 + 2000 - 100 + 300 advance - 100 adjusted = 3100; zero: SEZ 500 + export 700
    assert {x["bucket"]: x["ok"] for x in res["lines"]} == {"taxable": True, "zero": True, "nil": True, "nongst": True}
    g3, t3 = readers.read_3b(gstr3b(cgst=200))
    bad = [x for x in recon.reconcile_outward(g1, t1, g3, t3, None, date(2026, 12, 16))["lines"] if not x["ok"]]
    assert len(bad) == 1 and bad[0]["diff"]["cgst"] == 7900


def test_gstr1_zip_and_wrong_files():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("returns.json", gstr1())
    assert len(readers.read_gstr1(buf.getvalue())[0].docs) == 3
    with pytest.raises(readers.GstFileError, match="not a GSTR-1"):
        readers.read_gstr1(gstr3b())
    with pytest.raises(readers.GstFileError, match="not a GSTR-2B"):
        readers.read_2b(gstr1(), "x.json")
    with pytest.raises(readers.GstFileError, match="heading row"):
        readers.read_books(b"a,b\n1,2\n", "x.csv", "purchase")


def test_excel_escapes_formulas_and_months_not_repeated():
    with pytest.raises(readers.GstFileError, match="given twice"):
        service._combine([("a", gstr1()), ("b", gstr1())], lambda raw, n: readers.read_gstr1(raw))
    with pytest.raises(readers.GstFileError, match="belong to"):
        service._check_gstin(A, [readers.Loaded(gstins={OWN})])
    p = readers.read_2b(file_2b([{"ctin": A, "trdnm": "=HYPERLINK(1)", "inv": [inv("1", "01-09-2026", 100)]}]), "x")
    res = recon.reconcile_2b(p, readers.Loaded(), date(2026, 12, 16))
    rec = {"kind": "2b", "period": "2026-09", "created_by": "x", "created_at": "2026-12-16T10:00:00", "result": res}
    ws = load_workbook(io.BytesIO(service.excel(rec, "Demo")))["Only in portal"]
    assert ws["B2"].value == "'=HYPERLINK(1)" and ws["B2"].data_type == "s"


def test_screens(vault):
    with db.session() as conn:
        security.create_user(conn, "gstpartner", "GST Partner", "partner", "Partner2026!x", actor="t", must_change=False)
        ids = [conn.execute("INSERT INTO clients (code, name, tally_company, gstin) VALUES (?, ?, ?, ?)",
                            (f"G{n}", f"GST Client {n}", "X", OWN)).lastrowid for n in (1, 2)]
    web = TestClient(app)
    web.post("/login", data={"username": "gstpartner", "password": "Partner2026!x"})
    url = f"/client/{ids[0]}/gst"
    page = web.get(url)
    token = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    files = [("portal", ("2b.json", sample_2b())), ("books", ("pr.csv", BOOKS))]
    assert web.post(url + "/2b", files=files).status_code == 403                       # no form token
    r = web.post(url + "/2b", data={"csrf": token}, files=files)
    assert "Reconciliation ready" in r.text and "INV/13" in r.text and "tax differs" in r.text
    rid = re.search(r"/gst/(\d+)/excel", r.text).group(1)
    for show in ("deadline", "rule37", "rcm", "matched", "only_books"):
        assert web.get(f"{url}/{rid}?show={show}").status_code == 200
    book = load_workbook(io.BytesIO(web.get(f"{url}/{rid}/excel").content))
    assert {"Summary", "Matched", "Supplier-wise", "Rule 37 (180 days)"} <= set(book.sheetnames)
    assert web.get(f"/client/{ids[1]}/gst/{rid}").status_code == 404                   # another client's result
    r = web.post(url + "/outward", data={"csrf": token}, files=[("portal", ("1.json", gstr1())), ("gstr3b", ("3.json", gstr3b(cgst=200)))])
    assert "GSTR-1 against GSTR-3B" in r.text and "79.00" in r.text and "Differs" in r.text
    r = web.post(url + "/2b", data={"csrf": token}, files=[("portal", ("x.json", b"hello")), ("books", ("pr.csv", BOOKS))])
    assert "not a GSTR-2B" in r.text
