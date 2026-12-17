"""Talks to TallyPrime through its built-in XML server (F1 > Settings > Connectivity,
"TallyPrime acts as: Both", port 9000).

Reads ledgers and past vouchers, and imports approved vouchers. Nothing is sent to
Tally unless a person has approved it in the review screen.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import date
from xml.sax.saxutils import escape, quoteattr

import httpx

from caoffice.core.config import is_local_url, settings


class TallyError(RuntimeError):
    pass


# Audit fix T1: a ledger name with a double quote or a control character could break out of the
# NAME="..." attribute and change what Tally is told to do. Such names are refused outright.
_BAD_NAME = re.compile(r'["\x00-\x1f\x7f]')


def ledger_name_problem(name: str) -> str | None:
    """Why this new ledger name can't be sent to Tally, or None if it is fine."""
    if not name or not name.strip():
        return "the name is empty"
    if _BAD_NAME.search(name):
        return "the name has a double quote or a control character, which Tally import can't take safely"
    return None


@dataclass
class Ledger:
    name: str
    parent: str  # group, e.g. "Indirect Expenses", "Bank Accounts", "Sundry Creditors"


@dataclass
class LedgerLine:
    ledger: str
    amount: float  # Tally convention: debit is negative, credit is positive


@dataclass
class Voucher:
    voucher_type: str  # Payment / Receipt / Contra / Journal
    date: date
    narration: str
    lines: list[LedgerLine] = field(default_factory=list)
    reference: str = ""
    remote_id: str = ""   # stable id: importing the same voucher again alters it, never a second copy


@dataclass
class ImportResult:
    created: int
    altered: int
    errors: int
    messages: list[str]
    last_vch_id: int = 0      # Tally's MASTERID of the last voucher created/altered

    @property
    def ok(self) -> bool:
        return self.errors == 0 and not self.messages and self.created + self.altered > 0


@dataclass
class CompanyInfo:
    name: str
    starting_from: date | None
    books_from: date | None


@dataclass
class TallyVoucher:
    master_id: str
    voucher_number: str
    voucher_type: str
    date: date
    narration: str
    cancelled: bool = False


def _tdate(text: str | None) -> date | None:
    text = (text or "").strip()
    if re.fullmatch(r"\d{8}", text):
        return date(int(text[:4]), int(text[4:6]), int(text[6:8]))
    return None


# Tally sometimes emits control-character references that are not valid XML 1.0.
_BAD_XML = re.compile(r"&#(?:[0-8]|1[124-9]|2[0-9]|3[01]);")


def _parse(xml_text: str) -> ET.Element:
    try:
        return ET.fromstring(_BAD_XML.sub("", xml_text))
    except ET.ParseError as exc:
        raise TallyError(f"Tally sent a reply that is not valid XML: {exc}") from exc


def _amount(text: str | None) -> float:
    if not text:
        return 0.0
    # Amounts can look like "-1234.50" or "1234.50 Dr" or contain commas.
    cleaned = text.replace(",", "").strip()
    match = re.search(r"-?\d+(?:\.\d+)?", cleaned)
    return float(match.group()) if match else 0.0


class TallyClient:
    def __init__(self, url: str | None = None, timeout: float = 60.0):
        self.url = url or settings.tally_url
        if not is_local_url(self.url):
            raise TallyError(f"TALLY_URL {self.url} is not on the office network.")
        self.timeout = timeout

    # ---------- transport ----------
    def _post(self, body: str) -> ET.Element:
        try:
            resp = httpx.post(
                self.url, trust_env=False,
                content=body.encode("utf-8"),
                headers={"Content-Type": "text/xml; charset=utf-8"},
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            raise TallyError(
                f"Cannot reach Tally at {self.url}. Is TallyPrime open on the server PC "
                f"with the XML server on? ({exc})"
            ) from exc
        if resp.status_code != 200:
            raise TallyError(f"Tally replied with HTTP {resp.status_code}")
        return _parse(resp.text)

    @staticmethod
    def _collection_request(company: str, coll_id: str, coll_type: str, fetch: str,
                            extra_vars: str = "", child_of: str = "") -> str:
        child = f"<CHILDOF>{escape(child_of)}</CHILDOF>" if child_of else ""
        return f"""<ENVELOPE>
<HEADER><VERSION>1</VERSION><TALLYREQUEST>Export</TALLYREQUEST><TYPE>Collection</TYPE><ID>{coll_id}</ID></HEADER>
<BODY><DESC>
<STATICVARIABLES><SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT><SVCURRENTCOMPANY>{escape(company)}</SVCURRENTCOMPANY>{extra_vars}</STATICVARIABLES>
<TDL><TDLMESSAGE><COLLECTION NAME="{coll_id}" ISMODIFY="No"><TYPE>{coll_type}</TYPE>{child}<FETCH>{fetch}</FETCH></COLLECTION></TDLMESSAGE></TDL>
</DESC></BODY></ENVELOPE>"""

    # ---------- reads ----------
    def companies(self) -> list[str]:
        """Companies currently open in Tally."""
        body = """<ENVELOPE>
<HEADER><VERSION>1</VERSION><TALLYREQUEST>Export</TALLYREQUEST><TYPE>Collection</TYPE><ID>OpenCompanies</ID></HEADER>
<BODY><DESC><STATICVARIABLES><SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT></STATICVARIABLES>
<TDL><TDLMESSAGE><COLLECTION NAME="OpenCompanies" ISMODIFY="No"><TYPE>Company</TYPE><FETCH>NAME</FETCH></COLLECTION></TDLMESSAGE></TDL>
</DESC></BODY></ENVELOPE>"""
        root = self._post(body)
        return [c.get("NAME") or (c.findtext("NAME") or "") for c in root.iter("COMPANY")]

    def ledgers(self, company: str) -> list[Ledger]:
        root = self._post(self._collection_request(company, "LedgerList", "Ledger", "NAME, PARENT"))
        out = []
        for led in root.iter("LEDGER"):
            name = led.get("NAME") or led.findtext("NAME") or ""
            if name:
                out.append(Ledger(name=name, parent=(led.findtext("PARENT") or "").strip()))
        return out

    def company_info(self, company: str) -> CompanyInfo | None:
        body = """<ENVELOPE>
<HEADER><VERSION>1</VERSION><TALLYREQUEST>Export</TALLYREQUEST><TYPE>Collection</TYPE><ID>CompanyInfo</ID></HEADER>
<BODY><DESC><STATICVARIABLES><SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT></STATICVARIABLES>
<TDL><TDLMESSAGE><COLLECTION NAME="CompanyInfo" ISMODIFY="No"><TYPE>Company</TYPE><FETCH>NAME, STARTINGFROM, BOOKSFROM</FETCH></COLLECTION></TDLMESSAGE></TDL>
</DESC></BODY></ENVELOPE>"""
        for c in self._post(body).iter("COMPANY"):
            name = c.get("NAME") or (c.findtext("NAME") or "")
            if name == company:
                return CompanyInfo(name, _tdate(c.findtext("STARTINGFROM")), _tdate(c.findtext("BOOKSFROM")))
        return None

    def groups(self, company: str) -> list[str]:
        root = self._post(self._collection_request(company, "GroupList", "Group", "NAME"))
        return [g.get("NAME") or g.findtext("NAME") or "" for g in root.iter("GROUP")]

    def voucher_types(self, company: str) -> list[str]:
        root = self._post(self._collection_request(company, "VchTypeList", "VoucherType", "NAME, PARENT"))
        return [v.get("NAME") or v.findtext("NAME") or "" for v in root.iter("VOUCHERTYPE")]

    def ledger_closing(self, company: str, ledger: str, from_date: date, to_date: date) -> float | None:
        """Closing balance of one ledger on to_date, debit positive (as a bank shows it)."""
        extra = (f"<SVFROMDATE>{from_date:%Y%m%d}</SVFROMDATE>"
                 f"<SVTODATE>{to_date:%Y%m%d}</SVTODATE>")
        root = self._post(self._collection_request(company, "LedgerBalances", "Ledger", "NAME, CLOSINGBALANCE",
                                                   extra_vars=extra))
        for led in root.iter("LEDGER"):
            if (led.get("NAME") or led.findtext("NAME") or "") == ledger:
                return round(-_amount(led.findtext("CLOSINGBALANCE")), 2)   # Tally: debit is negative
        return None

    def ledger_balance_before(self, company: str, ledger: str, day: date) -> float | None:
        """Balance of a ledger at the START of `day` (debit positive, as a bank shows it): the ledger's
        opening for the financial year on its first day, else the closing of the day before."""
        from datetime import timedelta
        fy_start = date(day.year if day.month >= 4 else day.year - 1, 4, 1)
        if day > fy_start:
            return self.ledger_closing(company, ledger, fy_start, day - timedelta(days=1))
        extra = f"<SVFROMDATE>{fy_start:%Y%m%d}</SVFROMDATE><SVTODATE>{fy_start:%Y%m%d}</SVTODATE>"
        root = self._post(self._collection_request(company, "LedgerBalances", "Ledger", "NAME, OPENINGBALANCE",
                                                   extra_vars=extra))
        for led in root.iter("LEDGER"):
            if (led.get("NAME") or led.findtext("NAME") or "") == ledger:
                return round(-_amount(led.findtext("OPENINGBALANCE")), 2)
        return None

    def voucher_index(self, company: str, from_date: date, to_date: date) -> list[TallyVoucher]:
        """Vouchers in a date range with their MASTERID, used to read back what was posted."""
        extra = (f"<SVFROMDATE>{from_date:%Y%m%d}</SVFROMDATE>"
                 f"<SVTODATE>{to_date:%Y%m%d}</SVTODATE>")
        root = self._post(self._collection_request(
            company, "VchIndex", "Voucher", "DATE, MASTERID, VOUCHERNUMBER, VOUCHERTYPENAME, NARRATION, ISCANCELLED",
            extra_vars=extra))
        out = []
        for v in root.iter("VOUCHER"):
            d = _tdate(v.findtext("DATE"))
            if d is None:
                continue
            out.append(TallyVoucher(
                master_id=(v.findtext("MASTERID") or "").strip(),
                voucher_number=(v.findtext("VOUCHERNUMBER") or "").strip(),
                voucher_type=(v.findtext("VOUCHERTYPENAME") or v.get("VCHTYPE") or "").strip(),
                date=d, narration=(v.findtext("NARRATION") or "").strip(),
                cancelled=(v.findtext("ISCANCELLED") or "No").strip() == "Yes"))
        return out

    def vouchers(self, company: str, from_date: date, to_date: date) -> list[Voucher]:
        """Past vouchers, used to learn which narration goes to which ledger."""
        extra = (f"<SVFROMDATE>{from_date:%Y%m%d}</SVFROMDATE>"
                 f"<SVTODATE>{to_date:%Y%m%d}</SVTODATE>")
        req = self._collection_request(
            company, "VchHistory", "Voucher",
            "DATE, VOUCHERTYPENAME, NARRATION, REFERENCE, ALLLEDGERENTRIES.LEDGERNAME, ALLLEDGERENTRIES.AMOUNT",
            extra_vars=extra,
        )
        root = self._post(req)
        out = []
        for v in root.iter("VOUCHER"):
            raw_date = (v.findtext("DATE") or "").strip()
            try:
                vdate = date(int(raw_date[:4]), int(raw_date[4:6]), int(raw_date[6:8]))
            except ValueError:
                continue
            lines = []
            for tag in ("ALLLEDGERENTRIES.LIST", "LEDGERENTRIES.LIST"):
                for le in v.findall(tag):
                    name = (le.findtext("LEDGERNAME") or "").strip()
                    if name:
                        lines.append(LedgerLine(name, _amount(le.findtext("AMOUNT"))))
            out.append(Voucher(
                voucher_type=(v.findtext("VOUCHERTYPENAME") or v.get("VCHTYPE") or "").strip(),
                date=vdate,
                narration=(v.findtext("NARRATION") or "").strip(),
                reference=(v.findtext("REFERENCE") or "").strip(),
                lines=lines,
            ))
        return out

    # ---------- writes ----------
    @staticmethod
    def voucher_xml(v: Voucher) -> str:
        if abs(sum(l.amount for l in v.lines)) > 0.005:
            raise ValueError(f"Voucher does not balance: {v}")
        entries = []
        for line in v.lines:
            is_debit = line.amount < 0
            entries.append(
                "<ALLLEDGERENTRIES.LIST>"
                f"<LEDGERNAME>{escape(line.ledger)}</LEDGERNAME>"
                f"<ISDEEMEDPOSITIVE>{'Yes' if is_debit else 'No'}</ISDEEMEDPOSITIVE>"
                f"<AMOUNT>{line.amount:.2f}</AMOUNT>"
                "</ALLLEDGERENTRIES.LIST>"
            )
        ref = f"<REFERENCE>{escape(v.reference)}</REFERENCE>" if v.reference else ""
        rid = f" REMOTEID={quoteattr(v.remote_id)}" if v.remote_id else ""
        return (
            f'<VOUCHER{rid} VCHTYPE={quoteattr(v.voucher_type)} ACTION="Create" OBJVIEW="Accounting Voucher View">'
            f"<DATE>{v.date:%Y%m%d}</DATE>"
            f"<EFFECTIVEDATE>{v.date:%Y%m%d}</EFFECTIVEDATE>"
            f"<VOUCHERTYPENAME>{escape(v.voucher_type)}</VOUCHERTYPENAME>"
            f"<NARRATION>{escape(v.narration)}</NARRATION>{ref}"
            + "".join(entries)
            + "</VOUCHER>"
        )

    @classmethod
    def import_file_xml(cls, company: str, vouchers: list[Voucher]) -> str:
        """A file staff can load in Tally (Gateway of Tally > Import > Vouchers) when the
        live connection is not set up."""
        msgs = "".join(f'<TALLYMESSAGE xmlns:UDF="TallyUDF">{cls.voucher_xml(v)}</TALLYMESSAGE>' for v in vouchers)
        return (f"<ENVELOPE><HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER><BODY><IMPORTDATA>"
                f"<REQUESTDESC><REPORTNAME>Vouchers</REPORTNAME><STATICVARIABLES>"
                f"<SVCURRENTCOMPANY>{escape(company)}</SVCURRENTCOMPANY></STATICVARIABLES></REQUESTDESC>"
                f"<REQUESTDATA>{msgs}</REQUESTDATA></IMPORTDATA></BODY></ENVELOPE>")

    def import_vouchers(self, company: str, vouchers: list[Voucher]) -> ImportResult:
        if not vouchers:
            return ImportResult(0, 0, 0, [])
        msgs = "".join(
            f'<TALLYMESSAGE xmlns:UDF="TallyUDF">{self.voucher_xml(v)}</TALLYMESSAGE>' for v in vouchers
        )
        body = f"""<ENVELOPE>
<HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>
<BODY><IMPORTDATA>
<REQUESTDESC><REPORTNAME>Vouchers</REPORTNAME><STATICVARIABLES><SVCURRENTCOMPANY>{escape(company)}</SVCURRENTCOMPANY></STATICVARIABLES></REQUESTDESC>
<REQUESTDATA>{msgs}</REQUESTDATA>
</IMPORTDATA></BODY></ENVELOPE>"""
        return self._import_result(self._post(body))

    def create_ledger(self, company: str, name: str, parent: str) -> ImportResult:
        problem = ledger_name_problem(name)
        if problem:
            raise TallyError(f"Ledger '{name}' not created: {problem}")
        body = f"""<ENVELOPE>
<HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>
<BODY><IMPORTDATA>
<REQUESTDESC><REPORTNAME>All Masters</REPORTNAME><STATICVARIABLES><SVCURRENTCOMPANY>{escape(company)}</SVCURRENTCOMPANY></STATICVARIABLES></REQUESTDESC>
<REQUESTDATA><TALLYMESSAGE xmlns:UDF="TallyUDF">
<LEDGER NAME={quoteattr(name)} ACTION="Create"><NAME>{escape(name)}</NAME><PARENT>{escape(parent)}</PARENT></LEDGER>
</TALLYMESSAGE></REQUESTDATA>
</IMPORTDATA></BODY></ENVELOPE>"""
        return self._import_result(self._post(body))

    @staticmethod
    def _import_result(root: ET.Element) -> ImportResult:
        def num(tag: str) -> int:
            try:
                return int((root.findtext(f".//{tag}") or "0").strip())
            except ValueError:
                return 0

        messages = [e.text.strip() for e in root.iter("LINEERROR") if e.text and e.text.strip()]
        errors = num("ERRORS") + num("EXCEPTIONS")
        if num("EXCEPTIONS") and not messages:
            messages.append("Tally reported an exception (check the ledger names and the voucher date)")
        return ImportResult(num("CREATED"), num("ALTERED"), errors, messages, num("LASTVCHID"))
