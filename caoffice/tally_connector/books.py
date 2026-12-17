"""Reads a client's whole books from Tally for the audit reports. READ ONLY: every request here is an Export.

Money is whole paise with debit positive (Tally itself sends debit as negative).
"""
from __future__ import annotations

import calendar
from dataclasses import dataclass, field
from datetime import date, timedelta

from .client import TallyClient, TallyError, _amount, _tdate

# Tally's own main groups. A ledger belongs to the first of these found while walking up its groups.
MAIN_GROUPS = {g.lower(): g for g in (
    "Cash-in-Hand", "Bank Accounts", "Bank OD A/c", "Bank OCC A/c", "Secured Loans", "Unsecured Loans", "Loans (Liability)",
    "Loans & Advances (Asset)", "Deposits (Asset)", "Sundry Debtors", "Sundry Creditors", "Duties & Taxes", "Provisions",
    "Suspense A/c", "Sales Accounts", "Purchase Accounts", "Direct Expenses", "Indirect Expenses", "Direct Incomes",
    "Indirect Incomes", "Fixed Assets", "Capital Account", "Reserves & Surplus", "Investments", "Stock-in-Hand",
    "Current Assets", "Current Liabilities", "Branch / Divisions", "Misc. Expenses (ASSET)")}


@dataclass
class BookLedger:
    name: str
    group: str
    main: str = ""
    gstin: str = ""
    pan: str = ""
    gst_type: str = ""
    opening: int = 0
    closing: int = 0


@dataclass
class Entry:
    id: str
    number: str
    type: str
    date: date
    narration: str
    lines: list[tuple[str, int]] = field(default_factory=list)      # (ledger, paise), debit positive


@dataclass
class Books:
    company: str
    from_date: date
    to_date: date
    ledgers: dict[str, BookLedger]
    entries: list[Entry]
    warnings: list[str] = field(default_factory=list)

    def main(self, ledger: str) -> str:
        led = self.ledgers.get(ledger)
        return led.main if led else ""


def _paise(text: str | None) -> int:
    value = -int(round(_amount(text) * 100))            # Tally: debit is negative
    tail = (text or "").strip().lower()
    if tail.endswith("dr"):
        return abs(value)
    if tail.endswith("cr"):
        return -abs(value)
    return value


def _name(node) -> str:
    return (node.get("NAME") or node.findtext("NAME") or "").strip()


def _main_group(group: str, parents: dict[str, str]) -> str:
    seen = set()
    while group and group.lower() not in seen:
        if group.lower() in MAIN_GROUPS:
            return MAIN_GROUPS[group.lower()]
        seen.add(group.lower())
        group = parents.get(group.lower(), "")
    return ""


def _lines(voucher) -> list[tuple[str, int]]:
    def read(nodes) -> list[tuple[str, int]]:
        out = [((n.findtext("LEDGERNAME") or "").strip(), _paise(n.findtext("AMOUNT"))) for n in nodes]
        return [(name, amount) for name, amount in out if name and amount]

    # Tally may send the same lines under both names; take one set only.
    lines = read(voucher.findall("ALLLEDGERENTRIES.LIST")) or read(voucher.findall("LEDGERENTRIES.LIST"))
    if sum(a for _, a in lines):
        # Item invoices keep the sales / purchase ledger under the stock items.
        for tag in ("ALLINVENTORYENTRIES.LIST", "INVENTORYENTRIES.LIST"):
            extra = read(a for item in voucher.findall(tag) for a in item.findall("ACCOUNTINGALLOCATIONS.LIST"))
            if extra:
                return lines + extra
    return lines


def _months(start: date, end: date):
    while start <= end:
        last = min(end, date(start.year, start.month, calendar.monthrange(start.year, start.month)[1]))
        yield start, last
        start = last + timedelta(days=1)


def read_books(tally: TallyClient, company: str, from_date: date, to_date: date) -> Books:
    if company not in tally.companies():
        raise TallyError(f"'{company}' is not open in Tally. Open it and try again.")

    def ask(request_id: str, kind: str, fetch: str, start: date, end: date):
        period = f"<SVFROMDATE>{start:%Y%m%d}</SVFROMDATE><SVTODATE>{end:%Y%m%d}</SVTODATE>"
        return tally._post(tally._collection_request(company, request_id, kind, fetch, extra_vars=period))

    parents = {_name(g).lower(): (g.findtext("PARENT") or "").strip()
               for g in ask("AuditGroups", "Group", "NAME, PARENT", from_date, to_date).iter("GROUP")}
    ledgers: dict[str, BookLedger] = {}
    root = ask("AuditLedgers", "Ledger", "NAME, PARENT, PARTYGSTIN, INCOMETAXNUMBER, GSTREGISTRATIONTYPE, "
                                         "OPENINGBALANCE, CLOSINGBALANCE", from_date, to_date)
    for node in root.iter("LEDGER"):
        name, group = _name(node), (node.findtext("PARENT") or "").strip()
        if name:
            ledgers[name] = BookLedger(
                name, group, _main_group(group, parents), (node.findtext("PARTYGSTIN") or "").strip().upper(),
                (node.findtext("INCOMETAXNUMBER") or "").strip().upper(),
                (node.findtext("GSTREGISTRATIONTYPE") or "").strip(),
                _paise(node.findtext("OPENINGBALANCE")), _paise(node.findtext("CLOSINGBALANCE")))
    if not ledgers:
        raise TallyError("Tally sent no ledgers for this company.")

    books = Books(company, from_date, to_date, ledgers, [])
    seen: set[str] = set()
    unbalanced = 0
    for start, end in _months(from_date, to_date):       # month by month, so a big company does not time out
        root = ask("AuditDayBook", "Voucher",
                   "DATE, MASTERID, VOUCHERNUMBER, VOUCHERTYPENAME, NARRATION, ISCANCELLED, ISOPTIONAL, "
                   "ALLLEDGERENTRIES.LEDGERNAME, ALLLEDGERENTRIES.AMOUNT, "
                   "ALLINVENTORYENTRIES.ACCOUNTINGALLOCATIONS.LEDGERNAME, "
                   "ALLINVENTORYENTRIES.ACCOUNTINGALLOCATIONS.AMOUNT", start, end)
        for v in root.iter("VOUCHER"):
            day = _tdate(v.findtext("DATE"))
            vid = (v.findtext("MASTERID") or "").strip()
            if day is None or not from_date <= day <= to_date or (vid and vid in seen):
                continue
            if any((v.findtext(t) or "").strip() == "Yes" for t in ("ISCANCELLED", "ISOPTIONAL")):
                continue
            seen.add(vid)
            lines = _lines(v)
            if not lines:
                continue                                 # orders, stock journals: no accounting effect
            unbalanced += sum(a for _, a in lines) != 0
            books.entries.append(Entry(vid, (v.findtext("VOUCHERNUMBER") or "").strip(),
                                       (v.findtext("VOUCHERTYPENAME") or v.get("VCHTYPE") or "").strip(), day,
                                       (v.findtext("NARRATION") or "").strip(), lines))
    books.entries.sort(key=lambda e: (e.date, int(e.id) if e.id.isdigit() else 0))
    if unbalanced:
        books.warnings.append(f"{unbalanced} voucher(s) came from Tally with debit not equal to credit.")
    _prove(books)
    return books


def _prove(books: Books) -> None:
    """Opening + entries must give Tally's own closing for every ledger. If not, the reports are incomplete."""
    moved: dict[str, int] = {}
    for e in books.entries:
        for name, amount in e.lines:
            moved[name] = moved.get(name, 0) + amount
    unknown = [n for n in moved if n not in books.ledgers]
    off = [led.name for led in books.ledgers.values()
           if led.main != "Stock-in-Hand" and abs(led.opening + moved.get(led.name, 0) - led.closing) > 1]
    if off or unknown:
        names = ", ".join((off + unknown)[:5])
        books.warnings.append(f"{len(off) + len(unknown)} ledger(s) do not agree with Tally's own closing balance "
                              f"({names}{'...' if len(off) + len(unknown) > 5 else ''}). The reports may be incomplete "
                              "for them.")
