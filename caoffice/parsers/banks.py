"""Indian bank parser registry.

Each bank profile says how to recognise the bank (IFSC prefix and name in the statement text or
file name) and which extra column headings its statements use. Reading then goes through the
shared, tested readers in this order:

  1. text PDF reader (pdf_text.py): exact, no AI, also checks the bank's printed summary
  2. PDF table reader (pdfplumber), using this bank's column headings
  3. Excel / CSV table reader, using this bank's column headings
  4. a column map that staff saved for this client's bank (generic fallback, set on screen)
  5. the local AI vision reader, only for scanned pages

Whatever reads the statement, the zero-tolerance balance gate (verify.py) decides if it passes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class BankProfile:
    code: str
    name: str
    ifsc_prefix: str
    names: tuple[str, ...]                                     # how the bank is written in statements
    header_words: dict[str, tuple[str, ...]] = field(default_factory=dict)


BANKS: tuple[BankProfile, ...] = (
    BankProfile("HDFC", "HDFC Bank", "HDFC0", ("hdfc bank", "hdfcbank", "hdfc"),
                {"reference": ("chq./ref.no.", "chq/ref no"), "debit": ("withdrawal amt",), "credit": ("deposit amt",)}),
    BankProfile("ICICI", "ICICI Bank", "ICIC0", ("icici bank", "icici"),
                {"narration": ("transaction remarks",), "debit": ("withdrawal amount (inr )", "withdrawal amount"),
                 "credit": ("deposit amount (inr )", "deposit amount"), "balance": ("balance (inr )",),
                 "reference": ("cheque number",)}),
    BankProfile("SBI", "State Bank of India", "SBIN0", ("state bank of india", "sbi"),
                {"reference": ("ref no./cheque no.", "ref no/cheque no"), "narration": ("description",)}),
    BankProfile("AXIS", "Axis Bank", "UTIB0", ("axis bank", "axis"),
                {"date": ("tran date",), "reference": ("chqno", "chq no"), "narration": ("particulars",)}),
    BankProfile("KOTAK", "Kotak Mahindra Bank", "KKBK0", ("kotak mahindra", "kotak"),
                {"reference": ("chq / ref no.", "chq/ref no"), "amount": ("amount",), "drcr": ("dr / cr", "dr/cr")}),
    BankProfile("YES", "Yes Bank", "YESB0", ("yes bank", "yesbank"), {}),
    BankProfile("INDUSIND", "IndusInd Bank", "INDB0", ("indusind",), {}),
    BankProfile("PNB", "Punjab National Bank", "PUNB0", ("punjab national bank", "pnb"),
                {"reference": ("cheque no.", "instrument no")}),
    BankProfile("BOB", "Bank of Baroda", "BARB0", ("bank of baroda", "baroda", "bob"),
                {"narration": ("description", "particulars")}),
)
GENERIC = BankProfile("OTHER", "Other bank (generic reader)", "", ())


def by_code(code: str | None) -> BankProfile:
    for b in BANKS:
        if b.code == (code or "").upper():
            return b
    return GENERIC


def detect(text: str = "", filename: str = "", ledger_name: str = "") -> BankProfile:
    """IFSC prefix in the statement is the surest sign; then the bank's name in the text,
    the file name, or the Tally bank ledger name."""
    up = text.upper()
    for b in BANKS:
        if re.search(rf"\b{b.ifsc_prefix}[A-Z0-9]{{6}}\b", up):
            return b
    hay = " ".join((text[:3000], filename, ledger_name)).lower().replace("_", " ").replace("-", " ")
    for b in BANKS:
        if any(re.search(rf"(?<![a-z]){re.escape(n)}(?![a-z])", hay) for n in b.names):
            return b
    return GENERIC
