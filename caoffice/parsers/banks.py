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
# Recognition only (name on the statement / IFSC prefix). These banks have no special column words:
# they are read by the same universal readers, by a learned layout, or by Map columns once. The
# balance gate proves every statement whatever the bank. Add a bank here if its IFSC prefix is missing.
_MORE = (
    # public sector
    ("UNION", "Union Bank of India", "UBIN0", ("union bank of india", "union bank")),
    ("CANARA", "Canara Bank", "CNRB0", ("canara bank",)),
    ("BOI", "Bank of India", "BKID0", ("bank of india",)),
    ("INDIAN", "Indian Bank", "IDIB0", ("indian bank",)),
    ("CBI", "Central Bank of India", "CBIN0", ("central bank of india",)),
    ("IOB", "Indian Overseas Bank", "IOBA0", ("indian overseas bank",)),
    ("UCO", "UCO Bank", "UCBA0", ("uco bank",)),
    ("BOM", "Bank of Maharashtra", "MAHB0", ("bank of maharashtra", "mahabank")),
    ("PSB", "Punjab & Sind Bank", "PSIB0", ("punjab & sind bank", "punjab and sind bank")),
    # private sector
    ("IDFC", "IDFC FIRST Bank", "IDFB0", ("idfc first", "idfc bank")),
    ("FEDERAL", "Federal Bank", "FDRL0", ("federal bank",)),
    ("SIB", "South Indian Bank", "SIBL0", ("south indian bank",)),
    ("KVB", "Karur Vysya Bank", "KVBL0", ("karur vysya",)),
    ("CUB", "City Union Bank", "CIUB0", ("city union bank",)),
    ("RBL", "RBL Bank", "RATN0", ("rbl bank", "ratnakar bank")),
    ("BANDHAN", "Bandhan Bank", "BDBL0", ("bandhan bank",)),
    ("DCB", "DCB Bank", "DCBL0", ("dcb bank",)),
    ("KARNATAKA", "Karnataka Bank", "KARB0", ("karnataka bank",)),
    ("TMB", "Tamilnad Mercantile Bank", "TMBL0", ("tamilnad mercantile",)),
    ("CSB", "CSB Bank", "CSBK0", ("csb bank", "catholic syrian")),
    ("JKB", "Jammu & Kashmir Bank", "JAKA0", ("j&k bank", "jammu & kashmir bank", "jammu and kashmir bank")),
    ("DHAN", "Dhanlaxmi Bank", "DLXB0", ("dhanlaxmi", "dhanlakshmi")),
    ("NAINITAL", "Nainital Bank", "NTBL0", ("nainital bank",)),
    ("IDBI", "IDBI Bank", "IBKL0", ("idbi bank", "idbi")),
    # small finance banks
    ("AU", "AU Small Finance Bank", "AUBL0", ("au small finance", "au bank")),
    ("EQUITAS", "Equitas Small Finance Bank", "ESFB0", ("equitas",)),
    ("UJJIVAN", "Ujjivan Small Finance Bank", "UJVN0", ("ujjivan",)),
    ("JANA", "Jana Small Finance Bank", "JSFB0", ("jana small finance",)),
    ("SURYODAY", "Suryoday Small Finance Bank", "SURY0", ("suryoday",)),
    ("ESAF", "ESAF Small Finance Bank", "ESMF0", ("esaf",)),
    ("UTKARSH", "Utkarsh Small Finance Bank", "UTKS0", ("utkarsh",)),
    ("CAPITALSFB", "Capital Small Finance Bank", "CLBL0", ("capital small finance",)),
    ("SHIVALIK", "Shivalik Small Finance Bank", "SMCB0", ("shivalik",)),
    ("UNITY", "Unity Small Finance Bank", "UNBA0", ("unity small finance",)),
    # payments banks
    ("AIRTEL", "Airtel Payments Bank", "AIRP0", ("airtel payments bank",)),
    ("PAYTMPB", "Paytm Payments Bank", "PYTM0", ("paytm payments bank",)),
    ("IPPB", "India Post Payments Bank", "IPOS0", ("india post payments bank", "ippb")),
    ("FINO", "Fino Payments Bank", "FINO0", ("fino payments bank",)),
    ("JIOPB", "Jio Payments Bank", "JIOP0", ("jio payments bank",)),
    # foreign banks in India
    ("SCB", "Standard Chartered Bank", "SCBL0", ("standard chartered",)),
    ("HSBC", "HSBC India", "HSBC0", ("hsbc",)),
    ("CITI", "Citibank India", "CITI0", ("citibank",)),
    ("DBS", "DBS Bank India", "DBSS0", ("dbs bank",)),
    ("DEUTSCHE", "Deutsche Bank", "DEUT0", ("deutsche bank",)),
    ("BARCLAYS", "Barclays Bank", "BARC0", ("barclays",)),
    # large co-operative banks (thousands of others are read by the universal readers)
    ("SARASWAT", "Saraswat Co-operative Bank", "SRCB0", ("saraswat",)),
    ("COSMOS", "Cosmos Co-operative Bank", "COSB0", ("cosmos bank", "cosmos co-op")),
    ("SVC", "SVC Co-operative Bank", "SVCB0", ("svc bank", "shamrao vithal")),
    ("TJSB", "TJSB Sahakari Bank", "TJSB0", ("tjsb",)),
    ("ABHYUDAYA", "Abhyudaya Co-operative Bank", "ABHY0", ("abhyudaya",)),
    ("NKGSB", "NKGSB Co-operative Bank", "NKGS0", ("nkgsb",)),
    ("JANATA", "Janata Sahakari Bank", "JSBP0", ("janata sahakari",)),
    ("KALUPUR", "Kalupur Commercial Co-op Bank", "KCCB0", ("kalupur",)),
    ("APEX", "State Co-operative Bank", "", ("state co-operative bank", "district central co-operative")),
)
BANKS = BANKS + tuple(BankProfile(c, n, i, names) for c, n, i, names in _MORE)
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
        if b.ifsc_prefix and re.search(rf"\b{b.ifsc_prefix}[A-Z0-9]{{6}}\b", up):
            return b
    hay = " ".join((text[:3000], filename, ledger_name)).lower().replace("_", " ").replace("-", " ")
    best, best_len = GENERIC, 0
    for b in BANKS:            # the longest name wins: 'south indian bank' over 'indian bank'
        for n in b.names:
            if len(n) > best_len and re.search(rf"(?<![a-z]){re.escape(n)}(?![a-z])", hay):
                best, best_len = b, len(n)
    return best
