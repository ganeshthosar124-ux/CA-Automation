"""Reads bank statements from any bank: Excel, CSV, PDF (also password-protected) and scans.

Excel and CSV are read directly by finding the header row. PDFs and images are read by
Claude page by page. Every statement is then checked against its running balance, so a
misread amount is caught before anything reaches Tally.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Optional

import pandas as pd
import pikepdf
from pydantic import BaseModel, Field
from pypdf import PdfReader, PdfWriter

from caoffice.ai_engine.ollama import LLM, image_block, pdf_block, text_block

PDF_PAGES_PER_CALL = 6


@dataclass
class Txn:
    txn_date: date
    narration: str
    debit: float = 0.0     # money out
    credit: float = 0.0    # money in
    balance: Optional[float] = None
    reference: str = ""
    value_date: Optional[date] = None
    source_page: Optional[int] = None   # 1-based PDF page (None for Excel/CSV)
    source_row: Optional[int] = None    # 1-based row in the sheet, or line block on the page


@dataclass
class StatementData:
    txns: list[Txn]
    opening_balance: Optional[float] = None
    closing_balance: Optional[float] = None
    balance_check: str = "not checked"
    problems: list[str] = field(default_factory=list)
    issues: list = field(default_factory=list)          # verify.Issue items: the exact rows that failed
    parser: str = ""                                     # which reader produced this
    printed_opening: Optional[float] = None              # opening/closing printed by the bank, if any
    printed_closing: Optional[float] = None

    @property
    def passed(self) -> bool:
        return not self.issues and self.balance_check.startswith("ok")

    @property
    def period(self) -> tuple[Optional[date], Optional[date]]:
        if not self.txns:
            return None, None
        dates = [t.txn_date for t in self.txns]
        return min(dates), max(dates)


class StatementLocked(Exception):
    pass


# ---------------------------------------------------------------- helpers
def parse_amount(value) -> float:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).replace(",", "").replace("₹", "").replace("INR", "").strip()
    if text in {"", "-", "--", "nan", "None"}:
        return 0.0
    negative = (text.startswith("(") and text.endswith(")")) or text.endswith("-")
    match = re.search(r"-?\d+(?:\.\d+)?", text)
    if not match:
        return 0.0
    num = float(match.group())
    return -abs(num) if negative else num


_DRCR_SUFFIX = re.compile(r"(?:^|[\d\s.)])(dr|cr)\.?\s*$|^\s*(dr|cr)\b", re.I)


def amount_flag(value) -> Optional[str]:
    """'dr' or 'cr' when an amount carries its own direction, e.g. '5,000.00 Dr' or 'CR 1,200.00'."""
    if value is None or isinstance(value, (int, float)):
        return None
    m = _DRCR_SUFFIX.search(str(value).strip())
    if not m:
        return None
    return (m.group(1) or m.group(2)).lower()


def parse_date(value) -> Optional[date]:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    # Drop a time part such as "10:32:05" or "10:32 AM".
    text = " ".join(tok for tok in text.split() if ":" not in tok and tok.upper() not in ("AM", "PM"))
    if not text:
        return None
    for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%d/%m/%y", "%d-%m-%y", "%d %b %Y",
                "%d-%b-%Y", "%d-%b-%y", "%d %b %y", "%Y-%m-%d", "%d %B %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    if not re.search(r"\d", text):
        return None
    try:
        parsed = pd.to_datetime(text, dayfirst=True, errors="coerce")
    except (ValueError, OverflowError):
        return None
    return None if pd.isna(parsed) else parsed.date()


def check_balances(data: StatementData) -> StatementData:
    """Run the zero-tolerance gate (parsers/verify.py). Fixes the order if the bank lists newest first."""
    from .verify import rupees, paise, verify

    txns = data.txns
    if txns and all(t.balance is not None for t in txns) and len(txns) >= 2:
        fwd = verify(txns, None, None)
        rev = verify(list(reversed(txns)), None, None)
        if len(rev) < len(fwd):
            txns.reverse()
    if txns and all(t.balance is not None for t in txns):
        first = txns[0]
        computed_opening = (paise(first.balance) + paise(first.debit) - paise(first.credit)) / 100
        data.opening_balance = data.printed_opening if data.printed_opening is not None else computed_opening
        data.closing_balance = data.printed_closing if data.printed_closing is not None else txns[-1].balance
    data.issues = verify(txns, data.opening_balance, data.closing_balance)
    if data.printed_closing is not None and txns and txns[-1].balance is not None \
            and paise(txns[-1].balance) != paise(data.printed_closing):
        from .verify import Issue
        data.issues.append(Issue(len(txns) - 1, txns[-1].source_page, txns[-1].source_row,
                                 f"Last line balance {rupees(paise(txns[-1].balance))} differs from the printed "
                                 f"closing balance {rupees(paise(data.printed_closing))}."))
    if data.issues:
        data.balance_check = f"HALTED: {len(data.issues)} problem(s) found by the balance check"
        data.problems = [(f"page {i.source_page} " if i.source_page else "") +
                         (f"row {i.source_row}: " if i.source_row else "") + i.problem for i in data.issues[:50]]
    else:
        data.balance_check = "ok"
    return data


# ---------------------------------------------------------------- Excel / CSV
HEADER_WORDS = {
    "date": ("txn date", "transaction date", "tran date", "post date", "posting date", "book date", "trans date",
             "txn dt", "date"),
    "value_date": ("value date", "value dt", "val date"),
    "narration": ("narration", "description", "particulars", "remarks", "details", "transaction details",
                  "transaction remarks", "transaction description"),
    "debit": ("withdrawal", "debit", "dr amount", "withdrawals", "paid out", "dr", "debits", "withdrawl"),
    "credit": ("deposit", "credit", "cr amount", "deposits", "paid in", "cr", "credits"),
    "balance": ("balance", "closing balance", "running balance", "available balance", "bal"),
    "reference": ("chq", "cheque", "ref", "reference", "utr", "instrument", "inst no", "transaction id", "txn id"),
    "amount": ("amount", "transaction amount"),
    "drcr": ("dr/cr", "cr/dr", "type", "txn type"),
}


class ColumnMap(BaseModel):
    header_row: int = Field(description="0-based index of the header row")
    date: int
    narration: int
    debit: Optional[int] = None
    credit: Optional[int] = None
    amount: Optional[int] = Field(None, description="single amount column, if no separate debit/credit")
    drcr: Optional[int] = Field(None, description="column saying Dr/Cr when there is a single amount column")
    balance: Optional[int] = None
    reference: Optional[int] = None
    value_date: Optional[int] = None


def _match(cell: str, words: tuple[str, ...]) -> bool:
    cell = cell.lower().strip().replace(".", "")
    return any(cell == w or cell.startswith(w + " ") or cell.startswith(w + "(") or w in cell.split() or cell.startswith(w)
               for w in words)


def _guess_columns(df: pd.DataFrame, header_words: Optional[dict] = None) -> Optional[ColumnMap]:
    words = {k: tuple(v) + tuple((header_words or {}).get(k, ())) for k, v in HEADER_WORDS.items()}
    for r in range(min(len(df), 60)):
        cells = [str(c) if not pd.isna(c) else "" for c in df.iloc[r].tolist()]
        found: dict[str, int] = {}
        for idx, cell in enumerate(cells):
            if not cell.strip():
                continue
            low = cell.lower()
            for key in ("balance", "value_date", "narration", "date", "reference", "drcr", "debit", "credit", "amount"):
                if key in found:
                    continue
                if key == "date" and ("value" in low or "val " in low):
                    continue
                if _match(low, words[key]):
                    # "Balance" must not be claimed as debit/credit and vice versa
                    if key in ("debit", "credit", "amount") and "balance" in low:
                        continue
                    found[key] = idx
                    break
        has_amounts = ("debit" in found and "credit" in found) or "amount" in found
        if "date" in found and "narration" in found and has_amounts:
            return ColumnMap(header_row=r, **found)
    return None


def _ask_columns(df: pd.DataFrame, llm: LLM) -> ColumnMap:
    preview = df.head(40).to_csv(index=True, header=False)
    return llm.extract(
        ColumnMap,
        "You map bank statement spreadsheet columns. Indexes are 0-based column positions; "
        "the first CSV field is the row index.",
        [text_block("Find the header row and the column positions in this bank statement:\n\n" + preview)],
        effort="low",
    )


def read_table(df: pd.DataFrame, llm: Optional[LLM], pages: Optional[list[Optional[int]]] = None,
               row_numbers: Optional[list[int]] = None, header_words: Optional[dict] = None) -> StatementData:
    """pages/row_numbers: where each df row came from (PDF tables); default = sheet row number.
    Lines without a date and without amounts are a narration that wrapped (multi-line or merged
    cells): they are joined to the line above. Repeated header rows after a page break are skipped."""
    cmap = _guess_columns(df, header_words)
    if cmap is None:
        if llm is None:
            raise ValueError("Could not find the header row in this statement. Use 'Map columns' on screen.")
        cmap = _ask_columns(df, llm)
    return rows_to_statement(df, cmap, pages, row_numbers)


def _cell(row, idx):
    if idx is None or idx >= len(row):
        return None
    v = row[idx]
    if v is None or (isinstance(v, float) and pd.isna(v)) or (isinstance(v, str) and not v.strip()):
        return None
    return v


def rows_to_statement(df: pd.DataFrame, cmap: ColumnMap, pages=None, row_numbers=None) -> StatementData:
    txns: list[Txn] = []
    joinable = True
    header_cells = [str(c).strip().lower() for c in df.iloc[cmap.header_row].tolist()]
    for r in range(cmap.header_row + 1, len(df)):
        row = df.iloc[r].tolist()
        cells_low = [str(c).strip().lower() for c in row]
        if cells_low == header_cells:
            continue                                     # header repeated on the next page
        d = parse_date(_cell(row, cmap.date))
        narr = _cell(row, cmap.narration)
        narration = " ".join(str(narr).split()) if narr is not None else ""
        if cmap.debit is not None and cmap.credit is not None:
            debit, credit = abs(parse_amount(_cell(row, cmap.debit))), abs(parse_amount(_cell(row, cmap.credit)))
        else:
            raw_amt = _cell(row, cmap.amount)
            amt = parse_amount(raw_amt)
            flag = str(_cell(row, cmap.drcr) or "").strip().lower() or (amount_flag(raw_amt) or "")
            is_debit = flag.startswith(("d", "w")) or (not flag and amt < 0)
            debit, credit = (abs(amt), 0.0) if is_debit else (0.0, abs(amt))
        if d is None:
            row_text = " ".join(str(c) for c in row if c is not None and not (isinstance(c, float) and pd.isna(c)))
            if _SUMMARY_ROW.search(row_text):
                joinable = False          # summary / totals block: never glue it onto the last narration
                continue
            if joinable and txns and narration and debit == 0 and credit == 0 and _cell(row, cmap.balance) is None:
                txns[-1].narration = (txns[-1].narration + " " + narration).strip()
            continue
        joinable = True
        if debit == 0 and credit == 0:
            continue                                     # opening balance line or a zero row
        raw_bal = _cell(row, cmap.balance)
        bal = parse_amount(raw_bal) if raw_bal is not None else None
        if raw_bal is not None and str(raw_bal).lower().rstrip().endswith("dr") and bal is not None:
            bal = -abs(bal)
        ref = str(_cell(row, cmap.reference) or "").strip()
        page = pages[r] if pages else None
        src_row = row_numbers[r] if row_numbers else r + 1
        txns.append(Txn(d, narration, round(debit, 2), round(credit, 2), bal, ref,
                        parse_date(_cell(row, cmap.value_date)), page, src_row))
    opening, closing = printed_balances(df, cmap)
    return check_balances(StatementData(txns=txns, printed_opening=opening, printed_closing=closing))


_SUMMARY_ROW = re.compile(r"statement\s+summary|opening\s+bal|closing\s+bal|\b(grand\s+)?total\b|dr\s+count|"
                          r"cr\s+count|end\s+of\s+statement|carried\s+forward|brought\s+forward|\bc/f\b|\bb/f\b", re.I)
_OPEN_LABEL = re.compile(r"\b(opening|op\.?|b/?f|brought\s+forward)\s*(bal(ance)?)?\b", re.I)
_CLOSE_LABEL = re.compile(r"\b(closing|cl\.?|c/?f|carried\s+forward)\s*(bal(ance)?)\b", re.I)
_NUM = re.compile(r"-?\(?[\d,]+\.\d{1,2}\)?(\s*(dr|cr))?", re.I)


def _num_in(value) -> Optional[float]:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not _NUM.fullmatch(text.replace("₹", "").replace("INR", "").strip()):
        return None
    amt = parse_amount(text)
    return -abs(amt) if amount_flag(text) == "dr" else amt


def printed_balances(df: pd.DataFrame, cmap: ColumnMap) -> tuple[Optional[float], Optional[float]]:
    """Opening / closing balance printed by the bank, outside the transaction lines. Handles
    'Opening Balance: 1,00,000.00' on one row and summary blocks with labels above the values.
    The header row and dated transaction lines are skipped (their 'Closing Balance' is a column name)."""
    found: dict[str, float] = {}
    for r in range(len(df)):
        if r == cmap.header_row:
            continue
        row = df.iloc[r].tolist()
        if r > cmap.header_row and parse_date(_cell(row, cmap.date)) is not None and \
                any(parse_amount(_cell(row, c)) for c in (cmap.debit, cmap.credit, cmap.amount) if c is not None):
            continue
        for c, cell in enumerate(row):
            if cell is None or (isinstance(cell, float) and pd.isna(cell)):
                continue
            text = str(cell)
            for key, rx in (("open", _OPEN_LABEL), ("close", _CLOSE_LABEL)):
                if key in found or not rx.search(text):
                    continue
                tail = rx.split(text)[-1] if rx.search(text) else ""
                value = _num_in(tail.strip(" :-=")) if tail.strip(" :-=") else None
                if value is None:          # the first filled cell to the right, only if it is a number
                    right = [x for x in row[c + 1:] if x is not None and not (isinstance(x, float) and pd.isna(x))
                             and str(x).strip()]
                    value = _num_in(right[0]) if right else None
                if value is None and r + 1 < len(df):
                    value = _num_in(df.iloc[r + 1].tolist()[c] if c < df.shape[1] else None)
                if value is not None:
                    found[key] = value
    return found.get("open"), found.get("close")


# ---------------------------------------------------------------- PDF / images
class ExtractedTxn(BaseModel):
    date: str = Field(description="DD-MM-YYYY")
    narration: str
    reference: str = ""
    debit: float = Field(0, description="withdrawal amount, 0 if none")
    credit: float = Field(0, description="deposit amount, 0 if none")
    balance: Optional[float] = Field(None, description="running balance after this row; negative if overdrawn (Dr)")


class ExtractedPage(BaseModel):
    opening_balance: Optional[float] = Field(None, description="opening balance if printed on these pages")
    transactions: list[ExtractedTxn]


EXTRACT_SYSTEM = (
    "You read Indian bank statements exactly as printed. Return every transaction row, in the "
    "order printed, with amounts copied digit for digit. Never invent, merge, skip or round rows. "
    "Narrations that wrap onto several lines belong to one transaction. Ignore page headers, "
    "footers, summaries and 'B/F' or 'C/F' carry-forward lines."
)


def unlock_pdf(data: bytes, passwords: list[str]) -> bytes:
    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            if not pdf.is_encrypted:
                return data
    except pikepdf.PasswordError:
        pass
    for pwd in passwords:
        try:
            with pikepdf.open(io.BytesIO(data), password=pwd) as pdf:
                out = io.BytesIO()
                pdf.save(out)
                return out.getvalue()
        except pikepdf.PasswordError:
            continue
    raise StatementLocked("PDF is password-protected and none of the saved passwords worked.")


def _split_pdf(data: bytes, pages_per_part: int) -> list[bytes]:
    reader = PdfReader(io.BytesIO(data))
    parts = []
    for start in range(0, len(reader.pages), pages_per_part):
        writer = PdfWriter()
        for p in reader.pages[start:start + pages_per_part]:
            writer.add_page(p)
        buf = io.BytesIO()
        writer.write(buf)
        parts.append(buf.getvalue())
    return parts


def _to_txns(pages: list[ExtractedPage]) -> StatementData:
    txns = []
    for page in pages:
        for t in page.transactions:
            d = parse_date(t.date)
            if d is None or (not t.debit and not t.credit):
                continue
            txns.append(Txn(d, " ".join(t.narration.split()), round(abs(t.debit), 2),
                            round(abs(t.credit), 2), t.balance, t.reference))
    data = check_balances(StatementData(txns=txns))
    if pages and pages[0].opening_balance is not None and data.opening_balance is not None:
        if abs(pages[0].opening_balance - data.opening_balance) > 0.01:
            data.problems.append(
                f"Printed opening balance {pages[0].opening_balance} differs from computed {data.opening_balance}"
            )
    return data


def read_pdf_tables(data: bytes, profile) -> Optional[StatementData]:
    """Digital PDFs whose transactions are laid out as a table (pdfplumber)."""
    import pdfplumber

    rows: list[list] = []
    pages: list[int] = []
    row_numbers: list[int] = []
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page_no, page in enumerate(pdf.pages, start=1):
            n = 0
            for table in page.extract_tables():
                for r in table:
                    n += 1
                    rows.append([(c or "").replace("\n", " ") if isinstance(c, str) else c for c in r])
                    pages.append(page_no)
                    row_numbers.append(n)
    if len(rows) < 3:
        return None
    width = max(len(r) for r in rows)
    df = pd.DataFrame([r + [None] * (width - len(r)) for r in rows])
    try:
        data_ = read_table(df, None, pages, row_numbers, profile.header_words)
    except ValueError:
        return None
    data_.parser = f"pdf-table:{profile.code}"
    return data_ if data_.txns else None


def pdf_first_text(data: bytes) -> str:
    try:
        reader = PdfReader(io.BytesIO(data))
        return "\n".join((p.extract_text() or "") for p in reader.pages[:2])
    except Exception:
        return ""


def read_pdf(data: bytes, llm: Optional[LLM], passwords: list[str], profile=None) -> StatementData:
    from .banks import detect

    data = unlock_pdf(data, passwords)
    profile = profile or detect(pdf_first_text(data))
    tables = read_pdf_tables(data, profile)
    if tables is not None and tables.passed:
        return tables
    # Text PDFs are read exactly, without AI; the AI reader is only for scans and odd layouts.
    from .pdf_text import parse_text_pdf

    parsed = parse_text_pdf(data)
    if parsed is not None and parsed.passed:
        return parsed
    best = min((x for x in (parsed, tables) if x is not None and x.txns), key=lambda x: len(x.issues), default=None)
    if llm is None or best is not None:
        if best is not None:
            return best          # halted at the gate; staff see the exact rows
        raise ValueError("This PDF is scanned; reading it needs the local AI.")
    pages = [
        llm.extract(ExtractedPage, EXTRACT_SYSTEM,
                    [pdf_block(part), text_block("Extract all transactions from these statement pages.")])
        for part in _split_pdf(data, getattr(llm, "pages_per_call", PDF_PAGES_PER_CALL))
    ]
    out = _to_txns(pages)
    out.parser = "local-ai-vision"
    return out


def read_image(data: bytes, media_type: str, llm: LLM) -> StatementData:
    page = llm.extract(ExtractedPage, EXTRACT_SYSTEM,
                       [image_block(data, media_type), text_block("Extract all transactions from this statement image.")])
    return _to_txns([page])


# ---------------------------------------------------------------- entry point
def header_signature(cells) -> str:
    """Normalised header row: the same bank export layout gives the same signature for every client."""
    norm = [re.sub(r"[^a-z]+", "", str(c).lower()) for c in cells if c is not None and not
            (isinstance(c, float) and pd.isna(c)) and str(c).strip()]
    return "|".join(norm)


def _match_format(df: pd.DataFrame, formats: list[dict]) -> Optional[dict]:
    if not formats:
        return None
    by_sig = {f["signature"]: f for f in formats}
    for r in range(min(len(df), 60)):
        f = by_sig.get(header_signature(df.iloc[r].tolist()))
        if f:
            cmap = dict(f["column_map"])
            cmap["header_row"] = r
            return {"name": f.get("name", ""), "column_map": cmap}
    return None


def _table(df: pd.DataFrame, llm: Optional[LLM], profile, column_map: Optional[dict],
           formats: Optional[list[dict]] = None) -> StatementData:
    text = " ".join(str(v) for v in df.head(25).fillna("").values.ravel())
    if profile.code == "OTHER":
        from .banks import detect
        profile = detect(text)
    if column_map:
        try:
            out = rows_to_statement(df, ColumnMap(**column_map))
            out.parser = "saved-column-map"
            if out.txns:
                return out
        except (IndexError, ValueError):
            pass                       # layout changed since the map was saved: try the other readers
    learned = _match_format(df, formats or [])
    if learned:
        out = rows_to_statement(df, ColumnMap(**learned["column_map"]))
        out.parser = f"saved-format:{learned['name']}"
        return out
    out = read_table(df, llm, header_words=profile.header_words)
    out.parser = f"table:{profile.code}"
    return out


def load_table(raw: bytes, filename: str) -> Optional[pd.DataFrame]:
    """Any spreadsheet-like statement as a raw grid, decided by the file's CONTENT, not its name:
    .xlsx/.xlsm (zip), old .xls (OLE, via xlrd), HTML tables saved as .xls (common in Indian net
    banking), and CSV/TSV/pipe/semicolon text. Returns None for PDFs and images."""
    head = raw[:8]
    if head.startswith(b"%PDF") or head.startswith((b"\x89PNG", b"\xff\xd8")):
        return None
    if head.startswith(b"PK"):
        sheets = pd.read_excel(io.BytesIO(raw), header=None, sheet_name=None, engine="openpyxl")
        return max(sheets.values(), key=len)
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        sheets = pd.read_excel(io.BytesIO(raw), header=None, sheet_name=None, engine="xlrd")
        return max(sheets.values(), key=len)
    text = raw.decode("utf-8-sig", errors="replace")
    if re.search(r"<\s*table", text[:200000], re.I):
        tables = pd.read_html(io.StringIO(text), header=None, flavor="lxml")
        if tables:
            df = max(tables, key=len)
            return pd.DataFrame(df.values.tolist())
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    width = max((len(r) for r in rows), default=0)
    return pd.DataFrame([r + [None] * (width - len(r)) for r in rows])


def preview_rows(raw: bytes, filename: str, n: int = 30) -> list[list[str]]:
    """First rows of an Excel/CSV statement, for the column-mapping screen."""
    df = load_table(raw, filename)
    if df is None:
        return []
    return [["" if pd.isna(c) else str(c) for c in df.iloc[i].tolist()] for i in range(min(n, len(df)))]
def read_statement(path: Path | str, llm: Optional[LLM], passwords: list[str] | None = None) -> StatementData:
    path = Path(path)
    return read_statement_bytes(path.read_bytes(), path.name, llm, passwords)


def read_statement_bytes(raw: bytes, filename: str, llm: Optional[LLM],
                         passwords: list[str] | None = None, bank_ledger: str = "",
                         column_map: Optional[dict] = None, formats: Optional[list[dict]] = None) -> StatementData:
    """Parse a statement held in memory (decrypted files never touch the disk).
    column_map: a map staff saved for this client's bank (generic fallback)."""
    from .banks import detect

    suffix = Path(filename).suffix.lower()
    profile = detect("", filename, bank_ledger)
    if suffix in (".xlsx", ".xlsm", ".xls", ".csv", ".txt", ".htm", ".html") or suffix == "":
        df = load_table(raw, filename)
        if df is not None:
            return _table(df, llm, profile, column_map, formats)
    if suffix == ".pdf" or raw[:5] == b"%PDF-":
        return read_pdf(raw, llm, passwords or [], None if profile.code == "OTHER" else profile)
    if llm is None:
        raise ValueError("Reading scanned images needs the AI model.")
    if suffix in (".jpg", ".jpeg", ".png", ".webp"):
        media = {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp"}[suffix[1:]]
        return read_image(raw, media, llm)
    raise ValueError(f"Unsupported statement file type: {suffix}")
