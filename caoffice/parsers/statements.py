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


@dataclass
class StatementData:
    txns: list[Txn]
    opening_balance: Optional[float] = None
    closing_balance: Optional[float] = None
    balance_check: str = "not checked"
    problems: list[str] = field(default_factory=list)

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
    negative = text.startswith("(") and text.endswith(")")
    match = re.search(r"-?\d+(?:\.\d+)?", text)
    if not match:
        return 0.0
    num = float(match.group())
    return -abs(num) if negative else num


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
    """Verify each row: previous balance - debit + credit = this balance.
    Fixes the order if the bank lists newest first."""
    txns = data.txns
    if len(txns) < 2 or any(t.balance is None for t in txns):
        data.balance_check = "no running balance in statement; totals not verified"
        return data

    def mismatches(rows: list[Txn]) -> list[int]:
        bad = []
        for i in range(1, len(rows)):
            expected = rows[i - 1].balance - rows[i].debit + rows[i].credit
            if abs(expected - rows[i].balance) > 0.01:
                bad.append(i)
        return bad

    bad = mismatches(txns)
    if bad:
        reversed_rows = list(reversed(txns))
        bad_rev = mismatches(reversed_rows)
        if len(bad_rev) < len(bad):
            txns, bad = reversed_rows, bad_rev
            data.txns = txns
    first = txns[0]
    data.opening_balance = round(first.balance + first.debit - first.credit, 2)
    data.closing_balance = txns[-1].balance
    if bad:
        data.balance_check = f"{len(bad)} row(s) do not match the running balance"
        for i in bad[:20]:
            t = txns[i]
            data.problems.append(
                f"{t.txn_date:%d-%m-%Y} '{t.narration[:40]}' Dr {t.debit} Cr {t.credit} Bal {t.balance}"
            )
    else:
        data.balance_check = "ok"
    return data


# ---------------------------------------------------------------- Excel / CSV
HEADER_WORDS = {
    "date": ("txn date", "transaction date", "tran date", "value date", "date"),
    "narration": ("narration", "description", "particulars", "remarks", "details", "transaction details"),
    "debit": ("withdrawal", "debit", "dr amount", "withdrawals", "paid out", "dr"),
    "credit": ("deposit", "credit", "cr amount", "deposits", "paid in", "cr"),
    "balance": ("balance", "closing balance", "running balance"),
    "reference": ("chq", "cheque", "ref", "reference", "utr"),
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


def _match(cell: str, words: tuple[str, ...]) -> bool:
    cell = cell.lower().strip().replace(".", "")
    return any(cell == w or cell.startswith(w + " ") or cell.startswith(w + "(") or w in cell.split() or cell.startswith(w)
               for w in words)


def _guess_columns(df: pd.DataFrame) -> Optional[ColumnMap]:
    for r in range(min(len(df), 60)):
        cells = [str(c) if not pd.isna(c) else "" for c in df.iloc[r].tolist()]
        found: dict[str, int] = {}
        for idx, cell in enumerate(cells):
            if not cell.strip():
                continue
            low = cell.lower()
            for key in ("balance", "narration", "date", "reference", "drcr", "debit", "credit", "amount"):
                if key in found:
                    continue
                if key == "date" and "value date" in low and "date" in found:
                    continue
                if _match(low, HEADER_WORDS[key]):
                    # "Balance" must not be claimed as debit/credit and vice versa
                    if key in ("debit", "credit", "amount") and "balance" in low:
                        continue
                    if key == "date" and "value" in low and any(
                        "date" in c.lower() and "value" not in c.lower() for c in cells
                    ):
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


def read_table(df: pd.DataFrame, llm: Optional[LLM]) -> StatementData:
    cmap = _guess_columns(df)
    if cmap is None:
        if llm is None:
            raise ValueError("Could not find the header row in this statement.")
        cmap = _ask_columns(df, llm)
    txns: list[Txn] = []
    for r in range(cmap.header_row + 1, len(df)):
        row = df.iloc[r].tolist()
        d = parse_date(row[cmap.date])
        if d is None:
            continue
        narration = " ".join(str(row[cmap.narration]).split()) if not pd.isna(row[cmap.narration]) else ""
        if cmap.debit is not None and cmap.credit is not None:
            debit, credit = abs(parse_amount(row[cmap.debit])), abs(parse_amount(row[cmap.credit]))
        else:
            amt = parse_amount(row[cmap.amount])
            flag = str(row[cmap.drcr]).lower() if cmap.drcr is not None else ""
            is_debit = flag.startswith("d") or (not flag and amt < 0)
            debit, credit = (abs(amt), 0.0) if is_debit else (0.0, abs(amt))
        if debit == 0 and credit == 0:
            continue
        bal = parse_amount(row[cmap.balance]) if cmap.balance is not None else None
        if cmap.balance is not None:
            flag = str(row[cmap.balance]).lower()
            if flag.rstrip().endswith("dr") and bal is not None:
                bal = -abs(bal)
        ref = ""
        if cmap.reference is not None and not pd.isna(row[cmap.reference]):
            ref = str(row[cmap.reference]).strip()
        txns.append(Txn(d, narration, round(debit, 2), round(credit, 2), bal, ref))
    return check_balances(StatementData(txns=txns))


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


def read_pdf(data: bytes, llm: Optional[LLM], passwords: list[str]) -> StatementData:
    data = unlock_pdf(data, passwords)
    # Text PDFs are read exactly, without AI; the AI reader is only for scans and odd layouts.
    from .pdf_text import parse_text_pdf

    parsed = parse_text_pdf(data)
    if parsed is not None and parsed.balance_check.startswith("ok"):
        return parsed
    if llm is None:
        if parsed is not None:
            return parsed
        raise ValueError("This PDF is scanned; reading it needs the AI model.")
    pages = [
        llm.extract(ExtractedPage, EXTRACT_SYSTEM,
                    [pdf_block(part), text_block("Extract all transactions from these statement pages.")])
        for part in _split_pdf(data, getattr(llm, "pages_per_call", PDF_PAGES_PER_CALL))
    ]
    return _to_txns(pages)


def read_image(data: bytes, media_type: str, llm: LLM) -> StatementData:
    page = llm.extract(ExtractedPage, EXTRACT_SYSTEM,
                       [image_block(data, media_type), text_block("Extract all transactions from this statement image.")])
    return _to_txns([page])


# ---------------------------------------------------------------- entry point
def read_statement(path: Path | str, llm: Optional[LLM], passwords: list[str] | None = None) -> StatementData:
    path = Path(path)
    return read_statement_bytes(path.read_bytes(), path.name, llm, passwords)


def read_statement_bytes(raw: bytes, filename: str, llm: Optional[LLM],
                         passwords: list[str] | None = None) -> StatementData:
    """Parse a statement held in memory (decrypted files never touch the disk)."""
    suffix = Path(filename).suffix.lower()
    if suffix in (".xlsx", ".xlsm", ".xls"):
        sheets = pd.read_excel(io.BytesIO(raw), header=None, sheet_name=None)
        df = max(sheets.values(), key=len)
        return read_table(df, llm)
    if suffix in (".csv", ".txt"):
        text = raw.decode("utf-8-sig", errors="replace")
        # Banks put title lines above the table, so rows have different lengths.
        sample = text[:4096]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        rows = list(csv.reader(io.StringIO(text), dialect))
        width = max((len(r) for r in rows), default=0)
        df = pd.DataFrame([r + [None] * (width - len(r)) for r in rows])
        return read_table(df, llm)
    if suffix == ".pdf":
        return read_pdf(raw, llm, passwords or [])
    if llm is None:
        raise ValueError("Reading scanned images needs the AI model.")
    if suffix in (".jpg", ".jpeg", ".png", ".webp"):
        media = {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp"}[suffix[1:]]
        return read_image(raw, media, llm)
    raise ValueError(f"Unsupported statement file type: {suffix}")
