"""Reads text-based bank statement PDFs (HDFC, ICICI, SBI and similar layouts) without any AI.

Each transaction starts with a date at the start of a line; it ends with "<amount> <balance>".
Debit or credit is decided from how the running balance moves, which also proves each amount.
If this parser cannot explain the statement, the caller falls back to the AI reader.
"""
from __future__ import annotations

import io
import re
from typing import Optional

from pypdf import PdfReader

from caoffice.parsers.statements import StatementData, Txn, check_balances, parse_amount, parse_date

DATE_START = re.compile(r"^(\d{2}[/-]\d{2}[/-]\d{2,4})\s+(.*)$")
AMT = r"-?[\d,]+\.\d{2}"
TAIL = re.compile(rf"(?:(\S+)\s+)?(\d{{2}}[/-]\d{{2}}[/-]\d{{2,4}})\s+({AMT})\s+({AMT})(?:\s*(Cr|Dr))?\s*$", re.I)
TAIL_NO_VALUE_DATE = re.compile(rf"\s({AMT})\s+({AMT})(?:\s*(Cr|Dr))?\s*$", re.I)
PAGE_END = re.compile(r"^(Page No\s*\.?\s*:|STATEMENT SUMMARY)", re.I)
HEADER = re.compile(r"^Date\s+(Narration|Description|Particulars)", re.I)
OPENING_TEXT = re.compile(rf"(?:opening|op\.?)[ \t]*bal(?:ance)?\.?[ \t]*(?:as[ \t]+on[ \t]+[^ \t\n]+)?[ \t]*[:=]?[ \t]*(?:rs\.?|inr|₹)?[ \t]*({AMT})[ \t]*(Cr|Dr)?", re.I)
CLOSING_TEXT = re.compile(rf"(?:closing|cl\.?)[ \t]*bal(?:ance)?\.?[ \t]*(?:as[ \t]+on[ \t]+[^ \t\n]+)?[ \t]*[:=]?[ \t]*(?:rs\.?|inr|₹)?[ \t]*({AMT})[ \t]*(Cr|Dr)?", re.I)
SUMMARY = re.compile(rf"({AMT})\s+(\d+)\s+(\d+)\s+({AMT})\s+({AMT})\s+({AMT})")


def _blocks(pages: list[str]) -> tuple[list[str], Optional[tuple], list[int]]:
    blocks: list[str] = []
    block_pages: list[int] = []
    summary = None
    for page_no, text in enumerate(pages, start=1):
        in_table = True
        lines = text.splitlines()
        for i, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            if line.upper().startswith("STATEMENT SUMMARY") and i + 2 < len(lines):
                m = SUMMARY.search(lines[i + 2]) or SUMMARY.search(lines[i + 1])
                if m:
                    summary = m.groups()
            if PAGE_END.match(line):
                in_table = False
                continue
            if HEADER.match(line):
                in_table = True
                continue
            if not in_table:
                continue
            if DATE_START.match(line):
                blocks.append(line)
                block_pages.append(page_no)
            elif blocks:
                blocks[-1] += "\n" + line
    return blocks, summary, block_pages


def parse_text_pdf(pdf_bytes: bytes) -> Optional[StatementData]:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    pages = [p.extract_text() or "" for p in reader.pages]
    if sum(len(p) for p in pages) < 200:
        return None  # scanned; needs the AI reader
    blocks, summary, block_pages = _blocks(pages)
    rows = []
    row_on_page: dict[int, int] = {}
    for block, page_no in zip(blocks, block_pages):
        first = DATE_START.match(block.split("\n", 1)[0])
        d = parse_date(first.group(1))
        lines = block.split("\n")
        tail_line = None
        for idx, ln in enumerate(lines):
            m = TAIL.search(ln) or TAIL_NO_VALUE_DATE.search(ln)
            if m:
                tail_line = (idx, m)
                break
        if d is None or tail_line is None:
            continue
        idx, m = tail_line
        groups = m.groups()
        if len(groups) == 5:
            ref, _vd, amount, balance, flag = groups
            narr_part = lines[idx][:m.start()]
        else:
            amount, balance, flag = groups
            ref, narr_part = "", lines[idx][:m.start()]
        if idx == 0:
            narr_part = first.group(2)[: len(first.group(2)) - (len(lines[0]) - m.start())] if m.start() > 0 else ""
        narration_lines = (lines[:idx] + [narr_part] + lines[idx + 1:])
        narration = " ".join(narration_lines)
        narration = narration[len(first.group(1)):] if narration.startswith(first.group(1)) else narration
        narration = re.sub(r"\s+", " ", narration).strip()
        bal = parse_amount(balance)
        if flag and flag.lower() == "dr":
            bal = -abs(bal)
        row_on_page[page_no] = row_on_page.get(page_no, 0) + 1
        rows.append((d, narration, parse_amount(amount), bal, (ref or "").strip(), parse_date(_vd) if len(groups) == 5 else None,
                     page_no, row_on_page[page_no]))

    if len(rows) < 2:
        return None
    # Decide debit/credit from the balance movement.
    txns: list[Txn] = []
    opening = parse_amount(summary[0]) if summary else None
    closing_printed = None
    if opening is None:
        # "Opening Balance : 1,00,000.00 Cr" printed above the table (most banks). Without it the first
        # line's direction cannot be proven here; the workflow then asks staff to confirm the opening.
        full = "\n".join(pages)
        m = OPENING_TEXT.search(full)
        if m:
            opening = parse_amount(m.group(1)) * (-1 if (m.group(2) or "").lower() == "dr" else 1)
        m = CLOSING_TEXT.search(full)
        if m:
            closing_printed = parse_amount(m.group(1)) * (-1 if (m.group(2) or "").lower() == "dr" else 1)
    prev = opening
    for i, (d, narration, amount, bal, ref, vd, page_no, row_no) in enumerate(rows):
        if prev is None:  # no opening balance printed: first row's direction cannot be proven
            prev = bal + amount
        if abs(prev - amount - bal) < 0.01:
            txns.append(Txn(d, narration, amount, 0.0, bal, ref, vd, page_no, row_no))
        else:
            txns.append(Txn(d, narration, 0.0, amount, bal, ref, vd, page_no, row_no))
        prev = bal
    data = StatementData(txns=txns, parser="text-pdf")
    if summary:
        data.printed_opening, data.printed_closing = parse_amount(summary[0]), parse_amount(summary[5])
    else:
        data.printed_opening, data.printed_closing = opening, closing_printed
    data = check_balances(data)
    if summary:
        _open, dr_n, cr_n, debits, credits, closing = summary
        got = (sum(1 for t in txns if t.debit), sum(1 for t in txns if t.credit),
               round(sum(t.debit for t in txns), 2), round(sum(t.credit for t in txns), 2))
        want = (int(dr_n), int(cr_n), parse_amount(debits), parse_amount(credits))
        if got != want:
            from .verify import Issue
            data.issues.append(Issue(-1, None, None, f"Bank summary says {want} (debit count, credit count, debits, "
                                                       f"credits) but {got} was read."))
            data.problems.append(f"Bank summary says {want}, read {got}")
            data.balance_check = f"HALTED: totals do not match the bank's summary"
        elif data.balance_check == "ok":
            data.balance_check = "ok (matches bank's statement summary)"
    return data
