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
SUMMARY = re.compile(rf"({AMT})\s+(\d+)\s+(\d+)\s+({AMT})\s+({AMT})\s+({AMT})")


def _blocks(pages: list[str]) -> tuple[list[str], Optional[tuple]]:
    blocks: list[str] = []
    summary = None
    for text in pages:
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
            elif blocks:
                blocks[-1] += "\n" + line
    return blocks, summary


def parse_text_pdf(pdf_bytes: bytes) -> Optional[StatementData]:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    pages = [p.extract_text() or "" for p in reader.pages]
    if sum(len(p) for p in pages) < 200:
        return None  # scanned; needs the AI reader
    blocks, summary = _blocks(pages)
    rows = []
    for block in blocks:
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
        rows.append((d, narration, parse_amount(amount), bal, (ref or "").strip()))

    if len(rows) < 2:
        return None
    # Decide debit/credit from the balance movement.
    txns: list[Txn] = []
    opening = parse_amount(summary[0]) if summary else None
    prev = opening
    for i, (d, narration, amount, bal, ref) in enumerate(rows):
        if prev is None:  # no opening balance printed: first row's direction cannot be proven
            prev = bal + amount
        if abs(prev - amount - bal) < 0.01:
            txns.append(Txn(d, narration, amount, 0.0, bal, ref))
        else:
            txns.append(Txn(d, narration, 0.0, amount, bal, ref))
        prev = bal
    data = check_balances(StatementData(txns=txns))
    if summary:
        _open, dr_n, cr_n, debits, credits, closing = summary
        got = (sum(1 for t in txns if t.debit), sum(1 for t in txns if t.credit),
               round(sum(t.debit for t in txns), 2), round(sum(t.credit for t in txns), 2))
        want = (int(dr_n), int(cr_n), parse_amount(debits), parse_amount(credits))
        if got != want:
            data.problems.append(f"Bank summary says {want}, read {got}")
            data.balance_check = "totals do not match bank summary"
        elif data.balance_check == "ok":
            data.balance_check = "ok (matches bank's statement summary)"
    return data
