"""Zero-tolerance balance gate. Pure arithmetic in whole paise: no floats, no AI.

Check 1: opening + sum(credits) - sum(debits) == closing           (tolerance Rs 0.00)
Check 2: every row: previous balance + credit - debit == this balance

A statement that fails either check is HALTED: its lines are not classified and cannot be posted
until staff correct the exact rows reported here (or a partner accepts it with a written reason).
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Optional


def paise(value: Optional[float]) -> Optional[int]:
    if value is None:
        return None
    return int((Decimal(str(value)) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def rupees(p: int) -> str:
    sign = "-" if p < 0 else ""
    p = abs(p)
    return f"{sign}{p // 100:,}.{p % 100:02d}"


@dataclass
class Issue:
    index: int                    # position in the statement (0-based), -1 for whole-statement problems
    source_page: Optional[int]
    source_row: Optional[int]
    problem: str


def verify(txns, opening: Optional[float], closing: Optional[float]) -> list[Issue]:
    """txns: objects with debit, credit, balance, source_page, source_row (in statement order)."""
    issues: list[Issue] = []
    if not txns:
        return [Issue(-1, None, None, "No transactions found in the statement.")]
    if any(t.balance is None for t in txns):
        missing = [i for i, t in enumerate(txns) if t.balance is None]
        t = txns[missing[0]]
        issues.append(Issue(missing[0], t.source_page, t.source_row,
                            f"{len(missing)} line(s) have no running balance, so they cannot be proved."))
        return issues
    # Check 2: row continuity
    prev = paise(opening) if opening is not None else None
    for i, t in enumerate(txns):
        bal, dr, cr = paise(t.balance), paise(t.debit), paise(t.credit)
        if dr and cr:
            issues.append(Issue(i, t.source_page, t.source_row, "Line has both a debit and a credit."))
        if dr < 0 or cr < 0:
            issues.append(Issue(i, t.source_page, t.source_row,
                                "Line has a negative amount: put withdrawals in Debit and deposits in Credit."))
        if not dr and not cr:
            issues.append(Issue(i, t.source_page, t.source_row, "Line has no amount."))
        if prev is not None and prev + cr - dr != bal:
            issues.append(Issue(i, t.source_page, t.source_row,
                                f"Balance should be {rupees(prev + cr - dr)} but statement shows {rupees(bal)} "
                                f"(difference {rupees(bal - (prev + cr - dr))})."))
        prev = bal
    # Check 1: totals
    if opening is not None and closing is not None:
        total = paise(opening) + sum(paise(t.credit) for t in txns) - sum(paise(t.debit) for t in txns)
        if total != paise(closing):
            issues.append(Issue(-1, None, None,
                                f"Opening {rupees(paise(opening))} + credits - debits = {rupees(total)}, "
                                f"but closing balance is {rupees(paise(closing))}."))
    return issues
