"""Stage 5 pre-flight: nothing is sent to Tally unless every check here passes.

Checks, in order: Tally answers, the client's company is open, every voucher date is on or after the
company's 'books beginning from' date, every ledger and voucher type used exists in the live company
(not just our cached copy), the bank ledger sits under a bank group, and each voucher balances to the
paisa. Problems are returned in plain words for the screen; nothing is half-posted.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .client import CompanyInfo, TallyClient, TallyError, Voucher

BANK_PARENTS = {"bank accounts", "bank od a/c", "bank occ a/c"}


@dataclass
class Preflight:
    problems: list[str] = field(default_factory=list)
    company: CompanyInfo | None = None
    live_ledgers: dict[str, str] = field(default_factory=dict)   # name -> parent group

    @property
    def ok(self) -> bool:
        return not self.problems


def check(tally: TallyClient, company: str, vouchers: list[Voucher], bank_ledgers: set[str] = frozenset(),
          allow_missing: set[str] = frozenset()) -> Preflight:
    pf = Preflight()
    try:
        open_now = tally.companies()
    except TallyError as exc:
        pf.problems.append(str(exc))
        return pf
    if company not in open_now:
        pf.problems.append(f"Company '{company}' is not open in Tally (open: {', '.join(open_now) or 'none'}). "
                           "Open it in TallyPrime and try again.")
        return pf
    pf.company = tally.company_info(company)
    books_from = pf.company.books_from if pf.company else None
    pf.live_ledgers = {l.name: l.parent for l in tally.ledgers(company)}
    types = set(tally.voucher_types(company))

    missing_ledgers: dict[str, int] = {}
    missing_types: set[str] = set()
    early = 0
    for v in vouchers:
        try:
            TallyClient.voucher_xml(v)
        except ValueError:
            pf.problems.append(f"Voucher of {v.date:%d-%m-%Y} does not balance; nothing was sent.")
        if books_from and v.date < books_from:
            early += 1
        if types and v.voucher_type not in types:
            missing_types.add(v.voucher_type)
        for line in v.lines:
            if line.ledger not in pf.live_ledgers and line.ledger not in allow_missing:
                missing_ledgers[line.ledger] = missing_ledgers.get(line.ledger, 0) + 1
    if early:
        pf.problems.append(f"{early} voucher(s) are dated before the company's books begin "
                           f"({books_from:%d-%m-%Y}). Check the company or the statement period.")
    for name, n in sorted(missing_ledgers.items()):
        pf.problems.append(f"Ledger '{name}' is not in Tally company '{company}' ({n} voucher(s)). "
                           "Create it in Tally or pick another ledger, then sync ledgers.")
    for t in sorted(missing_types):
        pf.problems.append(f"Voucher type '{t}' does not exist in '{company}'.")
    for b in sorted(bank_ledgers):
        parent = pf.live_ledgers.get(b)
        if parent is not None and parent.lower() not in BANK_PARENTS:
            pf.problems.append(f"'{b}' is under '{parent}', not a bank group. Check the bank ledger in Tally.")
    return pf
