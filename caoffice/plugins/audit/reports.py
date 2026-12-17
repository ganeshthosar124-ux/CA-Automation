"""Audit working papers from the books. Plain rules, no AI. Every line is a point to CHECK, not a finding:
the books do not show who was finally paid, the bill, or a lower-deduction certificate.

Limits come from audit_rules.engine.THRESHOLDS, so they are changed in one place.
Each report is {key, title, note, columns, money (column numbers), rows, count_is_alert}.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date

from caoffice.audit_rules.engine import PARTNER_PAY, TDS_PATTERNS, THRESHOLDS, TRANSPORT
from caoffice.tally_connector.books import Books, Entry

CASH = {"Cash-in-Hand"}
MONEY = CASH | {"Bank Accounts", "Bank OD A/c", "Bank OCC A/c"}
LOANS = {"Loans (Liability)", "Unsecured Loans", "Secured Loans"}
EXPENSES = {"Purchase Accounts", "Direct Expenses", "Indirect Expenses"}
INCOMES = {"Sales Accounts", "Direct Incomes", "Indirect Incomes"}
PARTIES = {"Sundry Creditors", "Sundry Debtors"}
RATE_NOTE = {"194I rent": 10, "194J professional/technical": 10, "194H commission": 2, "194A interest": 10}
GOODS_LIMIT, GOODS_RATE = 50_00_000, 0.1
PARTNER = "194T partner"


def rs(paise: int) -> float:
    return paise / 100


def limit(key: str) -> int:
    return THRESHOLDS[key] * 100


def _report(key, title, note, columns, money, rows, alert=True) -> dict:
    return {"key": key, "title": title, "note": note, "columns": columns, "money": money, "rows": rows, "alert": alert}


def _ref(e: Entry) -> list:
    return [e.date.isoformat(), e.type, e.number]


def trial_balance(b: Books) -> dict:
    debit, credit = defaultdict(int), defaultdict(int)
    for e in b.entries:
        for name, amount in e.lines:
            (debit if amount > 0 else credit)[name] += abs(amount)
    rows = [[x.name, x.group, x.main, rs(x.opening), rs(debit[x.name]), rs(credit[x.name]), rs(x.closing)]
            for x in sorted(b.ledgers.values(), key=lambda x: (x.main, x.name))
            if x.opening or x.closing or debit[x.name] or credit[x.name]]
    return _report("tb", "Trial balance", "Balances: debit is plus, credit is minus. From Tally.",
                   ["Ledger", "Group", "Main group", "Opening", "Debit", "Credit", "Closing"], [3, 4, 5, 6], rows, False)


def _cash_moves(b: Books, paid: bool):
    """(entry, other ledger, paise) for every entry where cash was paid (or received)."""
    sign = -1 if paid else 1
    for e in b.entries:
        cash = sum(a for n, a in e.lines if b.main(n) in CASH) * sign
        if cash <= 0:
            continue
        for name, amount in e.lines:
            if b.main(name) not in MONEY and -amount * sign > 0:
                yield e, name, min(-amount * sign, cash)


def cash_payments(b: Books) -> dict:
    days: dict[tuple, list] = defaultdict(list)
    for e, name, amount in _cash_moves(b, True):
        if b.main(name) in EXPENSES | {"Sundry Creditors", "Fixed Assets"}:
            days[(e.date, name)].append((e, amount))
    rows = []
    for (day, name), items in sorted(days.items()):
        total = sum(a for _, a in items)
        transport = TRANSPORT.search(name) or any(TRANSPORT.search(e.narration) for e, _ in items)
        cap = limit("cash_40a3_transport_per_day" if transport else "cash_40a3_per_day")
        if total > cap:
            rows.append([day.isoformat(), name, b.main(name), ", ".join(e.number for e, _ in items), rs(total), rs(cap)])
    return _report("cash_paid", "Cash payments over the limit",
                   "Section 40A(3) [2025 Act: 36(4)]. Total to one ledger in a day. If it is an expense ledger, check "
                   "that one person was paid. For fixed assets the cost is not allowed for depreciation (43(1)).",
                   ["Date", "Ledger", "Main group", "Vouchers", "Cash paid", "Limit"], [4, 5], rows)


def cash_receipts(b: Books) -> dict:
    days: dict[tuple, list] = defaultdict(list)
    for e, name, amount in _cash_moves(b, False):
        if b.main(name) not in LOANS:                    # loans come under 269SS
            days[(e.date, name)].append((e, amount))
    rows = [[day.isoformat(), name, b.main(name), ", ".join(e.number for e, _ in items), rs(sum(a for _, a in items))]
            for (day, name), items in sorted(days.items()) if sum(a for _, a in items) >= limit("cash_269st_per_day")]
    return _report("cash_received", "Cash received of Rs 2 lakh or more",
                   "Section 269ST [2025 Act: 186]. Total from one ledger in a day. If it is the cash sales ledger, check "
                   "whether one customer paid it. Several days' cash for ONE bill also counts: check that by hand.",
                   ["Date", "Ledger", "Main group", "Vouchers", "Cash received"], [4], rows)


def cash_loans(b: Books) -> dict:
    cap = limit("loan_269ss_269t")
    balance = {n: -x.opening for n, x in b.ledgers.items() if x.main in LOANS}      # owed to the lender: plus
    rows = []
    for e in b.entries:
        groups = {b.main(n) for n, _ in e.lines}
        mode = "cash" if groups & CASH else "journal" if not groups & MONEY else ""
        for name, amount in e.lines:
            if name not in balance:
                continue
            before = balance[name]
            balance[name] -= amount
            if not mode:
                continue
            taken = amount < 0
            tested = max(abs(amount), before + abs(amount) if taken else before)    # the law looks at the balance too
            if tested >= cap:
                rows.append(_ref(e) + [name, "taken (269SS)" if taken else "repaid (269T)", mode, rs(abs(amount)),
                                       rs(before)])
    return _report("cash_loans", "Loans taken or repaid in cash or by journal",
                   "Sections 269SS / 269T [2025 Act: 185 / 188], 3CD clause 31. The limit of Rs 20,000 counts the balance "
                   "already owed. Loans from banks and Government are exempt. Journal lines may only be interest or a "
                   "transfer: check them.",
                   ["Date", "Type", "Number", "Lender", "What", "Mode", "Amount", "Owed before"], [6, 7], rows)


def negative_cash(b: Books) -> dict:
    rows = []
    for led in (x for x in b.ledgers.values() if x.main in CASH):
        moves = defaultdict(int)
        for e in b.entries:
            for name, amount in e.lines:
                if name == led.name:
                    moves[e.date] += amount
        running = led.opening
        for day in sorted(moves):
            running += moves[day]
            if running < 0:
                rows.append([day.isoformat(), led.name, rs(running)])
    return _report("negative_cash", "Days with negative cash", "Cash balance at the end of the day is below zero.",
                   ["Date", "Cash ledger", "Balance"], [2], rows)


def _section(name: str) -> str:
    low = name.lower().replace(" ", "")
    for code in ("194i", "194j", "194h", "194a", "194c", "194q", "194t"):
        if code in low:
            return code[:3] + code[3:].upper()
    return ""


def _is_tds(b: Books, name: str) -> bool:
    return b.main(name) in {"Duties & Taxes", "Current Liabilities", "Provisions"} and "tds" in name.lower()


def _party(b: Books, e: Entry, expense: str) -> str:
    credits = [(-a, n) for n, a in e.lines if a < 0 and b.main(n) not in MONEY | EXPENSES and not _is_tds(b, n)
               and b.main(n) != "Duties & Taxes"]
    return max(credits)[1] if credits else f"(paid direct) {expense}"


def tds(b: Books, entity_type: str = "") -> dict:
    """What each party was credited under a TDS head, the TDS that would be due, and the TDS found in the books."""
    bills: dict[tuple, list[int]] = defaultdict(list)
    months: dict[tuple, dict] = defaultdict(lambda: defaultdict(int))
    for e in b.entries:
        for name, amount in e.lines:
            main = b.main(name)
            if main not in EXPENSES:
                continue
            section = "194Q goods" if main == "Purchase Accounts" else next(
                (label for label, (pattern, _, _) in TDS_PATTERNS.items() if pattern.search(name)), "")
            if PARTNER_PAY.search(name):
                section = PARTNER if entity_type in ("partnership", "llp") else ""
            if section:
                key = (_party(b, e, name), section)
                if amount > 0:
                    bills[key].append(amount)
                months[key][(e.date.year, e.date.month)] += amount
    deducted: dict[tuple, int] = defaultdict(int)
    for e in b.entries:
        found = [(n, -a) for n, a in e.lines if _is_tds(b, n) and not any(b.main(x) in MONEY and y < 0 and a > 0
                                                                        for x, y in e.lines)]
        for name, amount in found:
            expense = next((n for n, _ in e.lines if b.main(n) in EXPENSES), "")
            others = [(abs(a), n) for n, a in e.lines if b.main(n) not in MONEY | EXPENSES | {"Duties & Taxes"}
                      and not _is_tds(b, n)]
            party = max(others)[1] if others else f"(paid direct) {expense}" if expense else ""
            if party:
                deducted[(party, _section(name))] += amount
    rows = []
    for (party, section), amounts in sorted(bills.items()):
        total = sum(months[(party, section)].values())
        led = b.ledgers.get(party)
        pan = led.pan if led else ""
        note = []
        if section == "194C contractor":
            small = pan[3:4] in ("P", "H") if len(pan) == 10 else False
            rate = 1 if small else 2
            base = total if total > limit("tds_194c_aggregate") else sum(a for a in amounts if a > limit("tds_194c_single"))
        elif section == "194I rent":
            rate = RATE_NOTE[section]
            base = sum(v for v in months[(party, section)].values() if v > limit("tds_194i_per_month"))
            note.append("2% if plant or machinery")
        elif section == "194Q goods":
            rate, base = GOODS_RATE, max(0, total - GOODS_LIMIT * 100)
            note.append("only if last year's turnover was over Rs 10 crore")
        elif section == PARTNER:
            rate, base = 10, total if total > limit("tds_194t_aggregate") else 0
        else:
            rate = RATE_NOTE[section]
            base = total if total > limit(TDS_PATTERNS[section][1]) else 0
            if section.startswith("194J"):
                note.append("2% if technical services")
        if base <= 0:
            continue
        if not pan and not party.startswith("(paid direct)"):
            note.append("no PAN in Tally (20% may apply)")
        if party.startswith("(paid direct)"):
            note.append("no party ledger: check how many people were paid")
        due = round(base * rate / 100)
        # TDS ledgers named with the section go to that section; the rest fills what is still short.
        have = deducted.pop((party, section[:4]), 0)
        if have < due:
            general = deducted.get((party, ""), 0)
            used = min(general, due - have)
            deducted[(party, "")] = general - used
            have += used
        short = due - have
        rows.append([party, pan, section, rs(total), rs(base), rate, rs(due), rs(have), rs(short),
                     "Short" if short > 100 else "OK", "; ".join(note)])
    rows.sort(key=lambda r: (r[9] == "OK", -r[8]))
    return _report("tds", "TDS working",
                   "Expense ledgers are matched to a TDS head by their NAME, so a ledger named 'Site expenses' is not "
                   "picked up. Limits and rates are the general ones. Tally figures are before GST. [2025 Act: s.393]",
                   ["Party", "PAN", "Head", "Booked", "Liable", "Rate %", "TDS due", "TDS in books", "Short", "Result",
                    "Check"], [3, 4, 6, 7, 8], rows)


def journals(b: Books) -> dict:
    rows = []
    for e in b.entries:
        if "journal" not in e.type.lower():
            continue
        total = sum(a for _, a in e.lines if a > 0)
        why = []
        if not e.narration:
            why.append("no narration")
        if total >= 10_000_00 and total % 10_000_00 == 0:
            why.append("round amount")
        if len(e.lines) > 6:
            why.append(f"{len(e.lines)} ledgers")
        if (e.date.month, e.date.day) == (3, 31):
            why.append("year-end entry")
        if {b.main(n) for n, _ in e.lines} & CASH:
            why.append("cash in a journal")
        if why:
            rows.append(_ref(e) + [" / ".join(n for n, _ in e.lines[:3]), rs(total), e.narration[:120], ", ".join(why)])
    return _report("journals", "Journal entries to look at", "Round means a multiple of Rs 10,000.",
                   ["Date", "Type", "Number", "Ledgers", "Amount", "Narration", "Why"], [4], rows)


def vouchers(b: Books) -> dict:
    rows = []
    numbers: dict[tuple, list[Entry]] = defaultdict(list)
    same: dict[tuple, list[Entry]] = defaultdict(list)
    for e in b.entries:
        if e.number:
            numbers[(e.type, e.number)].append(e)
        total = sum(a for _, a in e.lines if a > 0)
        if total >= limit("duplicate_min_amount"):
            same[(e.type, tuple(sorted(e.lines)))].append(e)
    for (kind, number), items in numbers.items():
        if len(items) > 1:
            rows.append([items[0].date.isoformat(), kind, number, "same number used " + str(len(items)) + " times",
                         ", ".join(e.date.isoformat() for e in items[:6]), None])
    for (kind, lines), items in same.items():
        for a, c in zip(items, items[1:]):
            if (c.date - a.date).days <= THRESHOLDS["duplicate_days"]:
                rows.append([c.date.isoformat(), kind, c.number, f"same ledgers and amount as number {a.number}",
                             a.date.isoformat(), rs(sum(x for _, x in lines if x > 0))])
    rows.sort()
    return _report("vouchers", "Repeated vouchers", "Number repeated in the same voucher type, or the same entry within "
                   f"{THRESHOLDS['duplicate_days']} days. Numbers that restart every month are normal.",
                   ["Date", "Type", "Number", "What", "Other dates", "Amount"], [5], rows)


def balance_checks(b: Books) -> dict:
    moved = {n for e in b.entries for n, _ in e.lines}
    rows = []
    for x in sorted(b.ledgers.values(), key=lambda x: (x.main, x.name)):
        why = []
        if x.main == "Sundry Debtors" and x.closing < 0:
            why.append("debtor with credit balance (advance?)")
        if x.main == "Sundry Creditors" and x.closing > 0:
            why.append("creditor with debit balance (advance?)")
        if x.main == "Suspense A/c" and x.closing:
            why.append("suspense not cleared")
        if x.main in CASH and x.closing < 0:
            why.append("negative cash")
        if x.main in PARTIES and x.closing and x.name not in moved:
            why.append("no entry in the period (old balance)")
        if x.main == "Duties & Taxes" and x.closing < 0:
            why.append("tax payable: check it was paid in time (43B)")
        if not x.main:
            why.append("group not recognised: left out of the group-based reports")
        if why:
            rows.append([x.name, x.group, rs(x.closing), "; ".join(why)])
    return _report("balances", "Balance sheet checks", "Debit is plus, credit is minus.",
                   ["Ledger", "Group", "Closing", "Why"], [2], rows)


def masters(b: Books) -> dict:
    turnover = defaultdict(int)
    for e in b.entries:
        for n, a in e.lines:
            turnover[n] += abs(a)
    rows = []
    for x in b.ledgers.values():
        if x.main in PARTIES and turnover[x.name]:
            missing = [label for label, value in (("GSTIN", x.gstin), ("PAN", x.pan)) if not value]
            if missing:
                rows.append([x.name, x.main, rs(turnover[x.name]), " and ".join(missing)])
    rows.sort(key=lambda r: -r[2])
    return _report("masters", "Parties without GSTIN or PAN", "Largest first. An unregistered party has no GSTIN.",
                   ["Party", "Group", "Debit + credit in the period", "Missing"], [2], rows)


def variance(b: Books) -> dict:
    months = []
    y, m = b.from_date.year, b.from_date.month
    while (y, m) <= (b.to_date.year, b.to_date.month):
        months.append((y, m))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    sums: dict[str, dict] = defaultdict(lambda: defaultdict(int))
    for e in b.entries:
        for n, a in e.lines:
            if b.main(n) in EXPENSES | INCOMES:
                sums[n][(e.date.year, e.date.month)] += a if b.main(n) in EXPENSES else -a
    rows = []
    for name in sorted(sums, key=lambda n: (b.main(n), n)):
        values = [sums[name][k] for k in months]
        high = []
        for i, v in enumerate(values):
            rest = values[:i] + values[i + 1:]
            usual = sum(rest) / len(rest) if rest else 0
            if len(values) >= 3 and v > 2 * usual and v - usual >= 25_000_00:
                high.append(date(*months[i], 1).strftime("%b %Y"))
        rows.append([name, b.main(name)] + [rs(v) for v in values] + [rs(sum(values)), ", ".join(high)])
    rows.sort(key=lambda r: not r[-1])
    return _report("variance", "Income and expenses month by month",
                   "High month: more than double the average of the other months, and at least Rs 25,000 above it.",
                   ["Ledger", "Main group"] + [date(*k, 1).strftime("%b %y") for k in months] + ["Total", "High months"],
                   list(range(2, 3 + len(months))), rows, False)


def clause44(b: Books) -> dict:
    heads = ["Registered (regular)", "Composition", "Not registered", "No party in the entry"]
    sums: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for e in b.entries:
        for name, amount in e.lines:
            if b.main(name) not in EXPENSES:
                continue
            vendors = [(abs(a), n) for n, a in e.lines if b.main(n) in PARTIES]
            led = b.ledgers[max(vendors)[1]] if vendors else None
            col = 3 if led is None else 1 if "composition" in led.gst_type.lower() else 0 if led.gstin else 2
            sums[name][col] += amount
    rows = [[n, b.main(n), rs(sum(v))] + [rs(x) for x in v] for n, v in sorted(sums.items()) if any(v)]
    if rows:
        rows.append(["Total", ""] + [round(sum(r[i] for r in rows), 2) for i in range(2, 7)])
    return _report("clause44", "Expenses by GST status of the supplier (clause 44)",
                   "Draft for 3CD clause 44. Salary, depreciation and bank interest are normally left out, and exempt "
                   "supplies from registered suppliers have their own column in the form: move those by hand.",
                   ["Expense", "Main group", "Total"] + heads, [2, 3, 4, 5, 6], rows, False)


def gst_ledgers(b: Books) -> dict:
    sums: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for e in b.entries:
        for n, a in e.lines:
            low = n.lower()
            if b.main(n) == "Duties & Taxes" and any(k in low for k in ("gst", "cess")):
                sums[n][a < 0] += abs(a)
    rows = []
    for n, (dr, cr) in sorted(sums.items()):
        head = next((h for h in ("IGST", "CGST", "SGST", "UTGST", "CESS") if h.lower() in n.lower()), "GST")
        x = b.ledgers[n]
        rows.append([head, n, rs(x.opening), rs(dr), rs(cr), rs(x.closing)])
    rows.sort(key=lambda r: (r[0], r[1]))
    return _report("gst", "GST ledgers", "Compare with GSTR-3B. Debit is plus, credit is minus in the balances.",
                   ["Head", "Ledger", "Opening", "Debit", "Credit", "Closing"], [2, 3, 4, 5], rows, False)


def build_all(b: Books, entity_type: str = "") -> list[dict]:
    return [cash_payments(b), cash_receipts(b), cash_loans(b), negative_cash(b), tds(b, entity_type), journals(b),
            vouchers(b), balance_checks(b), masters(b), variance(b), clause44(b), gst_ledgers(b), trial_balance(b)]
