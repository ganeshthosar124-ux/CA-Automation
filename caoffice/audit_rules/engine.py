"""Continuous audit red flags, run on every verified bank line. Deterministic Python, no AI.

Flags never block bookkeeping. They are working-paper notes that a reviewer closes ("resolved") or
dismisses with a written reason, both written to the activity log.

Thresholds checked (Dec 2026) against the Income-tax Act, 2025 (in force from 1 April 2026), which
re-enacts the 1961 limits under new numbers: 40A(3) -> s.36(4)/(6); 269SS -> s.185; 269ST -> s.186;
269T -> s.188; TDS -> s.393 tables (194C = T6(i), 194J = T6(iii), 194I = T2(ii), 194H = T1(ii),
194A = T5, 194T = s.393(3) T7). The Finance Act 2026 did not change these limits. Both numbers are
shown to staff. Change the THRESHOLDS table if the law moves.

Every flag is an ALERT or a POTENTIAL non-compliance, never a confirmed breach: a bank statement does
not show who was finally paid, the bill, or the PAN. A person confirms or dismisses each one.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from ..ai_engine.classify import narration_key, upi_vpa

THRESHOLDS = {
    "cash_40a3_per_day": 10_000,          # s.40A(3): cash payment to a person in a day
    "cash_40a3_transport_per_day": 35_000,  # s.40A(3): plying/hiring/leasing goods carriages
    "loan_269ss_269t": 20_000,            # s.269SS / 269T: loans or deposits taken / repaid other than a/c payee
    "cash_269st_per_day": 200_000,        # s.269ST: cash receipt from a person in a day / one transaction
    "tds_194c_single": 30_000,            # contractors: single payment
    "tds_194c_aggregate": 100_000,        # contractors: aggregate in the year
    "tds_194j_aggregate": 50_000,         # professional / technical fees (Finance Act 2025)
    "tds_194i_per_month": 50_000,         # rent (Finance Act 2025: per month or part of a month)
    "tds_194h_aggregate": 20_000,         # commission / brokerage (Finance Act 2025)
    "tds_194a_aggregate": 10_000,         # interest other than bank/co-op/post office (Finance Act 2025)
    "tds_194t_aggregate": 20_000,         # partner's salary/remuneration/interest/commission (from 1 Apr 2025)
    "capex": 25_000,                      # single outflow to an equipment/furniture vendor
    "duplicate_days": 7,
    "duplicate_min_amount": 1_000,        # smaller repeats (tea, parking, a customer's weekly visit) are normal
}

FLAG_NAMES = {
    "FLAG_CASH_40A3": "Cash payment over the s.40A(3) limit in a day [ITA 2025 s.36(4)]",
    "FLAG_269SS_269T": "Loan/deposit in cash or other than account-payee (s.269SS/269T) [ITA 2025 s.185/188]",
    "FLAG_269ST": "Cash received of Rs 2 lakh or more in a day (s.269ST) [ITA 2025 s.186]",
    "FLAG_TDS_CHECK": "Check TDS deduction (and s.40(a)(ia) disallowance) [ITA 2025 s.393]",
    "FLAG_TDS_194T": "Payment to a partner: TDS under s.194T [ITA 2025 s.393(3)]",
    "FLAG_GST_RCM": "Check GST reverse charge",
    "FLAG_DRAWINGS_PERSONAL": "Looks like a personal expense through the business account",
    "FLAG_DUPLICATE_TXN": "Possible duplicate entry",
    "FLAG_EMI_SPLIT": "Loan EMI: split principal and interest from the loan schedule",
    "FLAG_CAPEX_CHECK": "Capital or revenue? Large purchase of equipment/furniture",
}


def _rx(*words: str) -> re.Pattern:
    return re.compile(r"(?<![a-z])(" + "|".join(words) + r")(?![a-z])", re.I)


CASH_OUT = _rx(r"cash\s*w(?:d|dl|ithdrawal)", r"atm\s*w(?:dl|ithdrawal)", r"atw", r"nwd", r"self", r"cash\s*paid",
               r"bearer", r"cash")
CASH_IN = _rx(r"cash\s*dep(?:osit)?", r"by\s*cash", r"cdm", r"cash")
TRANSPORT = _rx("transport", "transporter", "freight", "lorry", "truck", "tempo", "logistics", "roadways", "carrier",
                "gta", "goods carriage")
LOAN = _rx("loan", "unsecured", "deposit from", "deposit to", "repay", "repayment", "advance from", "director loan",
           "partner capital", "hand loan")
TDS_PATTERNS = {
    "194I rent": (_rx("rent", "rental", "lease", "premises"), "tds_194i_per_month", "month"),
    "194J professional/technical": (_rx("professional", "consult", "consultancy", "consulting", "legal fee", "audit fee",
                                        "technical", "retainer", "ca fee", "advocate", "doctor"), "tds_194j_aggregate", "year"),
    "194C contractor": (_rx("contract", "contractor", "labour", "labor", "job work", "jobwork", "fabrication",
                            "catering", "printing", "advertis", "civil work", "manpower"), "tds_194c", "year"),
    "194H commission": (_rx("commission", "brokerage", "broker"), "tds_194h_aggregate", "year"),
    "194A interest": (_rx("interest"), "tds_194a_aggregate", "year"),
}
NOT_TDS = _rx("bank charges", "int\\.?\\s*coll", "interest on fd", "sb interest", "int\\.?pd", "credit interest",
              "gst", "tds paid", "challan",
              # interest the bank itself debits on a loan / OD / CC: no TDS on interest paid to a bank
              "loan interest", "int\\.?\\s*debit", "interest debit", "od interest", "cc interest", "interest charged",
              "int\\.?\\s*on\\s*(od|cc|loan)", "int\\s+recovered")
PARTNER_PAY = _rx("partner remuneration", "partner salary", "partners salary", "partner's salary", "interest on capital",
                  "partner interest", "remuneration to partner", "partner commission")
RENT = _rx("rent", "rental", "lease rent", "premises")
SMALL_DEDUCTORS = {"individual", "proprietorship", "huf"}
RCM = _rx("gta", "goods transport", "freight", "transporter", "lorry", "roadways", "advocate", "legal", "lawyer",
          "law firm", "security services", "security agency", "guard", "sponsorship", "sponsor", "sitting fee",
          "director fee")
PERSONAL = _rx("swiggy", "zomato", "myntra", "ajio", "nykaa", "meesho", "bookmyshow", "netflix", "hotstar", "spotify",
               "makemytrip", "goibibo", "cleartrip", "yatra", "uber eats", "school fee", "school fees", "tuition",
               "college fee", "credit card", "cc payment", "card payment", "salon", "spa", "jewel", "jewellers",
               "tanishq", "zepto", "blinkit", "bigbasket", "instamart", "dominos", "pizza", "lic premium")
EMI = _rx("emi", "loan emi", "ach d", "nach", "ecs", "bajaj fin", "home loan", "car loan", "vehicle loan", "loan a/c",
          "loan ac", "loan repay")
CAPEX = _rx("computer", "computers", "laptop", "furniture", "furnish", "machinery", "machine", "equipment", "electronics",
            "croma", "reliance digital", "vijay sales", "printer", "air condition", "ac purchase", "inverter",
            "generator", "motors", "automobile", "vehicle", "dell", "lenovo", "hp world", "apple", "godrej")


@dataclass
class Flag:
    transaction_id: int
    code: str
    detail: str
    level: str = "alert"        # alert = look at it; potential = likely non-compliance unless explained


POTENTIAL = {"FLAG_269ST", "FLAG_TDS_CHECK", "FLAG_TDS_194T"}


def _fy_start(d: date) -> date:
    return date(d.year if d.month >= 4 else d.year - 1, 4, 1)


def evaluate(rows: list[dict], history: list[dict] | None = None, entity_type: str = "",
             gst_registered: bool = True) -> list[Flag]:
    """rows: the lines to check (dicts with id, txn_date, narration, debit, credit, ledger).
    history: earlier lines of the same client in the same financial year, for yearly aggregates
    and duplicate checks. Returns flags for `rows` only."""
    T = THRESHOLDS
    history = history or []
    everything = sorted(history + rows, key=lambda r: (r["txn_date"], r["id"]))
    check_ids = {r["id"] for r in rows}
    flags: list[Flag] = []

    def text(r) -> str:
        return f"{r['narration']} {r.get('ledger') or ''}"

    def add(r, code, detail, level=None):
        if r["id"] in check_ids:
            flags.append(Flag(r["id"], code, detail, level or ("potential" if code in POTENTIAL else "alert")))

    # ---- cash per day: 40A(3) and 269ST
    cash_out_day: dict[str, list[dict]] = defaultdict(list)
    cash_in_day: dict[str, list[dict]] = defaultdict(list)
    for r in everything:
        if r["debit"] and CASH_OUT.search(r["narration"]):
            cash_out_day[r["txn_date"]].append(r)
        if r["credit"] and CASH_IN.search(r["narration"]):
            cash_in_day[r["txn_date"]].append(r)
    for day, items in cash_out_day.items():
        total = sum(i["debit"] for i in items)
        limit = T["cash_40a3_transport_per_day"] if any(TRANSPORT.search(text(i)) for i in items) else T["cash_40a3_per_day"]
        if total > limit:
            for i in items:
                add(i, "FLAG_CASH_40A3", f"Cash out on {day}: Rs {total:,.2f} in the day (limit Rs {limit:,}). "
                                         "Check if any cash expense to one person exceeds the limit.")
    for day, items in cash_in_day.items():
        total = sum(i["credit"] for i in items)
        if total >= T["cash_269st_per_day"]:
            for i in items:
                add(i, "FLAG_269ST", f"Cash received on {day}: Rs {total:,.2f} (s.269ST limit Rs 2,00,000).")

    for r in rows:
        amount = r["debit"] or r["credit"]
        t = text(r)
        # ---- 269SS / 269T
        is_cash = (CASH_IN.search(r["narration"]) if r["credit"] else CASH_OUT.search(r["narration"]))
        if amount >= T["loan_269ss_269t"]:
            if LOAN.search(t) and is_cash:
                add(r, "FLAG_269SS_269T", f"Loan/deposit of Rs {amount:,.2f} in cash or bearer mode.", "potential")
            elif r["credit"] and is_cash:
                add(r, "FLAG_269SS_269T", f"Cash deposit of Rs {amount:,.2f}: confirm it is not a loan or deposit "
                                          "taken in cash.")
        # ---- RCM, drawings, EMI, capex (payments only)
        if r["debit"]:
            if gst_registered and RCM.search(t):
                add(r, "FLAG_GST_RCM", "Payment to GTA / advocate / security / sponsorship / director: check if GST "
                                       "is payable under reverse charge.")
            elif gst_registered and RENT.search(t):
                add(r, "FLAG_GST_RCM", "Rent paid: if the landlord is NOT GST-registered and this is commercial "
                                       "property, GST is payable by the client under reverse charge (from 10 Oct 2024; "
                                       "not for composition taxpayers).")
            if PERSONAL.search(t):
                add(r, "FLAG_DRAWINGS_PERSONAL", "Payee looks personal (food, shopping, travel, school fees, "
                                                 "credit card). Treat as drawings unless a business bill exists.")
            if EMI.search(t):
                add(r, "FLAG_EMI_SPLIT", "Loan EMI: post principal to the loan account and interest to finance cost "
                                         "from the lender's schedule.")
            if r["debit"] > T["capex"] and CAPEX.search(t):
                add(r, "FLAG_CAPEX_CHECK", f"Rs {r['debit']:,.2f} to an equipment/furniture vendor: capitalise as a "
                                           "fixed asset if it gives lasting benefit.")

    # ---- TDS: per party, per financial year (rent per month)
    for label, (pattern, limit_key, period) in TDS_PATTERNS.items():
        totals: dict[tuple, float] = defaultdict(float)
        for r in everything:
            if not r["debit"] or not pattern.search(text(r)) or NOT_TDS.search(r["narration"]):
                continue
            d = date.fromisoformat(r["txn_date"])
            party = narration_key(r["narration"]) or r.get("ledger") or "?"
            bucket = (party, d.year, d.month) if period == "month" else (party, _fy_start(d))
            totals[bucket] += r["debit"]
            if r["id"] not in check_ids:
                continue
            if limit_key == "tds_194c":
                over = r["debit"] > T["tds_194c_single"] or totals[bucket] > T["tds_194c_aggregate"]
                limit_txt = f"Rs {T['tds_194c_single']:,} single / Rs {T['tds_194c_aggregate']:,} in the year"
            else:
                over = totals[bucket] > T[limit_key]
                limit_txt = f"Rs {T[limit_key]:,} per {period}"
            if over:
                note = ""
                if entity_type in SMALL_DEDUCTORS and not label.startswith("194I"):
                    note = (" The client is an individual/HUF: this TDS applies only if last year's turnover was over "
                            "Rs 1 crore (Rs 50 lakh for a profession).")
                add(r, "FLAG_TDS_CHECK", f"{label}: Rs {totals[bucket]:,.2f} to '{party}' so far this {period} "
                                         f"(limit {limit_txt}). Check TDS was deducted; else s.40(a)(ia).{note}")

    # ---- 194T: partner remuneration / interest (firms and LLPs)
    if entity_type in ("partnership", "llp"):
        partner_totals: dict[tuple, float] = defaultdict(float)
        for r in everything:
            if not r["debit"] or not PARTNER_PAY.search(text(r)):
                continue
            bucket = (narration_key(r["narration"]) or r.get("ledger") or "?", _fy_start(date.fromisoformat(r["txn_date"])))
            partner_totals[bucket] += r["debit"]
            if partner_totals[bucket] > T["tds_194t_aggregate"]:
                add(r, "FLAG_TDS_194T", f"Rs {partner_totals[bucket]:,.2f} to partner '{bucket[0]}' this year "
                                        f"(limit Rs {T['tds_194t_aggregate']:,}). TDS at 10% under s.194T.")

    # ---- duplicates: same amount and same party within 7 days
    by_key: dict[tuple, list[dict]] = defaultdict(list)
    for r in everything:
        # A duplicate PAYMENT is the risk (paid twice / entered twice). Receipts repeat naturally.
        if not r["debit"] or r["debit"] < T["duplicate_min_amount"]:
            continue
        party = upi_vpa(r["narration"]) or narration_key(r["narration"]) or r["narration"][:30]
        by_key[(round(r["debit"], 2), party)].append(r)
    for items in by_key.values():
        for a, b in zip(items, items[1:]):
            gap = (date.fromisoformat(b["txn_date"]) - date.fromisoformat(a["txn_date"])).days
            if gap <= T["duplicate_days"]:
                for x, y in ((b, a), (a, b)):
                    add(x, "FLAG_DUPLICATE_TXN", f"Same amount and party as the line of {y['txn_date']} "
                                                 f"({gap} day(s) apart). Confirm it is not entered twice.")
    # one flag per (line, code)
    seen, out = set(), []
    for f in flags:
        if (f.transaction_id, f.code) not in seen:
            seen.add((f.transaction_id, f.code))
            out.append(f)
    return out


# ---------------------------------------------------------------- database side
def run_for_statement(conn, statement_id: int, actor: str = "system") -> int:
    from ..security.audit_log import log

    st = conn.execute("SELECT s.client_id, c.entity_type, c.gstin FROM statements s JOIN clients c "
                      "ON c.id = s.client_id WHERE s.id = ?", (statement_id,)).fetchone()
    rows = [dict(r) for r in conn.execute(
        "SELECT id, txn_date, narration, reference, debit, credit, ledger, fy_id FROM transactions "
        "WHERE statement_id = ? AND status != 'halted'", (statement_id,))]
    if not rows:
        return 0
    fy_ids = {r["fy_id"] for r in rows}
    ids = {r["id"] for r in rows}
    history = [dict(r) for r in conn.execute(
        f"SELECT id, txn_date, narration, reference, debit, credit, ledger, fy_id FROM transactions "
        f"WHERE client_id = ? AND status != 'halted' AND fy_id IN ({','.join('?' * len(fy_ids))})",
        (st["client_id"], *fy_ids)) if r["id"] not in ids]
    flags = evaluate(rows, history, st["entity_type"] or "", bool((st["gstin"] or "").strip()))
    n = 0
    for f in flags:
        n += conn.execute("INSERT OR IGNORE INTO audit_flags (transaction_id, code, detail, level) VALUES (?, ?, ?, ?)",
                          (f.transaction_id, f.code, f.detail, f.level)).rowcount
    log(conn, actor, "AUDIT_FLAGS", entity_type="statement", entity_id=statement_id, new={"new_flags": n})
    return n


def close_flag(conn, flag_id: int, status: str, user, reason: str) -> None:
    from ..security.audit_log import log

    if status not in ("dismissed", "resolved"):
        raise ValueError("Status must be dismissed or resolved.")
    if not user.can("prepare"):
        raise PermissionError("Not allowed.")
    if len(reason.strip()) < 5:
        raise ValueError("Write a short reason.")
    old = conn.execute("SELECT * FROM audit_flags WHERE id = ?", (flag_id,)).fetchone()
    conn.execute("UPDATE audit_flags SET status = ?, closed_by = ?, closed_at = ?, reason = ? WHERE id = ?",
                 (status, user.username, datetime.now().isoformat(timespec="seconds"), reason, flag_id))
    log(conn, user.username, "FLAG_DISMISS" if status == "dismissed" else "FLAG_RESOLVE", entity_type="audit_flag",
        entity_id=flag_id, old=old["status"], new=status, reason=reason)
