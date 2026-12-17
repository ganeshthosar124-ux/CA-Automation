"""Stage 3: decides the Tally ledger for each verified bank line, in three tiers.

Tier 1  Client memory (deterministic): UPI id, bank account number, party name and recurring
        narration, matched exactly, then fuzzily, against the client's approved mapping table
        (learned from past Tally entries, staff corrections and remembered client answers).
Tier 2  Local AI (Ollama, JSON schema) for unseen narrations. It receives ONLY the line, amount,
        direction, the client's entity type and the client's ledger list.
Tier 3  Confidence gate: below 0.85, or an ambiguous narration (bare UPI transfer, ATM/cash
        withdrawal, IMPS to an individual, self cheque) -> Suspense A/c and a client question.
"""
from __future__ import annotations

import difflib
import re
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date
from typing import Iterable, Optional

from pydantic import BaseModel, Field

from caoffice.core.config import settings
from caoffice.ai_engine.ollama import LLM, text_block
from caoffice.tally_connector.client import Ledger, Voucher

BANK_GROUPS = {"bank accounts", "bank od a/c", "bank occ a/c", "cash-in-hand"}

# Words that describe the payment channel, not the party.
NOISE = {
    "upi", "neft", "rtgs", "imps", "ach", "nach", "ecs", "mb", "ib", "inb", "pos", "atm", "chq",
    "cheque", "trf", "transfer", "to", "by", "from", "fund", "ft", "dr", "cr", "txn", "ref", "no",
    "payment", "paid", "via", "mobile", "banking", "net", "ac", "a/c", "acct", "account", "inft",
    "clg", "clearing", "sent", "received", "using", "pay", "p2a", "p2m", "collect", "request",
    "okaxis", "oksbi", "okhdfcbank", "okicici", "ybl", "paytm", "ibl", "axl", "apl",
}


def narration_key(narration: str) -> str:
    """Reduce a narration to the words that identify the party, e.g.
    'UPI/412345678901/RAJESH TRADERS/rajesh@okhdfcbank/Payment' -> 'rajesh traders'."""
    text = narration.lower()
    text = re.sub(r"[a-z0-9._-]+@[a-z]+", " ", text)          # UPI handles
    text = re.sub(r"[^a-z ]+", " ", text)                     # digits and punctuation
    words = [w for w in text.split() if len(w) > 2 and w not in NOISE]
    return " ".join(words[:4])


UPI_ID = re.compile(r"\b([a-z0-9._-]{2,}@[a-z]{2,})\b", re.I)
# Bank PDFs wrap long narrations at a fixed width, often INSIDE the UPI id ("...@OKHDFCBAN K-..."), so
# the id is looked for again with the line-wrap spaces taken out. HDFC/ICICI/SBI UPI narrations are
# "UPI-<name>-<upi id>-<IFSC>-<ref>-<remark>"; an id may itself end in "-2" ("ravi45-2@oksbi").
_VPA_NOSPACE = re.compile(r"(?:^|[-/:])([a-z0-9._]{2,}(?:-\d{1,3})?@[a-z]{2,})(?=[-/:]|$)")
_UPI_NAME = re.compile(r"^\s*upi[-/]\s*(?:\d{6,}[-/])?([a-z][a-z .&']{2,}?)\s*[-/]", re.I)


def upi_vpa(narration: str) -> str:
    """The payer's / payee's UPI id, robust to line wraps, lower case; '' if none."""
    m = _VPA_NOSPACE.search(re.sub(r"\s+", "", narration).lower())
    if m:
        return m.group(1)
    m = UPI_ID.search(narration)
    return m.group(1).lower() if m else ""


def upi_name(narration: str) -> str:
    """The name the bank prints in a UPI narration, e.g. 'RAHUL RAMSHANKAR GUP'; '' if none."""
    m = _UPI_NAME.search(narration)
    return " ".join(m.group(1).split()).title() if m else ""
ACCOUNT_NO = re.compile(r"(?<!\d)(\d{9,18})(?!\d)")

# Narrations that never identify the purpose on their own: always ask (tier 3).
AMBIGUOUS = [
    re.compile(p, re.I) for p in (
        r"^\W*(upi|imps|neft|mb|ib)\W*\d*\W*(transfer|trf|payment|sent|p2a)?\W*\d*\W*$",
        r"\batm\b.*\b(wdl|withdrawal|cash)\b|\bcash\s*(wdl|withdrawal)\b|\bnwd\b|\bawb\b",
        r"\bself\b|\bto\s+self\b|\bchq\s+paid\s+to\s+self\b",
        r"^\W*cash\W*(dep|deposit)?\W*\d*\W*$",
    )
]


def is_ambiguous(narration: str) -> bool:
    text = " ".join(narration.split())
    if any(p.search(text) for p in AMBIGUOUS):
        return True
    return not narration_key(narration) and not upi_vpa(narration)


def identity_keys(narration: str) -> list[tuple[str, str]]:
    """(key_type, key) pairs, strongest first: UPI id, account number, party/narration words."""
    keys: list[tuple[str, str]] = []
    vpa = upi_vpa(narration)
    if vpa:
        keys.append(("upi", vpa))
    for m in UPI_ID.findall(narration):
        if m.lower() != vpa:
            keys.append(("upi", m.lower()))
    for m in ACCOUNT_NO.findall(narration):
        if not re.fullmatch(r"(\d)\1+", m):
            keys.append(("account", m))
    k = narration_key(narration)
    if k:
        keys.append(("party", k))
    return keys


@dataclass
class Proposal:
    ledger: str
    voucher_type: str
    confidence: float
    reason: str
    source: str   # 'rule', 'ai', 'suspense'
    in_suspense: bool = False
    needs_client_query: bool = False
    draft_question: str = ""


def voucher_type_for(debit: float, ledger: str, ledgers_by_name: dict[str, Ledger]) -> str:
    led = ledgers_by_name.get(ledger)
    if led and led.parent.lower() in BANK_GROUPS:
        return "Contra"
    return "Payment" if debit > 0 else "Receipt"


# ---------------------------------------------------------------- learning
def learn_from_history(conn: sqlite3.Connection, client_id: int, bank_ledger: str,
                       vouchers: Iterable[Voucher]) -> int:
    """Store narration -> ledger patterns from past vouchers that touch this bank ledger."""
    counts: Counter[tuple[str, str, str]] = Counter()
    for v in vouchers:
        names = [l.ledger for l in v.lines]
        if bank_ledger not in names or len(v.lines) != 2 or not v.narration:
            continue
        bank_line = next(l for l in v.lines if l.ledger == bank_ledger)
        other = next(l for l in v.lines if l.ledger != bank_ledger)
        key = narration_key(v.narration)
        if not key:
            continue
        # Bank credited (amount > 0 in Tally) means money went out.
        direction = "dr" if bank_line.amount > 0 else "cr"
        counts[(key, direction, other.ledger)] += 1
    for (key, direction, ledger), hits in counts.items():
        conn.execute(
            """INSERT INTO rules (client_id, pattern, direction, ledger, hits, source)
               VALUES (?, ?, ?, ?, ?, 'history')
               ON CONFLICT (client_id, pattern, direction, ledger) DO UPDATE SET hits = hits + excluded.hits""",
            (client_id, key, direction, ledger, hits),
        )
    return len(counts)


def learn_from_staff(conn: sqlite3.Connection, client_id: int, narration: str, is_debit: bool, ledger: str,
                     source: str = "staff", actor: str = "") -> None:
    """Remember this counterparty -> ledger for future months (UPI id, account no. and party words)."""
    for key_type, key in identity_keys(narration):
        conn.execute(
            """INSERT INTO rules (client_id, pattern, key_type, direction, ledger, hits, source, created_by)
               VALUES (?, ?, ?, ?, ?, 5, ?, ?)
               ON CONFLICT (client_id, pattern, direction, ledger) DO UPDATE SET hits = hits + 5, source = excluded.source""",
            (client_id, key, key_type, "dr" if is_debit else "cr", ledger, source, actor),
        )


def rule_match(conn: sqlite3.Connection, client_id: int, narration: str, is_debit: bool) -> Optional[tuple[str, float, int]]:
    """Tier 1. Exact match on UPI id / account no. / party words; then a fuzzy match on party words
    (e.g. 'rajesh tradrs' ~ 'rajesh traders'). Returns (ledger, confidence, hits) or None."""
    direction = "dr" if is_debit else "cr"
    for key_type, key in identity_keys(narration):
        rows = conn.execute("SELECT ledger, hits FROM rules WHERE client_id = ? AND pattern = ? AND direction = ?",
                            (client_id, key, direction)).fetchall()
        if rows:
            return _score(rows, 1.0 if key_type in ("upi", "account") else 0.0)
    party = narration_key(narration)
    if party and len(party) >= 6:
        candidates = conn.execute("SELECT pattern, ledger, hits FROM rules WHERE client_id = ? AND direction = ? "
                                  "AND key_type IN ('party', 'narration')", (client_id, direction)).fetchall()
        best_ratio, best_pattern = 0.0, None
        for r in candidates:
            ratio = difflib.SequenceMatcher(None, party, r["pattern"]).ratio()
            if ratio > best_ratio:
                best_ratio, best_pattern = ratio, r["pattern"]
        if best_pattern and best_ratio >= 0.9:
            rows = [r for r in candidates if r["pattern"] == best_pattern]
            ledger, conf, hits = _score(rows, 0.0)
            return ledger, round(conf * best_ratio, 3), hits
    return None


def _score(rows, bonus: float) -> tuple[str, float, int]:
    total = sum(r["hits"] for r in rows)
    best = max(rows, key=lambda r: r["hits"])
    share = best["hits"] / total
    # More past entries and agreement between them = more confidence. UPI id / account no. are surest.
    confidence = min(0.99, share * (0.80 + 0.04 * min(best["hits"], 5)) + 0.05 * bonus)
    return best["ledger"], confidence, best["hits"]


# ---------------------------------------------------------------- AI
class AIChoice(BaseModel):
    line_id: int
    voucher_type: str = Field(description="Payment | Receipt | Contra | Journal")
    suggested_ledger: str = Field(description="exact ledger name from the list, or Suspense A/c")
    confidence_score: float = Field(ge=0, le=1, description="how sure you are, 0 to 1")
    reasoning: str = Field(description="short factual reason based on the narration")
    needs_client_query: bool = Field(description="true if the client must be asked what this was")
    draft_client_question: str = Field("", description="plain-English question for the client if unsure, else empty")


class AIChoices(BaseModel):
    choices: list[AIChoice]


AI_SYSTEM = """You are the bookkeeping assistant of an Indian CA firm. For each bank statement line, pick
the counter ledger from the client's Tally ledger list. Rules:
- Use only ledger names exactly as listed, or "Suspense A/c".
- Choose "Suspense A/c" and set needs_client_query when the narration does not show clearly what the money was for or who the party is.
  Never guess a party ledger from a vague narration; a wrong ledger is worse than a question.
- Bank charges, interest, GST on charges, and transfers between the client's own bank accounts are
  usually clear from the narration.
- A payment to a supplier normally goes to that supplier's ledger (Sundry Creditors), a receipt from a
  customer to that customer's ledger (Sundry Debtors), when such a ledger exists.
- Salary, rent, electricity, telephone, GST, TDS and loan EMI payments go to those ledgers if they exist.
- Confidence above 0.9 only when the narration names the party or purpose unambiguously.
- Never do arithmetic or change amounts. The draft question must be short, polite, jargon-free and
  mention the date and amount, e.g. "On 5 Sep you paid Rs 12,000 to Ramesh by UPI. What was this for?"."""


def ai_classify(llm: LLM, ledgers: list[Ledger], examples: list[tuple[str, str]],
                lines: list[dict], entity_type: str = "") -> dict[int, AIChoice]:
    ledger_text = "\n".join(f"- {l.name} [{l.parent}]" for l in ledgers)
    example_text = "\n".join(f"- '{n}' -> {l}" for n, l in examples[:80]) or "(none yet)"
    line_text = "\n".join(
        f"{l['id']}: {l['date']} | {'PAID OUT' if l['debit'] else 'RECEIVED'} {l['debit'] or l['credit']:.2f} | {l['narration']}"
        for l in lines
    )
    result = llm.extract(
        AIChoices, AI_SYSTEM,
        [text_block(
            f"Client is a {entity_type.replace('_', ' ') or 'business'}.\n\n"
            f"Client ledgers:\n{ledger_text}\n\nPast entries of this client (narration -> ledger):\n{example_text}\n\n"
            f"Bank lines to classify (id: date | direction amount | narration):\n{line_text}"
        )],
    )
    return {c.line_id: c for c in result.choices}


# ---------------------------------------------------------------- orchestration
# Lines the BANK itself creates (charges, interest, FDs, govt schemes). Their meaning is fixed, so they
# never need the AI or a client question: (pattern, direction, ledger names to look for, group words).
BANK_ITEMS = [
    (re.compile(r"\bfd\s*(booked|premat\s*principal|closure|renewal)|\b(td|term\s*deposit)\s*booked|"
                r"\bfd\s*principal|sweep\s*(in|out)", re.I), None,
     ("fixed deposit", "fixed deposits", "fd", "fd with hdfc bank", "bank fd"), ("deposits (asset)", "investments", "current assets")),
    (re.compile(r"interest\s*paid|int\.?\s*pd|credit\s*interest|sb\s*int|\bfd\s*premat\s*int|"
                r"int\s*on\s*fd|interest\s*credit", re.I), "cr",
     ("bank interest", "interest received", "interest income", "interest on fd", "interest on savings",
      "sb interest"), ("indirect incomes", "direct incomes")),
    # Audit fix A1: charges are money the bank TAKES, so a credit counts only as a reversal of a charge;
    # and a narration that names a party (UPI id, IFSC, UPI name) is a payment to or from that party,
    # not a bank charge (see bank_item).
    (re.compile(r"chrg|charges|\bmdr\b|sound\s*box\s*rental|edc\s*rental|instaalert|sms\s*(chg|charges)|"
                r"\bamb\b|annual\s*fee|card\s*fee|cheque\s*book|stamp\s*duty|\bgst\b.*\bchg", re.I), None,
     ("bank charges", "bank charges a/c", "bank charges & commission", "bank commission"), ("indirect expenses",)),
    (re.compile(r"^\s*apy|atal\s*pension|\bpmsby|\bpmjjby|\bsby\d|\bjjby\d|ppf\s*dep|sukanya", re.I), "dr",
     ("drawings", "drawings (personal expenses)", "drawings a/c", "capital account drawings"), ("capital account",)),
]


REVERSAL = re.compile(r"\b(rvsl|rev|reversal|reversed|refund|rfnd)\b", re.I)
IFSC = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.I)
BANK_CHARGES = "bank charges"
# Confidence for a bank-charges line: below the 0.9 bulk-approval line, so a person always looks at it.
BANK_CHARGES_CONFIDENCE = 0.8


def names_a_party(narration: str) -> bool:
    """True when the narration carries the other party of a transfer: a UPI id, an IFSC code (NEFT/RTGS/
    IMPS with a beneficiary) or the name a bank prints in a UPI narration. Such a line is a payment to or
    from that party, even if its remark says 'charges' ('professional charges', 'freight charges')."""
    return bool(upi_vpa(narration) or IFSC.search(narration) or upi_name(narration))


def bank_item(narration: str, is_debit: bool, ledgers: list[Ledger]) -> Optional[tuple[str, str]]:
    """(ledger, what) for a bank-generated line, if the client's books have a suitable ledger."""
    for rx, direction, names, groups in BANK_ITEMS:
        if direction and direction != ("dr" if is_debit else "cr"):
            continue
        if not rx.search(narration):
            continue
        if names[0] == BANK_CHARGES and (names_a_party(narration) or (not is_debit and not REVERSAL.search(narration))):
            continue
        by_lower = {l.name.lower(): l.name for l in ledgers}
        for n in names:
            if n in by_lower:
                return by_lower[n], names[0]
        for l in ledgers:                  # e.g. "Bank Charges - HDFC" under Indirect Expenses
            if names[0] in l.name.lower() and (not groups or l.parent.lower() in groups):
                return l.name, names[0]
        return None
    return None


def two_way_upi_ids(conn: sqlite3.Connection, client_id: int) -> set[str]:
    """UPI ids the client has both paid AND received from: family, friends, own accounts, lenders.
    Money from them is never assumed to be a sale."""
    paid, got = set(), set()
    for r in conn.execute("SELECT narration, debit FROM transactions WHERE client_id = ?", (client_id,)):
        vpa = upi_vpa(r["narration"])
        if vpa:
            (paid if r["debit"] else got).add(vpa)
    return paid & got


def propose(conn: sqlite3.Connection, llm: Optional[LLM], client_id: int, bank_ledger: str,
            ledgers: list[Ledger], lines: list[dict], entity_type: str = "",
            receipts_ledger: str = "", receipts_max: float = 0.0,
            payments_ledger: str = "", payments_max: float = 0.0) -> dict[int, Proposal]:
    """lines: dicts with id, date, narration, debit, credit. Returns a proposal per line id.
    receipts_ledger / receipts_max: the client's 'small customer receipts' policy, set by a partner for
    shops, salons and clinics paid by many walk-in customers over UPI. A UPI receipt up to receipts_max
    from someone the client has never paid goes to that sales ledger instead of a client question."""
    by_name = {l.name: l for l in ledgers}
    proposals: dict[int, Proposal] = {}
    unresolved = []
    ambiguous: set[int] = set()
    two_way = two_way_upi_ids(conn, client_id) if (receipts_ledger or payments_ledger) else set()
    for line in lines:
        is_debit = line["debit"] > 0
        item = bank_item(line["narration"], is_debit, ledgers)
        if item and item[1] == BANK_CHARGES and rule_match(conn, client_id, line["narration"], is_debit) is not None:
            item = None          # the client's own party rule wins over the generic 'charges' word (audit A1)
        if item and item[0] != bank_ledger:
            conf = BANK_CHARGES_CONFIDENCE if item[1] == BANK_CHARGES else 0.95
            proposals[line["id"]] = Proposal(item[0], voucher_type_for(line["debit"], item[0], by_name), conf,
                                             f"Entry made by the bank itself ({item[1]})", "rule")
            continue
        if (payments_ledger in by_name and is_debit and 0 < line["debit"] <= payments_max
                and upi_vpa(line["narration"]) and upi_vpa(line["narration"]) not in two_way
                and rule_match(conn, client_id, line["narration"], True) is None):
            proposals[line["id"]] = Proposal(
                payments_ledger, voucher_type_for(line["debit"], payments_ledger, by_name), 0.9,
                f"Small UPI payment (up to Rs {payments_max:,.0f}): client's small-payments policy", "rule")
            continue
        if (receipts_ledger in by_name and not is_debit and 0 < line["credit"] <= receipts_max
                and upi_vpa(line["narration"]) and upi_vpa(line["narration"]) not in two_way
                and rule_match(conn, client_id, line["narration"], False) is None):
            proposals[line["id"]] = Proposal(
                receipts_ledger, "Receipt", 0.9,
                f"Small UPI receipt (up to Rs {receipts_max:,.0f}) from a customer: client's sales policy", "rule")
            continue
        if is_ambiguous(line["narration"]) and rule_match(conn, client_id, line["narration"], is_debit) is None:
            ambiguous.add(line["id"])
            continue
        match = rule_match(conn, client_id, line["narration"], is_debit)
        if match and match[0] in by_name and match[1] >= settings.min_confidence:
            ledger, conf, hits = match
            proposals[line["id"]] = Proposal(ledger, voucher_type_for(line["debit"], ledger, by_name), conf,
                                             f"Same party posted to this ledger {hits} time(s) before", "rule")
        else:
            unresolved.append(line)

    ai_down = ""
    ai_questions: dict[int, str] = {}
    if unresolved and llm is not None:
        candidates = [l for l in ledgers if l.name != bank_ledger]
        examples = [(r["pattern"], r["ledger"]) for r in conn.execute(
            "SELECT pattern, ledger FROM rules WHERE client_id = ? ORDER BY hits DESC LIMIT 80", (client_id,))]
        size = getattr(llm, "batch_size", 60)
        for start in range(0, len(unresolved), size):
            batch = unresolved[start:start + size]
            try:
                choices = ai_classify(llm, candidates, examples, batch, entity_type)
            except RuntimeError as exc:      # local AI not running: rules only, rest to Suspense
                ai_down = str(exc)
                break
            for line in batch:
                c = choices.get(line["id"])
                if c is None:
                    continue
                ok = (c.suggested_ledger in by_name and c.suggested_ledger != bank_ledger
                      and c.confidence_score >= settings.min_confidence and not c.needs_client_query)
                if ok:
                    # Voucher type is decided by code from the ledger group, never by the AI.
                    proposals[line["id"]] = Proposal(
                        c.suggested_ledger, voucher_type_for(line["debit"], c.suggested_ledger, by_name),
                        c.confidence_score, c.reasoning, "ai")
                else:
                    ai_questions[line["id"]] = (c.draft_client_question or "").strip()

    for line in lines:
        if line["id"] not in proposals:
            if line["id"] in ambiguous:
                reason = "Narration does not say who or what this was (bare transfer / cash / self)"
            elif ai_down:
                reason = "Local AI was not running; check this line or click 'Ask AI again'"
            else:
                reason = "Purpose not clear enough (confidence below the 85% gate); ask the client"
            proposals[line["id"]] = Proposal(
                settings.suspense_ledger, "Payment" if line["debit"] > 0 else "Receipt", 0.0, reason, "suspense",
                in_suspense=True, needs_client_query=True,
                draft_question=ai_questions.get(line["id"]) or default_question(line))
    return proposals


def default_question(line: dict) -> str:
    amount = line["debit"] or line["credit"]
    when = date.fromisoformat(line["date"]).strftime("%d %b %Y") if isinstance(line["date"], str) else line["date"]
    if line["debit"]:
        return f"On {when} Rs {amount:,.2f} was paid out ({line['narration'][:60]}). Who was it paid to, and what for?"
    return f"On {when} Rs {amount:,.2f} was received ({line['narration'][:60]}). Who paid it, and what for?"


def build_voucher(txn: sqlite3.Row, bank_ledger: str, ledger: str, voucher_type: str) -> Voucher:
    """Bank line -> balanced Tally voucher. Tally: debit amounts negative, credit positive."""
    from ..tally_connector.client import LedgerLine

    amount = txn["debit"] or txn["credit"]
    txn_date = date.fromisoformat(txn["txn_date"])
    if txn["debit"] > 0:   # money out: Dr ledger, Cr bank
        lines = [LedgerLine(ledger, -amount), LedgerLine(bank_ledger, amount)]
    else:                  # money in: Dr bank, Cr ledger
        lines = [LedgerLine(bank_ledger, -amount), LedgerLine(ledger, amount)]
    return Voucher(voucher_type, txn_date, txn["narration"][:500], lines, txn["reference"] or "")


def group_examples(conn: sqlite3.Connection, client_id: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for r in conn.execute("SELECT pattern, ledger FROM rules WHERE client_id = ?", (client_id,)):
        out[r["ledger"]].append(r["pattern"])
    return out
