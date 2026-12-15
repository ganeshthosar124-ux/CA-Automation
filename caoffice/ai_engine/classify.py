"""Decides the Tally ledger for each bank line.

1. Rules learned from the client's own past Tally entries and from staff corrections.
2. Claude, given the client's ledger list and examples, for lines no rule covers.
3. Anything still uncertain goes to Suspense and becomes a question for the client.
"""
from __future__ import annotations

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


@dataclass
class Proposal:
    ledger: str
    voucher_type: str
    confidence: float
    reason: str
    source: str   # 'rule', 'ai', 'suspense'
    in_suspense: bool = False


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


def learn_from_staff(conn: sqlite3.Connection, client_id: int, narration: str, is_debit: bool, ledger: str) -> None:
    key = narration_key(narration)
    if not key:
        return
    conn.execute(
        """INSERT INTO rules (client_id, pattern, direction, ledger, hits, source)
           VALUES (?, ?, ?, ?, 5, 'staff')
           ON CONFLICT (client_id, pattern, direction, ledger) DO UPDATE SET hits = hits + 5, source = 'staff'""",
        (client_id, key, "dr" if is_debit else "cr", ledger),
    )


def rule_match(conn: sqlite3.Connection, client_id: int, narration: str, is_debit: bool) -> Optional[tuple[str, float, int]]:
    key = narration_key(narration)
    if not key:
        return None
    rows = conn.execute(
        "SELECT ledger, hits FROM rules WHERE client_id = ? AND pattern = ? AND direction = ?",
        (client_id, key, "dr" if is_debit else "cr"),
    ).fetchall()
    if not rows:
        return None
    total = sum(r["hits"] for r in rows)
    best = max(rows, key=lambda r: r["hits"])
    share = best["hits"] / total
    # More past entries and agreement between them = more confidence.
    confidence = min(0.99, share * (0.80 + 0.04 * min(best["hits"], 5)))
    return best["ledger"], confidence, best["hits"]


# ---------------------------------------------------------------- AI
class AIChoice(BaseModel):
    line_id: int
    ledger: str = Field(description="exact ledger name from the list, or SUSPENSE")
    confidence: float = Field(ge=0, le=1, description="how sure you are, 0 to 1")
    reason: str = Field(description="one short line a CA's staff can check")


class AIChoices(BaseModel):
    choices: list[AIChoice]


AI_SYSTEM = """You are the bookkeeping assistant of an Indian CA firm. For each bank statement line, pick
the counter ledger from the client's Tally ledger list. Rules:
- Use only ledger names exactly as listed, or SUSPENSE.
- Choose SUSPENSE when the narration does not show clearly what the money was for or who the party is.
  Never guess a party ledger from a vague narration; a wrong ledger is worse than a question.
- Bank charges, interest, GST on charges, and transfers between the client's own bank accounts are
  usually clear from the narration.
- A payment to a supplier normally goes to that supplier's ledger (Sundry Creditors), a receipt from a
  customer to that customer's ledger (Sundry Debtors), when such a ledger exists.
- Salary, rent, electricity, telephone, GST, TDS and loan EMI payments go to those ledgers if they exist.
- Confidence above 0.9 only when the narration names the party or purpose unambiguously."""


def ai_classify(llm: LLM, ledgers: list[Ledger], examples: list[tuple[str, str]],
                lines: list[dict]) -> dict[int, AIChoice]:
    ledger_text = "\n".join(f"- {l.name} [{l.parent}]" for l in ledgers)
    example_text = "\n".join(f"- '{n}' -> {l}" for n, l in examples[:80]) or "(none yet)"
    line_text = "\n".join(
        f"{l['id']}: {l['date']} | {'PAID OUT' if l['debit'] else 'RECEIVED'} {l['debit'] or l['credit']:.2f} | {l['narration']}"
        for l in lines
    )
    result = llm.extract(
        AIChoices, AI_SYSTEM,
        [text_block(
            f"Client ledgers:\n{ledger_text}\n\nPast entries of this client (narration -> ledger):\n{example_text}\n\n"
            f"Bank lines to classify (id: date | direction amount | narration):\n{line_text}"
        )],
    )
    return {c.line_id: c for c in result.choices}


# ---------------------------------------------------------------- orchestration
def propose(conn: sqlite3.Connection, llm: Optional[LLM], client_id: int, bank_ledger: str,
            ledgers: list[Ledger], lines: list[dict]) -> dict[int, Proposal]:
    """lines: dicts with id, date, narration, debit, credit. Returns a proposal per line id."""
    by_name = {l.name: l for l in ledgers}
    proposals: dict[int, Proposal] = {}
    unresolved = []
    for line in lines:
        is_debit = line["debit"] > 0
        match = rule_match(conn, client_id, line["narration"], is_debit)
        if match and match[0] in by_name and match[1] >= settings.min_confidence:
            ledger, conf, hits = match
            proposals[line["id"]] = Proposal(ledger, voucher_type_for(line["debit"], ledger, by_name), conf,
                                             f"Same party posted to this ledger {hits} time(s) before", "rule")
        else:
            unresolved.append(line)

    ai_down = ""
    if unresolved and llm is not None:
        candidates = [l for l in ledgers if l.name != bank_ledger]
        examples = [(r["pattern"], r["ledger"]) for r in conn.execute(
            "SELECT pattern, ledger FROM rules WHERE client_id = ? ORDER BY hits DESC LIMIT 80", (client_id,))]
        size = getattr(llm, "batch_size", 60)
        for start in range(0, len(unresolved), size):
            batch = unresolved[start:start + size]
            try:
                choices = ai_classify(llm, candidates, examples, batch)
            except RuntimeError as exc:      # local AI not running: rules only, rest to Suspense
                ai_down = str(exc)
                break
            for line in batch:
                c = choices.get(line["id"])
                if c and c.ledger in by_name and c.ledger != bank_ledger and c.confidence >= settings.min_confidence:
                    proposals[line["id"]] = Proposal(
                        c.ledger, voucher_type_for(line["debit"], c.ledger, by_name), c.confidence, c.reason, "ai")

    for line in lines:
        if line["id"] not in proposals:
            proposals[line["id"]] = Proposal(
                settings.suspense_ledger, "Payment" if line["debit"] > 0 else "Receipt", 0.0,
                ("Local AI was not running; check this line or click 'Ask AI again'" if ai_down
                 else "Purpose not clear from narration; ask the client"), "suspense", in_suspense=True)
    return proposals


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
