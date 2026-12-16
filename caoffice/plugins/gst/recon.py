"""GST matching. Plain rules, no AI: the same files always give the same answer.

Each portal document is paired with at most one document in the books, strictest rule first:
  1. same GSTIN and same invoice number          -> matched, or amount differs
  2. same GSTIN and same amounts                 -> probable (number is written differently)
  3. same invoice number and same amounts        -> probable (GSTIN differs or is missing)
Probable pairs are only made when there is exactly one candidate on each side. Staff confirm them.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from datetime import date, timedelta
from typing import Optional

from .readers import HEADS, Doc, Loaded, financial_year_end, norm_number

MATCHED, DIFFERS, PROBABLE = "matched", "differs", "probable"
ONLY_PORTAL, ONLY_BOOKS = "only_portal", "only_books"
STATUSES = (MATCHED, DIFFERS, PROBABLE, ONLY_PORTAL, ONLY_BOOKS)
BUCKETS = {"taxable": "Taxable (3.1a)", "zero": "Zero-rated: exports and SEZ (3.1b)",
           "nil": "Nil-rated and exempt (3.1c)", "nongst": "Non-GST (3.1e)"}
AMENDED = ("B2BA", "CDNRA")


def merge_lines(docs: list[Doc]) -> list[Doc]:
    """Registers often hold one row per tax rate. One document = one line here."""
    merged: dict[tuple, Doc] = {}
    out = []
    for d in docs:
        key = (d.gstin or d.name.upper(), norm_number(d.number), d.kind)
        if not norm_number(d.number):
            out.append(replace(d))
        elif key in merged:
            m = merged[key]
            for h in HEADS + ("total",):
                setattr(m, h, getattr(m, h) + getattr(d, h))
            if d.unpaid is not None:
                m.unpaid = (m.unpaid or 0) + d.unpaid
            m.lines += 1
            m.rcm = m.rcm or d.rcm
            m.paid_on = max(m.paid_on, d.paid_on)
        else:
            merged[key] = replace(d)
            out.append(merged[key])
    return out


def apply_amendments(docs: list[Doc]) -> tuple[list[Doc], list[str]]:
    """When a year is loaded, an amended invoice replaces its original instead of counting twice."""
    amended = [d for d in docs if d.section in AMENDED]
    if not amended:
        return docs, []
    replaced = {(d.gstin, norm_number(d.original)) for d in amended if d.original}
    kept = [d for d in docs if d.section in AMENDED or (d.gstin, norm_number(d.number)) not in replaced]
    return kept, [f"{len(amended)} amended document(s) in GSTR-2B. {len(docs) - len(kept)} original(s) were "
                  "replaced by the amended figure. If an original is in a month that is not loaded, "
                  "only the difference is new ITC."]


def _close(a: Doc, b: Doc, tol: int, total_tax_only: bool = False) -> bool:
    if total_tax_only:
        return abs(a.tax - b.tax) <= tol and abs(a.taxable - b.taxable) <= tol
    return all(abs(getattr(a, h) - getattr(b, h)) <= tol for h in HEADS)


def _remark(p: Doc, b: Doc, tol: int) -> str:
    notes = []
    if abs(p.taxable - b.taxable) > tol:
        notes.append("taxable value differs")
    if abs(p.tax - b.tax) > tol:
        notes.append("tax differs")
    elif any(abs(getattr(p, h) - getattr(b, h)) > tol for h in HEADS[1:]):
        notes.append("tax head differs (IGST against CGST/SGST)")
    if p.date and b.date and p.date != b.date:
        notes.append(f"date differs ({p.date} / {b.date})")
    if b.lines > 1:
        notes.append(f"{b.lines} rows in the books for this number")
    return "; ".join(notes)


def match(portal: list[Doc], books: list[Doc], tolerance: int = 100) -> list[dict]:
    """tolerance in paise, per head. Returns rows {status, portal, books, remark}."""
    portal, books = merge_lines(portal), merge_lines(books)
    left_p, left_b = set(range(len(portal))), set(range(len(books)))
    rows: list[dict] = []

    def pair(i: int, j: int, status: str, remark: str) -> None:
        left_p.discard(i)
        left_b.discard(j)
        rows.append({"status": status, "portal": portal[i].dict(), "books": books[j].dict(), "remark": remark})

    def number_key(d: Doc) -> tuple:
        return d.gstin, norm_number(d.number), d.kind == "CN"

    index = defaultdict(list)
    for j, b in enumerate(books):
        if b.gstin and norm_number(b.number):
            index[number_key(b)].append(j)
    for i, p in enumerate(portal):
        found = [j for j in index.get(number_key(p), []) if j in left_b]
        if p.gstin and norm_number(p.number) and found:
            j = min(found, key=lambda x: abs(books[x].tax - p.tax))
            ok = _close(p, books[j], tolerance)
            pair(i, j, MATCHED if ok else DIFFERS, _remark(p, books[j], tolerance))

    def unique_pairs(key, remark) -> None:
        """Pair documents that share `key` and have the same amounts, when there is no second candidate."""
        groups = defaultdict(list)
        for j in left_b:
            k = key(books[j])
            if k:
                groups[k].append(j)
        fwd, uses = {}, defaultdict(int)
        for i in sorted(left_p):
            k = key(portal[i])
            fwd[i] = [j for j in groups.get(k, []) if _close(portal[i], books[j], tolerance, True)] if k else []
            for j in fwd[i]:
                uses[j] += 1
        for i, js in fwd.items():
            if len(js) == 1 and uses[js[0]] == 1:
                j = js[0]
                extra = _remark(portal[i], books[j], tolerance)
                pair(i, j, PROBABLE, remark(portal[i], books[j]) + (f"; {extra}" if extra else ""))

    unique_pairs(lambda d: (d.gstin, d.kind == "CN") if d.gstin else None,
                 lambda p, b: f"number is {p.number} on the portal and {b.number or 'blank'} in the books")
    unique_pairs(lambda d: (norm_number(d.number), d.kind == "CN") if norm_number(d.number) else None,
                 lambda p, b: f"GSTIN is {b.gstin or 'blank'} in the books")
    for i in sorted(left_p):
        rows.append({"status": ONLY_PORTAL, "portal": portal[i].dict(), "books": None, "remark": portal[i].reason})
    for j in sorted(left_b):
        rows.append({"status": ONLY_BOOKS, "portal": None, "books": books[j].dict(),
                     "remark": "" if books[j].gstin else "no GSTIN in the books"})
    _prove(rows, portal, books)
    return rows


def _prove(rows: list[dict], portal: list[Doc], books: list[Doc]) -> None:
    """Every document in, exactly one row out, to the paisa."""
    for side, docs in (("portal", portal), ("books", books)):
        for h in HEADS:
            if sum(r[side][h] for r in rows if r[side]) != sum(getattr(d, h) for d in docs):
                raise AssertionError(f"Reconciliation does not add up ({side} {h}).")


def last_claim_date(invoice_date: str) -> date:
    """Section 16(4): 30 November after the financial year of the invoice (or the annual return, if earlier)."""
    return date(financial_year_end(invoice_date).year, 11, 30)


def _claim(d: dict) -> dict:
    return {k: d[k] for k in ("gstin", "name", "number", "date", "kind", "taxable", "tax")}


def _rule37(b: dict, as_of: date) -> Optional[dict]:
    """ITC on a bill not paid within 180 days of its date has to be reversed until it is paid."""
    due = date.fromisoformat(b["date"]) + timedelta(days=180)
    if due >= as_of:
        return None
    row = {**_claim(b), "due": due.isoformat()}
    if b["unpaid"] is not None:
        gross = b["total"] or b["taxable"] + b["tax"]
        unpaid = min(max(b["unpaid"], 0), gross)
        if not unpaid:
            return None
        return {**row, "unpaid": unpaid, "reverse": round(b["tax"] * unpaid / gross), "state": "unpaid"}
    if b["paid_on"]:
        if b["paid_on"] <= due.isoformat():
            return None
        return {**row, "unpaid": 0, "reverse": b["tax"], "state": "paid late"}
    return {**row, "unpaid": None, "reverse": None, "state": "check payment"}


def compliance(rows: list[dict], as_of: date) -> dict:
    deadline, rule37, rcm = [], [], []
    for r in rows:
        p, b = r["portal"], r["books"]
        doc = p or b
        if (p and p["rcm"]) or (b and b["rcm"]):
            rcm.append({**_claim(doc), **{h: doc[h] for h in HEADS[1:]},
                        "where": "both" if p and b else "GSTR-2B only" if p else "books only"})
            continue
        if r["status"] in (ONLY_PORTAL, ONLY_BOOKS) and doc["date"] and doc["tax"] > 0 and doc["itc"] == "Y":
            last = last_claim_date(doc["date"])
            days = (last - as_of).days
            deadline.append({**_claim(doc), "last_date": last.isoformat(), "days_left": days,
                             "state": "expired" if days < 0 else "soon" if days <= 60 else "open",
                             "where": "not in books" if r["status"] == ONLY_PORTAL else "not in GSTR-2B"})
        if b and b["date"] and b["tax"] > 0:
            late = _rule37(b, as_of)
            if late:
                rule37.append(late)
    deadline.sort(key=lambda x: x["days_left"])
    rule37.sort(key=lambda x: x["due"])
    return {"deadline": deadline, "rule37": rule37, "rcm": rcm}


def reconcile_2b(portal: Loaded, books: Loaded, as_of: date, tolerance: int = 100) -> dict:
    docs, notes = apply_amendments(portal.docs)
    rows = match(docs, books.docs, tolerance)
    summary = {}
    for s in STATUSES:
        mine = [r for r in rows if r["status"] == s]
        summary[s] = {"count": len(mine), "portal_tax": sum(r["portal"]["tax"] for r in mine if r["portal"]),
                      "books_tax": sum(r["books"]["tax"] for r in mine if r["books"])}
    blocked = sum(r["portal"]["tax"] for r in rows if r["portal"] and r["portal"]["itc"] == "N")
    return {"kind": "2b", "rows": rows, "summary": summary, "itc_not_available": blocked,
            "compliance": compliance(rows, as_of), "as_of": as_of.isoformat(),
            "periods": sorted(portal.periods), "warnings": portal.warnings + notes + books.warnings}


def _bucket_table(totals: list[dict]) -> dict:
    table: dict = defaultdict(lambda: defaultdict(lambda: dict.fromkeys(HEADS, 0)))
    for t in totals:
        for h in HEADS:
            table[t["period"]][t["bucket"]][h] += t[h]
    return table


def _compare(period: str, gstr1: dict, name: str, other: dict, tolerance: int) -> dict:
    diff = {h: gstr1[h] - other[h] for h in HEADS}
    return {"period": period, "gstr1": dict(gstr1), name: dict(other), "diff": diff,
            "ok": all(abs(v) <= tolerance for v in diff.values())}


def reconcile_outward(g1: Loaded, g1_totals: list[dict], g3b: Optional[Loaded], g3b_totals: list[dict],
                      books: Optional[Loaded], as_of: date, tolerance: int = 100) -> dict:
    one, three = _bucket_table(g1_totals), _bucket_table(g3b_totals)
    warnings = list(g1.warnings) + (g3b.warnings if g3b else []) + (books.warnings if books else [])
    lines = []
    if g3b:
        warnings += [f"GSTR-3B for {p} was not given." for p in sorted(g1.periods - g3b.periods)]
        warnings += [f"GSTR-1 for {p} was not given." for p in sorted(g3b.periods - g1.periods)]
        for period in sorted(g1.periods & g3b.periods):
            for bucket in BUCKETS:
                a, b = one[period][bucket], three[period][bucket]
                if any(a.values()) or any(b.values()):
                    lines.append({**_compare(period, a, "gstr3b", b, tolerance), "bucket": bucket})
    rcm = sum(t["taxable"] for t in g1_totals if t["bucket"] == "rcm")
    if rcm and g3b:
        warnings.append(f"GSTR-1 has sales of Rs {rcm / 100:,.2f} where the buyer pays the tax (reverse charge). "
                        "They are left out of the GSTR-1 against 3B comparison. Check them by hand.")
    months, rows, summary = [], [], {}
    if books:
        sums: dict = defaultdict(lambda: dict.fromkeys(HEADS, 0))
        for d in books.docs:
            for h in HEADS:
                sums[d.period][h] += getattr(d, h)
        for period in sorted(g1.periods):
            total = {h: sum(bucket[h] for bucket in one[period].values()) for h in HEADS}
            months.append(_compare(period, total, "books", sums[period], tolerance))
        outside = [d for d in books.docs if d.period not in g1.periods]
        if outside:
            warnings.append(f"{len(outside)} entries in the sales register are dated outside the GSTR-1 months "
                            "and were left out.")
        # Only sales to registered buyers are listed one by one in GSTR-1.
        rows = match(g1.docs, [d for d in books.docs if d.gstin and d.period in g1.periods], tolerance)
        summary = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    return {"kind": "outward", "lines": lines, "months": months, "rows": rows, "summary": summary,
            "as_of": as_of.isoformat(), "periods": sorted(g1.periods), "warnings": warnings}
