"""Reads GST portal files (GSTR-2B, GSTR-1, GSTR-3B) and purchase / sales registers.

Rules of this file: money is whole paise (int), notes that reduce a supply are negative, and nothing is
dropped in silence. Anything that could not be read is put in `warnings`, which the screen and the Excel show.
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any, Optional

import pandas as pd

from caoffice.parsers.statements import load_table, parse_amount, parse_date

GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]{3}\b")
HEADS = ("taxable", "igst", "cgst", "sgst", "cess")
MAX_UNZIPPED = 200 * 1024 * 1024


class GstFileError(ValueError):
    """The file is not what it should be. The message is shown to staff."""


def paise(value: Any) -> int:
    return int(round(parse_amount(value) * 100))


@dataclass
class Doc:
    """One invoice, debit note or credit note."""
    gstin: str = ""
    name: str = ""
    number: str = ""
    date: str = ""                # YYYY-MM-DD
    kind: str = "INV"             # INV / CN / DN
    taxable: int = 0
    igst: int = 0
    cgst: int = 0
    sgst: int = 0
    cess: int = 0
    rcm: bool = False
    itc: str = "Y"                # GSTR-2B: ITC available Y / N
    reason: str = ""
    section: str = ""
    period: str = ""              # YYYY-MM of the return
    bucket: str = ""              # outward: taxable / zero / nil / nongst / rcm
    lines: int = 1
    original: str = ""            # amended documents: the original number
    unpaid: Optional[int] = None  # books: amount still unpaid, if the register has it
    paid_on: str = ""
    total: int = 0

    @property
    def tax(self) -> int:
        return self.igst + self.cgst + self.sgst + self.cess

    def dict(self) -> dict:
        return {**asdict(self), "tax": self.tax}


@dataclass
class Loaded:
    docs: list[Doc] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    gstins: set[str] = field(default_factory=set)
    periods: set[str] = field(default_factory=set)


def norm_number(number: str) -> str:
    """'INV/0012' and 'inv-12' are the same document."""
    parts = re.findall(r"[A-Z]+|\d+", str(number).upper())
    return "".join(p.lstrip("0") or "0" if p.isdigit() else p for p in parts)


def _iso(value: Any) -> str:
    d = parse_date(value)
    return d.isoformat() if d else ""


def _period(value: Any) -> str:
    """Portal periods are MMYYYY."""
    text = str(value or "")
    return f"{text[2:]}-{text[:2]}" if re.fullmatch(r"(0[1-9]|1[0-2])20\d{2}", text) else ""


def _yes(value: Any) -> bool:
    return str(value or "").strip().lower() in ("y", "yes", "true", "1")


# ---------------------------------------------------------------- portal JSON
def load_json(raw: bytes) -> list[dict]:
    """A portal JSON, or the zip the portal wraps it in (big returns come as several JSON parts)."""
    blobs = [raw]
    if raw[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                names = [i for i in z.infolist() if i.filename.lower().endswith(".json")]
                if sum(i.file_size for i in names) > MAX_UNZIPPED:
                    raise GstFileError("This zip is too large to open.")
                blobs = [z.read(i) for i in names]
        except (zipfile.BadZipFile, RuntimeError) as exc:
            raise GstFileError("This zip file could not be opened.") from exc
        if not blobs:
            raise GstFileError("This zip has no JSON file inside.")
    out = []
    for blob in blobs:
        try:
            data = json.loads(blob.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GstFileError("This is not a JSON file from the GST portal.") from exc
        while isinstance(data, dict) and isinstance(data.get("data"), dict):
            data = data["data"]
        if not isinstance(data, dict):
            raise GstFileError("This is not a JSON file from the GST portal.")
        out.append(data)
    return out


def is_json(raw: bytes) -> bool:
    if raw[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                return any(n.lower().endswith(".json") for n in z.namelist())
        except zipfile.BadZipFile:
            return False
    return raw.lstrip(b"\xef\xbb\xbf \r\n\t")[:1] == b"{"


def _tax(row: dict, short: bool) -> dict:
    """2B uses igst/cgst/sgst/cess; GSTR-1 and 3B use iamt/camt/samt/csamt."""
    keys = ("iamt", "camt", "samt", "csamt") if short else ("igst", "cgst", "sgst", "cess")
    return {"taxable": paise(row.get("txval")), **{h: paise(row.get(k)) for h, k in zip(HEADS[1:], keys)}}


def _sum_items(doc: dict) -> dict:
    total = dict.fromkeys(HEADS, 0)
    for item in doc.get("itms") or []:
        for head, amount in _tax(item.get("itm_det") or item, True).items():
            total[head] += amount
    return total


def _signed(doc: Doc) -> Doc:
    if doc.kind == "CN":
        for h in HEADS + ("total",):
            setattr(doc, h, -abs(getattr(doc, h)))
    return doc


def read_2b(raw: bytes, filename: str) -> Loaded:
    out = _2b_json(raw) if is_json(raw) else _2b_excel(raw)
    if not out.docs:
        raise GstFileError(f"{filename}: no supplier invoices found. Please give the GSTR-2B JSON or Excel "
                           "exactly as downloaded from the GST portal.")
    return out


def _2b_json(raw: bytes) -> Loaded:
    out = Loaded()
    for data in load_json(raw):
        body = data.get("docdata")
        if not isinstance(body, dict):
            raise GstFileError("This JSON is not a GSTR-2B (it may be another return, or only the summary).")
        period = _period(data.get("rtnprd"))
        if data.get("gstin"):
            out.gstins.add(str(data["gstin"]).upper())
        if period:
            out.periods.add(period)
        for section, rows in body.items():
            if not rows:
                continue
            base = section.lower()
            if base not in ("b2b", "b2ba", "cdnr", "cdnra"):
                out.warnings.append(f"GSTR-2B section {section.upper()} has {len(rows)} entries that are not matched "
                                    "here (imports, ISD and similar). Check them by hand.")
                continue
            for sup in rows:
                for d in sup.get("inv") or sup.get("nt") or []:
                    note = base.startswith("cdnr")
                    kind = {"C": "CN", "D": "DN"}.get(str(d.get("typ", "")).upper()[:1], "CN") if note else "INV"
                    amounts = _tax(d, False)
                    if not any(amounts.values()) and d.get("items"):
                        for item in d["items"]:
                            for h, v in _tax(item, False).items():
                                amounts[h] += v
                    out.docs.append(_signed(Doc(
                        gstin=str(sup.get("ctin", "")).upper(), name=str(sup.get("trdnm") or ""),
                        number=str(d.get("ntnum") if note else d.get("inum") or ""), date=_iso(d.get("dt")), kind=kind,
                        rcm=_yes(d.get("rev")), itc="N" if str(d.get("itcavl", "Y")).upper() == "N" else "Y",
                        reason=str(d.get("rsn") or ""), section=base.upper(), period=period,
                        original=str(d.get("ontnum") or d.get("oinum") or ""), total=paise(d.get("val")), **amounts)))
    return out


def read_gstr1(raw: bytes) -> tuple[Loaded, list[dict]]:
    """Returns B2B documents one by one, plus bucket totals per period:
    taxable, zero, nil, nongst and rcm (tax payable by the buyer)."""
    out, totals = Loaded(), []
    for data in load_json(raw):
        period = _period(data.get("fp"))
        if not period or "sup_details" in data:
            raise GstFileError("This JSON is not a GSTR-1.")
        out.periods.add(period)
        if data.get("gstin"):
            out.gstins.add(str(data["gstin"]).upper())

        def add(bucket: str, amounts: dict, sign: int = 1) -> None:
            totals.append({"period": period, "bucket": bucket,
                           **{h: sign * amounts.get(h, 0) for h in HEADS}})

        known = {"b2b", "b2cl", "b2cs", "cdnr", "cdnur", "exp", "nil", "at", "txpd", "hsn", "doc_issue"}
        for key, value in data.items():
            if key not in known and isinstance(value, (list, dict)) and value:
                out.warnings.append(f"GSTR-1 {period}: table {key.upper()} has entries (amendments, e-commerce or "
                                    "similar) that are not in this comparison. Check them by hand.")
        for section in ("b2b", "cdnr"):
            for buyer in data.get(section) or []:
                for d in buyer.get("inv") or buyer.get("nt") or []:
                    note = section == "cdnr"
                    kind = ("DN" if str(d.get("ntty", "C")).upper()[:1] == "D" else "CN") if note else "INV"
                    rcm = _yes(d.get("rchrg"))
                    zero = str(d.get("inv_typ", "")).upper().startswith("SEW")
                    doc = _signed(Doc(gstin=str(buyer.get("ctin", "")).upper(), number=str(d.get("nt_num") if note else d.get("inum") or ""),
                                      date=_iso(d.get("nt_dt") if note else d.get("idt")), kind=kind, rcm=rcm,
                                      section=section.upper(), period=period, total=paise(d.get("val")),
                                      bucket="rcm" if rcm else "zero" if zero else "taxable", **_sum_items(d)))
                    out.docs.append(doc)
                    add(doc.bucket, {h: getattr(doc, h) for h in HEADS})
        for group in data.get("b2cl") or []:
            for d in group.get("inv") or []:
                add("taxable", _sum_items(d))
        for row in data.get("b2cs") or []:
            add("taxable", _tax(row, True))
        for d in data.get("cdnur") or []:
            zero = str(d.get("typ", "")).upper().startswith("EXP")
            debit = str(d.get("ntty", "C")).upper()[:1] == "D"
            add("zero" if zero else "taxable", _sum_items(d), 1 if debit else -1)
        for group in data.get("exp") or []:
            for d in group.get("inv") or []:
                add("zero", _sum_items(d))
        nil = data.get("nil") or {}
        for row in (nil.get("inv") or []) if isinstance(nil, dict) else []:
            add("nil", {"taxable": paise(row.get("nil_amt")) + paise(row.get("expt_amt"))})
            add("nongst", {"taxable": paise(row.get("ngsup_amt"))})
        for section, sign in (("at", 1), ("txpd", -1)):      # advances received / adjusted
            for row in data.get(section) or []:
                for item in row.get("itms") or []:
                    amounts = _tax(item, True)
                    amounts["taxable"] = paise(item.get("ad_amt"))
                    add("taxable", amounts, sign)
    return out, totals


def read_3b(raw: bytes) -> tuple[Loaded, list[dict]]:
    out, totals = Loaded(), []
    names = {"osup_det": "taxable", "osup_zero": "zero", "osup_nil_exmp": "nil", "osup_nongst": "nongst"}
    for data in load_json(raw):
        period = _period(data.get("ret_period") or data.get("fp"))
        sup = data.get("sup_details")
        if not period or not isinstance(sup, dict):
            raise GstFileError("This JSON is not a GSTR-3B.")
        out.periods.add(period)
        if data.get("gstin"):
            out.gstins.add(str(data["gstin"]).upper())
        for key, bucket in names.items():
            totals.append({"period": period, "bucket": bucket, **_tax(sup.get(key) or {}, True)})
    return out, totals


# ---------------------------------------------------------------- Excel / CSV registers
_FIELDS: list[tuple[str, str, int]] = [         # (field, pattern, priority); first match wins
    ("", r"\brate\b|period|place of supply|\bpos\b|irn|source|applicable %", 0),
    ("filed", r"filing date", 1),
    ("paid_on", r"(paid|payment) (date|on)|date of payment", 1),
    ("unpaid", r"outstanding|unpaid|balance due|pending amount", 1),
    ("gstin", r"gstin|gst ?(no|number|in)\b|\buin\b", 1),
    ("rcm", r"reverse charge|\brcm\b", 1),
    ("itc", r"itc avail", 1),
    ("reason", r"\breason\b", 1),
    ("vtype", r"(voucher|vch|invoice|document|doc|note) ?type", 1),
    ("date", r"(invoice|inv|bill|note|document|doc|ref)\b.*\bdate", 2),
    ("date", r"\bdate\b|\bdt\b", 1),
    ("number", r"(invoice|inv|bill|note|document|doc|ref|reference)\b.*(\bno\b|number|#)|^(supplier|party) ref", 2),
    ("number", r"(voucher|vch)\b.*(\bno\b|number)", 1),
    ("igst", r"igst|integrated", 1), ("cgst", r"cgst|central tax", 1),
    ("sgst", r"sgst|utgst|state(/ut| / ut)? tax", 1), ("cess", r"\bcess\b", 1),
    ("taxable", r"taxable|assessable", 1),
    ("total", r"gross total|(invoice|note|bill|total) (value|amount)|^total$|^value$|^amount$", 1),
    ("name", r"particulars|\bparty\b|supplier|trade|customer|buyer|legal name|^name$", 1),
]


def _classify(text: str) -> tuple[str, int]:
    text = re.sub(r"[\s._]+", " ", text.lower().replace("(₹)", " ").replace("(rs)", " ")).strip()
    for name, pattern, priority in _FIELDS:
        if text and re.search(pattern, text):
            return name, priority
    return "", 0


def _text(value: Any) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _header_map(df: pd.DataFrame) -> tuple[int, dict[str, list[int]]]:
    """Finds the heading row (one or two rows deep) and which column holds what. Tally registers have one
    column per tax ledger ('CGST 9%', 'CGST 14%'), so a tax can come from several columns."""
    best: tuple[int, int, dict[str, list[int]]] = (0, -1, {})
    for i in range(min(30, len(df))):
        for depth in (1, 2):
            if i + depth > len(df):
                continue
            rows = [[_text(v) for v in df.iloc[i + k]] for k in range(depth)]
            if depth == 2 and any(parse_date(v) or re.fullmatch(r"-?[\d,]+(\.\d+)?", v) for v in rows[1] if v):
                continue
            found: dict[str, tuple[int, list[int]]] = {}
            for col in range(len(rows[0])):
                name, priority = _classify(rows[-1][col])
                if not name:
                    name, priority = _classify(" ".join(r[col] for r in rows if r[col]))
                if not name:
                    continue
                old = found.get(name)
                if old is None or priority > old[0]:
                    found[name] = (priority, [col])
                elif priority == old[0] and name in HEADS[1:] + ("taxable",):
                    old[1].append(col)
            score = len(found)
            if "number" in found and score >= 4 and score > best[0]:
                best = (score, i + depth, {k: v[1] for k, v in found.items()})
    if best[1] < 0:
        raise GstFileError("The heading row was not found. The sheet needs columns for invoice number, date, GSTIN, "
                           "taxable value, IGST, CGST and SGST.")
    return best[1], best[2]


def _read_rows(df: pd.DataFrame, kind: str, section: str = "") -> Loaded:
    """kind: 2b / purchase / sales."""
    out = Loaded()
    start, cols = _header_map(df)
    skipped = 0
    for i in range(start, len(df)):
        row = df.iloc[i].tolist()

        def get(name: str) -> Any:
            return row[cols[name][0]] if name in cols else None

        amounts = {h: sum(paise(row[c]) for c in cols.get(h, [])) for h in HEADS}
        total = paise(get("total"))
        if not any(amounts.values()) and not total:
            continue
        number, when = _text(get("number")), _iso(get("date"))
        found = GSTIN_RE.search(_text(get("gstin")).upper())
        if not when and not (number and found):
            if not any(re.search(r"\b(grand )?total\b", _text(v), re.I) for v in row):
                skipped += 1
            continue
        if "taxable" not in cols:
            amounts["taxable"] = total - sum(amounts[h] for h in HEADS[1:])
        vtype = _text(get("vtype")).lower()
        doc_kind = "INV"
        if kind == "2b":
            if "CDNR" in section:
                doc_kind = "DN" if "debit" in vtype else "CN"
        elif "credit note" in vtype or "return" in vtype or (kind == "purchase" and "debit note" in vtype):
            doc_kind = "CN"
        elif "debit note" in vtype:
            doc_kind = "DN"
        elif amounts["taxable"] < 0:
            doc_kind = "CN"
        unpaid = paise(get("unpaid")) if "unpaid" in cols else None
        out.docs.append(_signed(Doc(
            gstin=found.group() if found else "", name=_text(get("name")), number=number, date=when, kind=doc_kind,
            rcm=_yes(get("rcm")), itc="N" if _text(get("itc")).lower() in ("no", "n") else "Y",
            reason=_text(get("reason")), section=section, period=when[:7], total=total, unpaid=unpaid,
            paid_on=_iso(get("paid_on")), **amounts)))
    if skipped:
        out.warnings.append(f"{skipped} row(s) with an amount but no readable date were left out"
                            + (f" of sheet {section}" if section else "") + ". Check the file.")
    return out


def _2b_excel(raw: bytes) -> Loaded:
    out = Loaded()
    try:
        sheets = pd.read_excel(io.BytesIO(raw), header=None, sheet_name=None, engine="openpyxl")
    except Exception as exc:
        raise GstFileError("This is not a GSTR-2B JSON or Excel file from the GST portal.") from exc
    for name, df in sheets.items():
        key = re.sub(r"[^A-Z0-9]", "", name.upper())
        section = {"B2B": "B2B", "B2BCDNR": "CDNR", "CDNR": "CDNR"}.get(key)
        has_data = any(GSTIN_RE.search(_text(v).upper()) for v in df.iloc[4:].values.ravel())
        if section and has_data:
            part = _read_rows(df, "2b", section)
            out.docs += part.docs
            out.warnings += part.warnings
        elif has_data and "READ" not in key:
            out.warnings.append(f"GSTR-2B sheet '{name}' has entries that are not matched here (amendments, imports, "
                                "ISD or similar). Check them by hand, or load the JSON.")
    return out


def read_books(raw: bytes, filename: str, kind: str) -> Loaded:
    """kind: 'purchase' or 'sales'. An Excel or CSV register, for example exported from Tally."""
    try:
        df = load_table(raw, filename)
    except Exception as exc:
        raise GstFileError(f"{filename} could not be opened as Excel or CSV.") from exc
    if df is None or df.empty:
        raise GstFileError(f"{filename} is not an Excel or CSV register.")
    out = _read_rows(df, kind)
    if not out.docs:
        raise GstFileError(f"{filename}: no entries found.")
    if kind == "purchase" and any(d.kind == "CN" for d in out.docs):
        out.warnings.append("Debit and credit notes in the purchase register were both treated as reducing the purchase.")
    return out


def financial_year_end(iso: str) -> date:
    d = date.fromisoformat(iso)
    return date(d.year + (d.month >= 4), 3, 31)
