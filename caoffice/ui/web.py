"""The office screen. Runs on the server PC; staff open http://<server-pc>:8000 in a browser.

Protection: login per person, roles, CSRF tokens on every form, office-network-only access,
strict browser security headers, no caching of client pages, everything written to the audit log.
"""
from __future__ import annotations

import hmac
import ipaddress
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from caoffice.security import audit_log as audit
from caoffice.security import backup
from caoffice.security import auth as security
from caoffice.ai_engine.ollama import LLM, get_llm
from caoffice.plugins.bookkeeping import workflow
from caoffice.ai_engine.classify import BANK_GROUPS
from caoffice.plugins.bookkeeping import suspense as suspense_mod
from caoffice.audit_rules import engine as audit_engine
from caoffice.tally_connector.client import TallyClient, TallyError
from caoffice.core.config import settings
from caoffice.core.db import session
from caoffice.security.auth import AuthError, User
from caoffice.security.vault import Vault, open_vault

COOKIE = "caoffice_session"
app = FastAPI(title="CA Office", docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

_vault: Optional[Vault] = None
_llm: Optional[LLM] = None


def vault() -> Vault:
    global _vault
    if _vault is None:
        _vault = open_vault()
    return _vault


def llm() -> LLM:
    global _llm
    if _llm is None:
        _llm = get_llm()
    return _llm


def tally() -> TallyClient:
    return TallyClient()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# ---------------------------------------------------------------- network + headers
@app.middleware("http")
async def office_only(request: Request, call_next):
    vault()
    ip = client_ip(request)
    try:
        allowed = any(ipaddress.ip_address(ip) in net for net in settings.networks)
    except ValueError:
        allowed = ip == "testclient"     # the test runner
    if not allowed:
        return PlainTextResponse("Access only from the office network.", status_code=403)
    length = request.headers.get("content-length", "0")
    if not length.isdigit() or int(length) > settings.max_upload_mb * 1024 * 1024:
        return PlainTextResponse(f"File too large (limit {settings.max_upload_mb} MB).", status_code=413)
    response = await call_next(request)
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                   "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    })
    return response


class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
async def _to_login(request: Request, exc: LoginRequired):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(workflow.PermissionDenied)
async def _denied(request: Request, exc: workflow.PermissionDenied):
    return PlainTextResponse(str(exc), status_code=403)


def flash(url: str, msg: str) -> RedirectResponse:
    return RedirectResponse(f"{url}{'&' if '?' in url else '?'}msg={quote(msg)}", status_code=303)


# ---------------------------------------------------------------- auth dependency
class Ctx:
    def __init__(self, user: User, csrf: str, ip: str):
        self.user, self.csrf, self.ip = user, csrf, ip

    @property
    def actor(self) -> str:
        return self.user.username


def require(permission: str = "view"):
    async def dep(request: Request) -> Ctx:
        with session() as conn:
            found = security.session_user(conn, request.cookies.get(COOKIE))
        if not found:
            raise LoginRequired()
        user, csrf = found
        if request.method == "POST":
            form = await request.form()   # cached by Starlette; route parameters read the same form
            if not hmac.compare_digest(str(form.get("csrf") or ""), csrf):
                raise HTTPException(403, "Form expired. Reload the page and try again.")
        if user.must_change_password and request.url.path not in ("/password", "/logout"):
            raise HTTPException(303, headers={"Location": "/password"})
        if not user.can(permission):
            raise HTTPException(403, "Your role does not allow this.")
        return Ctx(user, csrf, client_ip(request))
    return dep


def check_client(ctx: "Ctx", cid: int) -> None:
    with session() as conn:
        if not security.can_see_client(conn, ctx.user, cid):
            raise HTTPException(403, "This client is not assigned to you.")


def own_statement(conn, cid: int, sid: int) -> None:
    """The statement must belong to the client in the address (no reaching another client's data)."""
    if conn.execute("SELECT 1 FROM statements WHERE id = ? AND client_id = ?", (sid, cid)).fetchone() is None:
        raise HTTPException(404)


def own_txn(conn, cid: int, txn_id: int, sid: int | None = None) -> None:
    row = conn.execute("SELECT client_id, statement_id FROM transactions WHERE id = ?", (txn_id,)).fetchone()
    if row is None or row["client_id"] != cid or (sid is not None and row["statement_id"] != sid):
        raise HTTPException(404)


def too_big(data: bytes) -> bool:
    return len(data) > settings.max_upload_mb * 1024 * 1024


def attachment(name: str) -> str:
    """Content-Disposition with a safe file name (client names may contain quotes etc.)."""
    safe = re.sub(r'[^\w .,()&-]+', "_", name)[:120] or "file"
    return f'attachment; filename="{safe}"; filename*=UTF-8\'\'{quote(name[:120])}'


def page(request: Request, name: str, ctx: Optional[Ctx], **data):
    return templates.TemplateResponse(request, name, {"me": ctx.user if ctx else None,
                                                      "csrf": ctx.csrf if ctx else "",
                                                      "msg": request.query_params.get("msg", ""), **data})


@app.get("/office-cert.crt")
def office_cert():
    """The server's public certificate, so staff PCs can trust it once (it holds no secret)."""
    from ..security.tls import cert_paths
    cert_file = cert_paths()[0]
    if not cert_file.exists():
        raise HTTPException(404)
    return Response(cert_file.read_bytes(), media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": attachment("CA Office certificate.crt")})


# ---------------------------------------------------------------- login / setup
@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    with session() as conn:
        if security.user_count(conn) == 0:
            return RedirectResponse("/setup", status_code=303)
    return page(request, "login.html", None)


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = client_ip(request)
    try:
        with session() as conn:
            user = security.authenticate(conn, username, password, ip)
            token, _ = security.start_session(conn, user, ip)
    except AuthError as exc:
        return page(request, "login.html", None, error=str(exc))
    resp = RedirectResponse("/password" if user.must_change_password else "/", status_code=303)
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=settings.https,
                    max_age=settings.session_minutes * 60)
    return resp


@app.post("/logout")
def logout(request: Request, ctx: Ctx = Depends(require("view"))):
    with session() as conn:
        security.end_session(conn, request.cookies.get(COOKIE))
        audit.log(conn, ctx.actor, "logout", "", ctx.ip)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


def _local_only(request: Request) -> None:
    if client_ip(request) not in ("127.0.0.1", "::1", "testclient"):
        raise HTTPException(403, "First-time setup can only be done on the server PC itself.")


@app.get("/setup", response_class=HTMLResponse)
def setup_form(request: Request):
    _local_only(request)
    with session() as conn:
        if security.user_count(conn):
            return RedirectResponse("/login", status_code=303)
    return page(request, "setup.html", None)


@app.post("/setup")
def setup(request: Request, username: str = Form(...), full_name: str = Form(...),
          password: str = Form(...), password2: str = Form(...)):
    _local_only(request)
    try:
        if password != password2:
            raise AuthError("The two passwords do not match.")
        with session() as conn:
            if security.user_count(conn):
                raise HTTPException(403, "Already set up.")
            security.create_user(conn, username, full_name, "partner", password, actor="setup", must_change=False)
    except AuthError as exc:
        return page(request, "setup.html", None, error=str(exc))
    return flash("/login", "Partner account created. Please log in.")


@app.get("/password", response_class=HTMLResponse)
def password_form(request: Request, ctx: Ctx = Depends(require("view"))):
    return page(request, "password.html", ctx)


@app.post("/password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...), new2: str = Form(...),
                    ctx: Ctx = Depends(require("view"))):
    try:
        if new != new2:
            raise AuthError("The two new passwords do not match.")
        with session() as conn:
            security.authenticate(conn, ctx.user.username, current, ctx.ip)
            security.set_password(conn, ctx.user.id, new, ctx.actor)
    except AuthError as exc:
        return page(request, "password.html", ctx, error=str(exc))
    resp = flash("/login", "Password changed. Please log in again.")
    resp.delete_cookie(COOKIE)
    return resp


# ---------------------------------------------------------------- partner: users, audit, backup
@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request, ctx: Ctx = Depends(require("admin"))):
    with session() as conn:
        users = conn.execute("SELECT * FROM users ORDER BY role, username").fetchall()
        all_clients = conn.execute("SELECT id, code, name FROM clients WHERE active = 1 ORDER BY name").fetchall()
        assigned = {}
        for r in conn.execute("SELECT user_id, client_id FROM user_clients"):
            assigned.setdefault(r[0], set()).add(r[1])
        log_rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()
        ok, chain = audit.verify(conn, audit.anchor_file())
    backups = []
    for folder in settings.backup_targets:
        if folder.exists():
            backups += [(f.name, str(folder), f.stat().st_size) for f in sorted(folder.glob("caoffice-*.caobk"))[-5:]]
    return page(request, "admin.html", ctx, health=health_status(), users=users, all_clients=all_clients,
                assigned=assigned, log=log_rows, chain_ok=ok, chain=chain,
                backups=backups, backup_key=backup.public_key_path().exists(), roles=list(security.PERMISSIONS))


@app.post("/admin/users")
def add_user(username: str = Form(...), full_name: str = Form(...), role: str = Form(...),
             password: str = Form(...), ctx: Ctx = Depends(require("admin"))):
    try:
        with session() as conn:
            security.create_user(conn, username, full_name, role, password, actor=ctx.actor)
    except (AuthError, Exception) as exc:
        return flash("/admin", f"Could not add user: {exc}")
    return flash("/admin", f"User {username} added. They must change the password at first login.")


@app.post("/admin/users/{uid}")
def user_action(uid: int, action: str = Form(...), password: str = Form(""), ctx: Ctx = Depends(require("admin"))):
    with session() as conn:
        if action == "disable" and uid == ctx.user.id:
            return flash("/admin", "You cannot disable your own account.")
        if action in ("disable", "enable"):
            security.set_active(conn, uid, action == "enable", ctx.actor)
        elif action == "unlock":
            security.unlock(conn, uid, ctx.actor)
        elif action == "reset":
            try:
                security.set_password(conn, uid, password, ctx.actor)
                conn.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (uid,))
            except AuthError as exc:
                return flash("/admin", str(exc))
    return flash("/admin", "Done.")


@app.post("/admin/users/{uid}/clients")
async def user_clients(request: Request, uid: int, ctx: Ctx = Depends(require("admin"))):
    form = await request.form()
    ids = [int(x) for x in form.getlist("client")]
    with session() as conn:
        security.assign_clients(conn, uid, ids, form.get("all_clients") == "1", ctx.actor)
    return flash("/admin", "Client access saved.")


@app.post("/admin/backup")
def backup_now(ctx: Ctx = Depends(require("admin"))):
    from ..core import jobs
    ok = jobs.nightly_backup()
    if ok:
        jobs.morning_check()
    with session() as conn:
        last = conn.execute("SELECT * FROM job_runs WHERE job = 'nightly_backup' ORDER BY id DESC LIMIT 1").fetchone()
        audit.log(conn, ctx.actor, "backup", {"ok": ok}, ctx.ip)
    return flash("/admin", ("Backup done. " if ok else "Backup FAILED: ") + last["message"])


# ---------------------------------------------------------------- clients
STATUS_FOR_TAB = {
    "review": "t.status = 'needs_review'",
    "approved": "t.status = 'approved'",
    "posted": "t.status = 'posted' AND t.in_suspense = 0",
    "suspense": "t.in_suspense = 1 AND t.status IN ('posted','query_sent','answered')",
    "cleared": "t.status = 'cleared'",
}


@app.get("/", response_class=HTMLResponse)
def home(request: Request, ctx: Ctx = Depends(require("view"))):
    with session() as conn:
        clients = conn.execute(
            """SELECT c.*,
                 (SELECT COUNT(*) FROM transactions t WHERE t.client_id = c.id AND t.status = 'needs_review') AS to_review,
                 (SELECT COUNT(*) FROM transactions t WHERE t.client_id = c.id AND t.status = 'approved') AS to_post,
                 (SELECT COUNT(*) FROM transactions t WHERE t.client_id = c.id AND t.in_suspense = 1
                     AND t.status IN ('posted','query_sent','answered')) AS in_suspense
               FROM clients c WHERE c.active = 1 ORDER BY c.name""").fetchall()
        visible = security.visible_client_ids(conn, ctx.user)
        if visible is not None:
            clients = [c for c in clients if c["id"] in visible]
    try:
        tally_status = "Connected. Open companies: " + (", ".join(tally().companies()) or "none")
    except TallyError as exc:
        tally_status = str(exc)
    from ..core import jobs
    with session() as conn:
        backup_alert = jobs.current_alert(conn) if ctx.user.can("admin") or ctx.user.can("approve") else None
        last_backup = conn.execute("SELECT * FROM job_runs WHERE job = 'nightly_backup' ORDER BY id DESC LIMIT 1").fetchone()
    return page(request, "home.html", ctx, clients=clients, tally_status=tally_status, backup_alert=backup_alert,
                last_backup=last_backup)


@app.post("/clients")
def create_client(name: str = Form(...), tally_company: str = Form(...), pan: str = Form(""), gstin: str = Form(""),
                  whatsapp: str = Form(""), email: str = Form(""), pdf_passwords: str = Form(""),
                  entity_type: str = Form("proprietorship"), ctx: Ctx = Depends(require("prepare"))):
    pwds = [p.strip() for p in pdf_passwords.split(",") if p.strip()]
    try:
        with session() as conn:
            cid = workflow.add_client(conn, vault(), name, tally_company, whatsapp.strip(), email.strip(), pwds,
                                      pan, gstin, actor=ctx.actor, entity_type=entity_type)
    except Exception as exc:
        return flash("/", f"Could not add client: {exc}")
    with session() as conn:
        code = conn.execute("SELECT code FROM clients WHERE id = ?", (cid,)).fetchone()[0]
    from ..core.inbox import ensure_client_folders
    ensure_client_folders(code)
    return flash(f"/client/{cid}", f"Client added as {code}. Statements can be saved in Vault_Inbox\\{code}\\Bank_Statements. "
                                   "Next: sync ledgers from Tally.")


@app.get("/client/{cid}", response_class=HTMLResponse)
def client_page(request: Request, cid: int, tab: str = "review", ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    where = STATUS_FOR_TAB.get(tab, STATUS_FOR_TAB["review"])
    with session() as conn:
        try:
            client = workflow.get_client(conn, cid)
        except KeyError:
            raise HTTPException(404)
        ledgers = workflow.cached_ledgers(conn, cid)
        rows = conn.execute(
            f"""SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
                WHERE t.client_id = ? AND {where} ORDER BY t.txn_date, t.id""", (cid,)).fetchall()
        stmts = conn.execute(
            "SELECT s.*, f.original_name FROM statements s LEFT JOIN documents f ON f.id = s.document_id "
            "WHERE s.client_id = ? ORDER BY s.id DESC LIMIT 10", (cid,)).fetchall()
        waiting = conn.execute("SELECT * FROM documents WHERE client_id = ? AND status IN ('needs_password','failed') "
                               "ORDER BY id DESC", (cid,)).fetchall()
        counts = {k: conn.execute(f"SELECT COUNT(*) FROM transactions t WHERE t.client_id = ? AND {w}",
                                  (cid,)).fetchone()[0] for k, w in STATUS_FOR_TAB.items()}
        flag_rows = conn.execute(
            "SELECT f.*, t.txn_date, t.narration, t.debit, t.credit, t.ledger FROM audit_flags f "
            "JOIN transactions t ON t.id = f.transaction_id WHERE t.client_id = ? AND f.status = 'open' "
            "ORDER BY t.txn_date, f.code", (cid,)).fetchall()
        counts["flags"] = len(flag_rows)
        bulk_ids = {r["id"] for r in rows if r["status"] == "needs_review" and workflow.bulk_approvable(conn, r)}
        flags_by_txn: dict[int, list[str]] = {}
        for f in flag_rows:
            flags_by_txn.setdefault(f["transaction_id"], []).append(audit_engine.FLAG_NAMES.get(f["code"], f["code"]))
    banks = [l for l in ledgers if l.parent.lower() in BANK_GROUPS]
    return page(request, "client.html", ctx, client=client, ledgers=ledgers, banks=banks, rows=rows, tab=tab,
                counts=counts, statements=stmts, waiting=waiting, needs_person=workflow.needs_person, bulk_ids=bulk_ids,
                suspense_ledger=settings.suspense_ledger, flag_rows=flag_rows, flags_by_txn=flags_by_txn,
                flag_names=audit_engine.FLAG_NAMES)


@app.post("/client/{cid}/flags/{fid}")
def close_flag(cid: int, fid: int, status: str = Form(...), reason: str = Form(""),
               ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        row = conn.execute("SELECT t.client_id FROM audit_flags f JOIN transactions t ON t.id = f.transaction_id "
                           "WHERE f.id = ?", (fid,)).fetchone()
        if row is None or row["client_id"] != cid:
            raise HTTPException(404)
        try:
            audit_engine.close_flag(conn, fid, status, ctx.user, reason)
        except (ValueError, PermissionError) as exc:
            return flash(f"/client/{cid}?tab=flags", str(exc))
    return flash(f"/client/{cid}?tab=flags", "Red flag closed and noted in the activity log.")


@app.post("/client/{cid}/sync")
def sync(cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    try:
        with session() as conn:
            n = workflow.sync_ledgers(conn, tally(), cid, actor=ctx.actor)
    except TallyError as exc:
        return flash(f"/client/{cid}", str(exc))
    return flash(f"/client/{cid}", f"{n} ledgers loaded from Tally.")


@app.post("/client/{cid}/learn")
def learn(cid: int, bank_ledger: str = Form(...), months: int = Form(12), ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    try:
        with session() as conn:
            n = workflow.learn_history(conn, tally(), cid, bank_ledger, months, actor=ctx.actor)
    except TallyError as exc:
        return flash(f"/client/{cid}", str(exc))
    return flash(f"/client/{cid}", f"Learned {n} narration patterns from past entries.")


@app.post("/client/{cid}/statement")
async def upload_statement(cid: int, bank_ledger: str = Form(...), file: UploadFile = File(...),
                           ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    raw = await file.read()
    if too_big(raw):
        return flash(f"/client/{cid}", f"File too large (limit {settings.max_upload_mb} MB).")
    name = Path(file.filename or "statement").name
    with session() as conn:
        try:
            sid, data = workflow.import_statement(conn, vault(), _llm_or_none(), cid, bank_ledger, name, raw,
                                                  actor=ctx.actor)
        except ValueError as exc:                       # duplicate file
            return flash(f"/client/{cid}", str(exc))
        except workflow.NeedsPassword:
            return flash(f"/client/{cid}", "This PDF is password-protected. Type the password under "
                                           "'Files waiting' below.")
        except workflow.DocumentFailed as exc:
            return flash(f"/client/{cid}", f"Could not read the statement: {exc}. If it is Excel/CSV, use "
                                           "'Map columns' under 'Files waiting'.")
    # A new connection: the file is saved and committed first, so the database is not locked for
    # other staff while the local AI works through the lines.
    with session() as conn:
        counts = workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    msg = _statement_msg(data)
    if data.passed:
        msg += f" From past entries: {counts['rule']}, by AI: {counts['ai']}, to Suspense: {counts['suspense']}."
    return flash(f"/client/{cid}", msg)


def _llm_or_none() -> Optional[LLM]:
    """The AI is optional for text PDFs/Excel; without it unclear lines simply go to Suspense."""
    try:
        return llm()
    except Exception:
        return None


@app.post("/client/{cid}/reclassify")
def reclassify(cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    """Ask the AI again about lines still in Suspense that nobody has approved yet."""
    totals = {"rule": 0, "ai": 0, "suspense": 0}
    with session() as conn:
        sids = [r[0] for r in conn.execute("SELECT DISTINCT statement_id FROM transactions WHERE client_id = ? "
                                           "AND status = 'needs_review' AND source = 'suspense'", (cid,)).fetchall()]
    for sid in sids:          # S4: one short write per statement, never a write lock held across AI calls
        with session() as conn:
            for k, v in workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor).items():
                totals[k] += v
    return flash(f"/client/{cid}", f"Checked again: {totals['rule']} by past entries, {totals['ai']} by AI, "
                 f"{totals['suspense']} still unclear.")


@app.post("/client/{cid}/review")
async def review(request: Request, cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    form = await request.form()
    action = form.get("action")
    selected = [int(x) for x in form.getlist("sel")]
    with session() as conn:
        changed = 0
        for key, value in form.items():
            if key.startswith("ledger_") and value:
                txn_id = int(key[7:])
                row = conn.execute("SELECT ledger FROM transactions WHERE id = ? AND client_id = ?",
                                   (txn_id, cid)).fetchone()
                if row and row["ledger"] != value:
                    try:
                        workflow.set_ledger(conn, txn_id, str(value), actor=ctx.actor)
                        changed += 1
                    except ValueError as exc:
                        return flash(f"/client/{cid}", str(exc))
        if action == "approve_selected":
            ids = [i for i in selected if conn.execute(
                "SELECT 1 FROM transactions WHERE id = ? AND client_id = ?", (i, cid)).fetchone()]
            own = workflow.set_by_same_person(conn, ids, ctx.actor)
            n = workflow.approve(conn, ids, ctx.user)
            msg = f"{changed} changed, {n} approved."
            if own:
                msg += f" {len(own)} line(s) whose ledger you set yourself need another partner or manager to approve."
            return flash(f"/client/{cid}", msg)
        if action == "approve_confident":
            ids = [r["id"] for r in conn.execute(
                "SELECT * FROM transactions WHERE client_id = ? AND status = 'needs_review'", (cid,)).fetchall()
                if workflow.bulk_approvable(conn, r)]
            n = workflow.approve(conn, ids, ctx.user)
            return flash(f"/client/{cid}", f"{n} lines matched by past entries or bank rules approved. Lines set by "
                         "hand, AI suggestions, policy lines and lines with red flags are checked one by one.")
    return flash(f"/client/{cid}", f"{changed} change(s) saved.")


@app.post("/client/{cid}/post")
def post(cid: int, ctx: Ctx = Depends(require("post"))):
    check_client(ctx, cid)
    try:
        with session() as conn:
            result = workflow.post_approved(conn, tally(), cid, ctx.user)
    except (TallyError, RuntimeError) as exc:
        return flash(f"/client/{cid}?tab=approved", str(exc))
    if result.created == 0 and result.altered == 0 and result.errors:
        return flash(f"/client/{cid}?tab=approved", " | ".join(result.messages[:6]))
    msg = f"{result.created} voucher(s) created in Tally."
    if result.altered:
        msg += f" {result.altered} were already in Tally from an earlier run and were not posted again."
    if result.errors:
        msg += f" {result.errors} failed."
    if result.messages:
        msg += " " + " | ".join(result.messages[:5])
    return flash(f"/client/{cid}?tab=posted", msg)


@app.post("/client/{cid}/tally-file")
def tally_file(cid: int, ctx: Ctx = Depends(require("post"))):
    check_client(ctx, cid)
    """Approved lines as a Tally import file, for when Tally is not reachable over the network."""
    with session() as conn:
        client = workflow.get_client(conn, cid)
        rows = conn.execute(
            """SELECT t.*, s.bank_ledger FROM transactions t JOIN statements s ON s.id = t.statement_id
               WHERE t.client_id = ? AND t.status = 'approved' ORDER BY t.txn_date, t.id""", (cid,)).fetchall()
        # Same keys as live posting: importing this file twice, or after a live post, never doubles an entry.
        vouchers = [workflow._tally_voucher_for(r, client["tally_company"]) for r in rows]
        audit.log(conn, ctx.actor, "export_tally_file", {"client_id": cid, "vouchers": len(vouchers)}, ctx.ip)
    xml = TallyClient.import_file_xml(client["tally_company"], vouchers)
    return Response(xml, media_type="application/xml",
                    headers={"Content-Disposition": attachment(f'{client["name"]} - vouchers.xml')})


@app.post("/client/{cid}/suspense-sheet")
def suspense_sheet(cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        sheet, _message, n = workflow.suspense_pack(conn, cid, actor=ctx.actor)
        client = workflow.get_client(conn, cid)
    if n == 0:
        return flash(f"/client/{cid}?tab=suspense", "Nothing in Suspense to ask about.")
    return Response(sheet, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": attachment(f'{client["name"]} - entries to explain.xlsx')})


@app.get("/client/{cid}/suspense-message", response_class=HTMLResponse)
def suspense_message(request: Request, cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        client = workflow.get_client(conn, cid)
        suspense_mod.build_queries(conn, cid)
        text = suspense_mod.question_message(suspense_mod.queries_with_items(conn, cid), client["name"])
    return page(request, "message.html", ctx, client=client, text=text)


@app.post("/client/{cid}/answers")
async def answers(cid: int, reply_text: str = Form(""), sheet: Optional[UploadFile] = File(None),
                  ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    sheet_bytes = await sheet.read() if sheet and sheet.filename else None
    if sheet_bytes and too_big(sheet_bytes):
        return flash(f"/client/{cid}?tab=suspense", f"File too large (limit {settings.max_upload_mb} MB).")
    try:
        with session() as conn:
            if sheet_bytes:
                stored, digest = vault().store(sheet_bytes, sheet.filename)
                from datetime import datetime
                conn.execute("INSERT OR IGNORE INTO documents (client_id, kind, original_name, stored_name, sha256, size, "
                             "ingested_by, ingested_at) VALUES (?, 'query_reply', ?, ?, ?, ?, ?, ?)",
                             (cid, sheet.filename, stored, digest, len(sheet_bytes), ctx.actor,
                              datetime.now().isoformat(timespec="seconds")))
            res = workflow.record_answers(conn, llm(), cid, sheet_bytes, reply_text, actor=ctx.actor)
    except Exception as exc:
        return flash(f"/client/{cid}?tab=suspense", f"Could not read the answers: {exc}")
    msg = f"{len(res.items)} answer(s) matched to ledgers. A partner checks them and clicks Clear."
    if res.unanswered_refs:
        msg += f" Still unanswered: {', '.join(map(str, res.unanswered_refs))}."
    return flash(f"/client/{cid}?tab=suspense", msg)


@app.post("/client/{cid}/clear")
async def clear(request: Request, cid: int, ctx: Ctx = Depends(require("post"))):
    check_client(ctx, cid)
    form = await request.form()
    selected = [int(x) for x in form.getlist("sel")]
    remember = {int(x) for x in form.getlist("remember")}
    with session() as conn:
        for key, value in form.items():
            if key.startswith("resolved_") and value:
                own_txn(conn, cid, int(key[9:]))
                try:
                    workflow.set_resolved_ledger(conn, int(key[9:]), str(value), actor=ctx.actor)
                except ValueError as exc:
                    return flash(f"/client/{cid}?tab=suspense", str(exc))
        try:
            result = workflow.clear_suspense(conn, tally(), cid, selected, ctx.user, remember)
        except TallyError as exc:
            return flash(f"/client/{cid}?tab=suspense", str(exc))
    msg = f"{result.created} suspense item(s) cleared by journal in Tally."
    if result.errors:
        msg += " Problems: " + " | ".join(result.messages[:5])
    return flash(f"/client/{cid}?tab=cleared", msg)


# ---------------------------------------------------------------- stage 1-2: documents and the balance gate
@app.post("/client/{cid}/documents/{did}/password")
def document_password(cid: int, did: int, password: str = Form(...), remember: str = Form(""),
                      ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND client_id = ?", (did, cid)).fetchone()
        if doc is None or doc["status"] != "needs_password":
            raise HTTPException(404)
        try:
            sid, data = workflow.parse_document(conn, vault(), _llm_or_none(), did, extra_password=password,
                                                actor=ctx.actor, remember_password=remember == "1")
        except workflow.NeedsPassword:
            return flash(f"/client/{cid}", "That password did not open the PDF.")
        except workflow.DocumentFailed as exc:
            return flash(f"/client/{cid}", f"Opened, but could not read it: {exc}")
        if data.passed:
            workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    return flash(f"/client/{cid}", _statement_msg(data))


def _statement_msg(data) -> str:
    if data.passed:
        return f"{len(data.txns)} lines read. Balance check passed to the paisa."
    return (f"{len(data.txns)} lines read, but the balance check FAILED ({len(data.issues)} problem(s)). "
            "The statement is on hold: see 'Statements on hold' below.")


@app.get("/client/{cid}/documents/{did}/map", response_class=HTMLResponse)
def map_columns_form(request: Request, cid: int, did: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND client_id = ?", (did, cid)).fetchone()
        client = workflow.get_client(conn, cid)
    if doc is None or not doc["original_name"].lower().endswith((".xlsx", ".xls", ".xlsm", ".csv")):
        raise HTTPException(404)
    from ..parsers.statements import preview_rows
    rows = preview_rows(vault().read(doc["stored_name"]), doc["original_name"])
    width = max((len(r) for r in rows), default=0)
    return page(request, "map_columns.html", ctx, client=client, doc=doc, rows=rows, width=width)


@app.post("/client/{cid}/documents/{did}/map")
async def map_columns(request: Request, cid: int, did: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    form = await request.form()
    cmap = {"header_row": int(form.get("header_row", 0))}
    for key in ("date", "narration", "debit", "credit", "amount", "drcr", "balance", "reference", "value_date"):
        v = form.get(key, "")
        if v != "":
            cmap[key] = int(v)
    with session() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND client_id = ?", (did, cid)).fetchone()
        if doc is None:
            raise HTTPException(404)
        try:
            from ..parsers.statements import preview_rows
            grid = preview_rows(vault().read(doc["stored_name"]), doc["original_name"], n=cmap["header_row"] + 1)
            header = grid[cmap["header_row"]] if len(grid) > cmap["header_row"] else None
            workflow.save_column_map(conn, cid, doc["bank_ledger"], cmap, ctx.actor, header,
                                     str(form.get("format_name", "")).strip()[:80])
        except Exception as exc:
            return flash(f"/client/{cid}/documents/{did}/map", f"Map not valid: {exc}")
        try:
            sid, data = workflow.parse_document(conn, vault(), _llm_or_none(), did, actor=ctx.actor)
        except (workflow.DocumentFailed, workflow.NeedsPassword) as exc:
            return flash(f"/client/{cid}", f"Still could not read it: {exc}")
        if data.passed:
            workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    return flash(f"/client/{cid}", "Column map saved for this bank account. " + _statement_msg(data))


@app.get("/client/{cid}/statements/{sid}", response_class=HTMLResponse)
def statement_page(request: Request, cid: int, sid: int, ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        st = conn.execute("SELECT s.*, d.original_name FROM statements s LEFT JOIN documents d ON d.id = s.document_id "
                          "WHERE s.id = ? AND s.client_id = ?", (sid, cid)).fetchone()
        if st is None:
            raise HTTPException(404)
        issues = conn.execute("SELECT * FROM statement_issues WHERE statement_id = ? AND resolved_at IS NULL "
                              "ORDER BY id", (sid,)).fetchall()
        rows = conn.execute("SELECT * FROM transactions WHERE statement_id = ? ORDER BY id", (sid,)).fetchall()
        client = workflow.get_client(conn, cid)
    bad = {(i["source_page"], i["source_row"]) for i in issues}
    return page(request, "statement.html", ctx, client=client, st=st, issues=issues, rows=rows, bad=bad)


@app.post("/client/{cid}/statements/{sid}/fix")
def statement_fix(cid: int, sid: int, txn_id: int = Form(...), debit: float = Form(0), credit: float = Form(0),
                  balance: float = Form(...), reason: str = Form(...), ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        own_txn(conn, cid, txn_id, sid)
        try:
            workflow.fix_row(conn, txn_id, debit, credit, balance, ctx.actor, reason)
        except ValueError as exc:
            return flash(f"/client/{cid}/statements/{sid}", str(exc))
    return flash(f"/client/{cid}/statements/{sid}", "Line corrected. Click 'Check again'.")


@app.post("/client/{cid}/statements/{sid}/opening")
def statement_opening(cid: int, sid: int, opening: float = Form(...), reason: str = Form(...),
                      ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        own_statement(conn, cid, sid)
        try:
            issues = workflow.set_opening(conn, sid, opening, ctx.actor, reason)
        except ValueError as exc:
            return flash(f"/client/{cid}/statements/{sid}", str(exc))
    if issues:
        return flash(f"/client/{cid}/statements/{sid}", f"Opening saved. Still {len(issues)} problem(s).")
    with session() as conn:
        workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    return flash(f"/client/{cid}", "Opening balance confirmed and the balance check passed.")


@app.post("/client/{cid}/statements/{sid}/recheck")
def statement_recheck(cid: int, sid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        own_statement(conn, cid, sid)
        try:
            issues = workflow.recheck_statement(conn, sid, ctx.actor)
        except ValueError as exc:
            return flash(f"/client/{cid}/statements/{sid}", str(exc))
    if not issues:
        # Audit fix S4: the check is committed first; the AI then works on a fresh connection, so other
        # staff are not locked out of the database while it runs (as for uploads, C6).
        with session() as conn:
            workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    if issues:
        return flash(f"/client/{cid}/statements/{sid}", f"Still {len(issues)} problem(s).")
    return flash(f"/client/{cid}", "Balance check passed. The lines are now in 'Needs review'.")


@app.post("/client/{cid}/statements/{sid}/accept")
def statement_accept(cid: int, sid: int, reason: str = Form(...), ctx: Ctx = Depends(require("approve"))):
    check_client(ctx, cid)
    with session() as conn:
        own_statement(conn, cid, sid)
        try:
            outcome = workflow.accept_statement(conn, sid, ctx.user, reason)
        except ValueError as exc:
            return flash(f"/client/{cid}/statements/{sid}", str(exc))
        if outcome == "waiting_second":
            return flash(f"/client/{cid}/statements/{sid}", "Your acceptance is recorded. The balance check does not "
                         "pass, so a second partner or manager must also accept before the lines are released.")
    with session() as conn:                     # S4: AI on a fresh connection, after the release is committed
        workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    return flash(f"/client/{cid}", "Statement accepted with your reason (recorded in the activity log).")


@app.post("/client/{cid}/settings")
def client_settings(cid: int, source_folder: str = Form(""), receipts_ledger: str = Form(""),
                    receipts_max: str = Form(""), payments_ledger: str = Form(""), payments_max: str = Form(""),
                    ctx: Ctx = Depends(require("admin"))):
    check_client(ctx, cid)
    folder = source_folder.strip()
    with session() as conn:
        old_policy = conn.execute("SELECT receipts_ledger, receipts_max, payments_ledger, payments_max FROM clients "
                                  "WHERE id = ?", (cid,)).fetchone()
        names = {l.name for l in workflow.cached_ledgers(conn, cid)}
        new_policy = {}
        for kind, led, lim in (("receipts", receipts_ledger, receipts_max), ("payments", payments_ledger, payments_max)):
            led = led.strip()
            try:
                limit = float(lim.replace(",", "")) if lim.strip() else 0.0
            except ValueError:
                return flash(f"/client/{cid}", f"The {kind} limit must be a number.")
            if led and led not in names:
                return flash(f"/client/{cid}", f"'{led}' is not a ledger in Tally for this client.")
            new_policy[f"{kind}_ledger"], new_policy[f"{kind}_max"] = led or None, limit or None
        if dict(old_policy) != new_policy:
            conn.execute("UPDATE clients SET receipts_ledger = ?, receipts_max = ?, payments_ledger = ?, "
                         "payments_max = ? WHERE id = ?", (*new_policy.values(), cid))
            audit.log(conn, ctx.actor, "CLIENT_EDIT", entity_type="client", entity_id=cid,
                      old=dict(old_policy), new=new_policy, reason="small receipts / payments policy")
        old = conn.execute("SELECT source_folder FROM clients WHERE id = ?", (cid,)).fetchone()[0]
        conn.execute("UPDATE clients SET source_folder = ? WHERE id = ?", (folder or None, cid))
        audit.log(conn, ctx.actor, "CLIENT_EDIT", entity_type="client", entity_id=cid,
                  old={"source_folder": old}, new={"source_folder": folder})
    return flash(f"/client/{cid}", "Saved." + ("" if not folder or Path(folder).is_dir()
                                                 else " Note: that folder is not visible on the server PC."))


def health_status() -> dict:
    out = {}
    try:
        out["tally"] = "ok: " + ", ".join(tally().companies())
    except TallyError as exc:
        out["tally"] = str(exc)
    try:
        import httpx
        r = httpx.get(settings.ollama_url.rstrip("/") + "/api/tags", timeout=5, trust_env=False)
        names = [m["name"] for m in r.json().get("models", [])]
        out["local_ai"] = "ok" if any(settings.ollama_model in n for n in names) else f"model {settings.ollama_model} missing"
    except Exception as exc:
        out["local_ai"] = f"not running ({exc.__class__.__name__})"
    with session() as conn:
        out["activity_log"] = audit.verify(conn, audit.anchor_file())[1]
    newest = max((f for d in settings.backup_targets if d.exists() for f in d.glob("caoffice-*.caobk")),
                 key=lambda f: f.stat().st_mtime, default=None)
    out["last_backup"] = newest.name if newest else "none"
    out["ok"] = out["tally"].startswith("ok") and out["local_ai"] == "ok" and "intact" in out["activity_log"]
    return out


def start_background() -> tuple:
    """Folder watcher + scheduler. Started by main(), not on import (tests stay quiet)."""
    from apscheduler.schedulers.background import BackgroundScheduler

    from ..core.inbox import Ingestor, start_watcher

    ingestor = Ingestor(vault(), get_llm)
    threading.Thread(target=ingestor.scan_inbox, daemon=True).start()     # files dropped while we were off
    observer = start_watcher(ingestor)
    scheduler = BackgroundScheduler(timezone="Asia/Kolkata")
    scheduler.add_job(ingestor.scan_sources, "interval", minutes=settings.source_scan_minutes, id="dropbox_scan",
                      next_run_time=datetime.now(), max_instances=1, coalesce=True)
    from ..core import jobs
    jobs.schedule(scheduler)
    scheduler.start()
    return observer, scheduler


def main() -> None:
    import uvicorn

    vault()
    with session() as conn:
        for (code,) in conn.execute("SELECT code FROM clients WHERE active = 1"):
            from ..core.inbox import ensure_client_folders
            ensure_client_folders(code)
    start_background()
    tls = {}
    if settings.https:
        from ..security.tls import ensure_certificate
        cert_file, key_file = ensure_certificate()
        tls = {"ssl_certfile": str(cert_file), "ssl_keyfile": str(key_file)}
    uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=False, server_header=False, **tls)


if __name__ == "__main__":
    main()
