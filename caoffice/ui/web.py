"""The office screen. Runs on the server PC; staff open http://<server-pc>:8000 in a browser.

Protection: login per person, roles, CSRF tokens on every form, office-network-only access,
strict browser security headers, no caching of client pages, everything written to the audit log.
"""
from __future__ import annotations

import ipaddress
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
from caoffice.plugins.bookkeeping.suspense import open_items, question_message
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
    length = request.headers.get("content-length")
    if length and int(length) > settings.max_upload_mb * 1024 * 1024:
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
            if form.get("csrf") != csrf:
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


def page(request: Request, name: str, ctx: Optional[Ctx], **data):
    return templates.TemplateResponse(request, name, {"me": ctx.user if ctx else None,
                                                      "csrf": ctx.csrf if ctx else "",
                                                      "msg": request.query_params.get("msg", ""), **data})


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
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=settings.session_minutes * 60)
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
        ok, chain = audit.verify(conn)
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
    try:
        written = backup.make_backup()
    except backup.BackupError as exc:
        return flash("/admin", str(exc))
    with session() as conn:
        audit.log(conn, ctx.actor, "backup", {"files": [str(p) for p in written]}, ctx.ip)
    return flash("/admin", f"Backup saved to {len(written)} place(s).")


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
    return page(request, "home.html", ctx, clients=clients, tally_status=tally_status)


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
    return flash(f"/client/{cid}", "Client added. Next: sync ledgers from Tally.")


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
        counts = {k: conn.execute(f"SELECT COUNT(*) FROM transactions t WHERE t.client_id = ? AND {w}",
                                  (cid,)).fetchone()[0] for k, w in STATUS_FOR_TAB.items()}
    banks = [l for l in ledgers if l.parent.lower() in BANK_GROUPS]
    return page(request, "client.html", ctx, client=client, ledgers=ledgers, banks=banks, rows=rows, tab=tab,
                counts=counts, statements=stmts, needs_person=workflow.needs_person,
                suspense_ledger=settings.suspense_ledger)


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
    name = Path(file.filename or "statement").name
    try:
        with session() as conn:
            sid, data = workflow.import_statement(conn, vault(), _llm_or_none(), cid, bank_ledger, name, raw,
                                                  actor=ctx.actor)
            counts = workflow.classify_statement(conn, _llm_or_none(), sid, actor=ctx.actor)
    except Exception as exc:  # shown to staff on screen
        return flash(f"/client/{cid}", f"Could not read statement: {exc}")
    return flash(f"/client/{cid}", f"{len(data.txns)} lines read. Balance check: {data.balance_check}. "
                 f"From past entries: {counts['rule']}, by AI: {counts['ai']}, to Suspense: {counts['suspense']}.")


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
        for (sid,) in conn.execute("SELECT DISTINCT statement_id FROM transactions WHERE client_id = ? "
                                   "AND status = 'needs_review' AND source = 'suspense'", (cid,)).fetchall():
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
            n = workflow.approve(conn, ids, ctx.user)
            return flash(f"/client/{cid}", f"{changed} changed, {n} approved.")
        if action == "approve_confident":
            ids = [r["id"] for r in conn.execute(
                "SELECT * FROM transactions WHERE client_id = ? AND status = 'needs_review'", (cid,))
                if not workflow.needs_person(r)]
            n = workflow.approve(conn, ids, ctx.user)
            return flash(f"/client/{cid}", f"{n} high-confidence lines approved. Check the rest one by one.")
    return flash(f"/client/{cid}", f"{changed} change(s) saved.")


@app.post("/client/{cid}/post")
def post(cid: int, ctx: Ctx = Depends(require("post"))):
    check_client(ctx, cid)
    try:
        with session() as conn:
            result = workflow.post_approved(conn, tally(), cid, ctx.user)
    except (TallyError, RuntimeError) as exc:
        return flash(f"/client/{cid}?tab=approved", str(exc))
    msg = f"{result.created} voucher(s) created in Tally."
    if result.errors:
        msg += f" {result.errors} failed: " + " | ".join(result.messages[:5])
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
        from ..ai_engine import classify
        vouchers = [classify.build_voucher(r, r["bank_ledger"], r["ledger"], r["voucher_type"]) for r in rows]
        audit.log(conn, ctx.actor, "export_tally_file", {"client_id": cid, "vouchers": len(vouchers)}, ctx.ip)
    xml = TallyClient.import_file_xml(client["tally_company"], vouchers)
    return Response(xml, media_type="application/xml",
                    headers={"Content-Disposition": f'attachment; filename="{client["name"]} - vouchers.xml"'})


@app.post("/client/{cid}/suspense-sheet")
def suspense_sheet(cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        sheet, _message, n = workflow.suspense_pack(conn, cid, actor=ctx.actor)
        client = workflow.get_client(conn, cid)
    if n == 0:
        return flash(f"/client/{cid}?tab=suspense", "Nothing in Suspense to ask about.")
    return Response(sheet, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{client["name"]} - entries to explain.xlsx"'})


@app.get("/client/{cid}/suspense-message", response_class=HTMLResponse)
def suspense_message(request: Request, cid: int, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        client = workflow.get_client(conn, cid)
        text = question_message(open_items(conn, cid), client["name"])
    return page(request, "message.html", ctx, client=client, text=text)


@app.post("/client/{cid}/answers")
async def answers(cid: int, reply_text: str = Form(""), sheet: Optional[UploadFile] = File(None),
                  ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    sheet_bytes = await sheet.read() if sheet and sheet.filename else None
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
    with session() as conn:
        for key, value in form.items():
            if key.startswith("resolved_") and value:
                try:
                    workflow.set_resolved_ledger(conn, int(key[9:]), str(value), actor=ctx.actor)
                except ValueError as exc:
                    return flash(f"/client/{cid}?tab=suspense", str(exc))
        try:
            result = workflow.clear_suspense(conn, tally(), cid, selected, ctx.user)
        except TallyError as exc:
            return flash(f"/client/{cid}?tab=suspense", str(exc))
    msg = f"{result.created} suspense item(s) cleared by journal in Tally."
    if result.errors:
        msg += " Problems: " + " | ".join(result.messages[:5])
    return flash(f"/client/{cid}?tab=cleared", msg)


# ---------------------------------------------------------------- local API for n8n (this PC only, with a key)
STATEMENT_TYPES = (".pdf", ".xlsx", ".xls", ".xlsm", ".csv", ".txt", ".jpg", ".jpeg", ".png", ".webp")


def api_key() -> str:
    path = settings.key_file.parent / "api.key"
    if not path.exists():
        import secrets as _s
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_s.token_urlsafe(32))
    return path.read_text().strip()


def require_api(request: Request) -> str:
    import hmac as _h
    if client_ip(request) not in ("127.0.0.1", "::1", "testclient"):
        raise HTTPException(403, "The automation API only answers this PC.")
    if not _h.compare_digest(request.headers.get("x-api-key", ""), api_key()):
        raise HTTPException(401, "Wrong API key.")
    return "n8n"


def _guess_bank(ledgers, filename: str) -> Optional[str]:
    banks = [l.name for l in ledgers if l.parent.lower() in BANK_GROUPS]
    if len(banks) == 1:
        return banks[0]
    name = filename.lower()
    hits = [b for b in banks if any(w in name for w in b.lower().split()
                                    if len(w) >= 3 and w not in ("bank", "a/c", "account", "current", "savings"))]
    return hits[0] if len(hits) == 1 else None


def _move(src: Path, folder: str) -> None:
    dest = settings.inbox_dir / folder / src.parent.name
    dest.mkdir(parents=True, exist_ok=True)
    src.replace(dest / src.name)


@app.post("/api/inbox")
async def api_inbox(request: Request, actor: str = Depends(require_api)):
    """n8n sends {"path": "<file inside Inbox\\Client name\\>"}. The file is encrypted into the tool,
    then the plain copy is deleted. Anything the tool cannot handle goes to Inbox\\_needs_staff."""
    body = await request.json()
    path = Path(str(body.get("path", ""))).resolve()
    inbox = settings.inbox_dir.resolve()
    if inbox not in path.parents or not path.is_file():
        raise HTTPException(400, "File is not inside the inbox folder.")
    if path.parent.parent != inbox or path.parent.name.startswith("_"):
        return {"ok": False, "skipped": True, "reason": "Files must be in Inbox\\<Client name>\\"}
    if path.suffix.lower() not in STATEMENT_TYPES:
        _move(path, "_needs_staff")
        return {"ok": False, "reason": f"{path.name}: not a statement file; moved to _needs_staff"}
    with session() as conn:
        client = conn.execute("SELECT * FROM clients WHERE (lower(name) = lower(?) OR upper(code) = upper(?)) AND active = 1",
                              (path.parent.name, path.parent.name)).fetchone()
        if client is None:
            _move(path, "_needs_staff")
            return {"ok": False, "reason": f"No client named '{path.parent.name}'. Folder name must match the client list."}
        bank = _guess_bank(workflow.cached_ledgers(conn, client["id"]), path.name)
        if bank is None:
            _move(path, "_needs_staff")
            return {"ok": False, "client": client["name"],
                    "reason": "Could not tell which bank this is. Put the bank name in the file name, or upload on screen."}
        raw = path.read_bytes()
        try:
            sid, data = workflow.import_statement(conn, vault(), _llm_or_none(), client["id"], bank, path.name, raw,
                                                  actor=actor)
            counts = workflow.classify_statement(conn, _llm_or_none(), sid, actor=actor)
        except Exception as exc:
            conn.rollback()
            _move(path, "_needs_staff")
            return {"ok": False, "client": client["name"], "reason": str(exc)}
    path.unlink()   # the encrypted copy is now inside the tool
    return {"ok": True, "client": client["name"], "bank_ledger": bank, "lines": len(data.txns),
            "balance_check": data.balance_check, **counts}


@app.get("/api/summary")
def api_summary(actor: str = Depends(require_api)):
    with session() as conn:
        rows = conn.execute(
            """SELECT c.name,
                 SUM(t.status = 'needs_review') AS to_review, SUM(t.status = 'approved') AS to_post,
                 SUM(t.in_suspense = 1 AND t.status IN ('posted','query_sent')) AS suspense_open,
                 SUM(t.status = 'answered') AS answers_to_check
               FROM clients c JOIN transactions t ON t.client_id = c.id GROUP BY c.id ORDER BY c.name""").fetchall()
    items = [dict(r) for r in rows if any(r[k] for k in ("to_review", "to_post", "suspense_open", "answers_to_check"))]
    return {"clients": items}


@app.post("/api/backup")
def api_backup(actor: str = Depends(require_api)):
    try:
        written = backup.make_backup()
    except backup.BackupError as exc:
        return {"ok": False, "reason": str(exc)}
    with session() as conn:
        audit.log(conn, actor, "backup", {"files": [str(p) for p in written]})
    return {"ok": True, "files": [str(p) for p in written]}


@app.get("/api/health")
def api_health(actor: str = Depends(require_api)):
    return health_status()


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
        out["activity_log"] = audit.verify(conn)[1]
    newest = max((f for d in settings.backup_targets if d.exists() for f in d.glob("caoffice-*.caobk")),
                 key=lambda f: f.stat().st_mtime, default=None)
    out["last_backup"] = newest.name if newest else "none"
    out["ok"] = out["tally"].startswith("ok") and out["local_ai"] == "ok" and "intact" in out["activity_log"]
    return out


def main() -> None:
    import uvicorn

    vault()
    settings.inbox_dir.mkdir(parents=True, exist_ok=True)
    api_key()
    uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=False, server_header=False)


if __name__ == "__main__":
    main()
