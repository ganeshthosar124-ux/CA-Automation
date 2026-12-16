"""GST screens: upload the files, see the reconciliation, download the Excel."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response

from caoffice.core.db import session
from caoffice.plugins.bookkeeping import workflow
from caoffice.plugins.gst import recon, service
from caoffice.plugins.gst.readers import GstFileError
from caoffice.security import audit_log as audit

from .web import Ctx, attachment, check_client, flash, page, require, too_big

router = APIRouter()
SHOW = 300      # rows per list on screen; the Excel has all of them


def _client(conn, cid: int):
    try:
        return workflow.get_client(conn, cid)
    except KeyError:
        raise HTTPException(404)


async def _files(form, name: str) -> list[tuple[str, bytes]]:
    out = []
    for f in form.getlist(name):
        if isinstance(f, str) or not f.filename:
            continue
        raw = await f.read()
        if too_big(raw):
            raise GstFileError(f"{f.filename} is too large.")
        out.append((f.filename, raw))
    return out


@router.get("/client/{cid}/gst", response_class=HTMLResponse)
def gst_home(request: Request, cid: int, ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        service.ensure_schema(conn)
        client = _client(conn, cid)
        saved = conn.execute("SELECT id, kind, period, created_by, created_at FROM gst_recons WHERE client_id = ? "
                             "ORDER BY id DESC LIMIT 50", (cid,)).fetchall()
    return page(request, "gst.html", ctx, client=client, saved=saved)


def _run(cid: int, kind: str, portal, three, books, actor: str) -> int:
    with session() as conn:
        service.ensure_schema(conn)
        client = _client(conn, cid)
        if kind == "2b":
            return service.run_2b(conn, client, portal, books, actor)
        return service.run_outward(conn, client, portal, three, books, actor)


@router.post("/client/{cid}/gst/{kind}")
async def gst_run(request: Request, cid: int, kind: str, ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    if kind not in ("2b", "outward"):
        raise HTTPException(404)
    form = await request.form()
    try:
        portal = await _files(form, "portal")
        three = await _files(form, "gstr3b")
        books = await _files(form, "books")
        if not portal:
            raise GstFileError("Please choose the file downloaded from the GST portal.")
        if kind == "2b" and not books:
            raise GstFileError("Please choose the purchase register.")
        rid = await run_in_threadpool(_run, cid, kind, portal, three, books, ctx.actor)
    except GstFileError as exc:
        return flash(f"/client/{cid}/gst", str(exc))
    return flash(f"/client/{cid}/gst/{rid}", "Reconciliation ready.")


def _load(conn, cid: int, rid: int):
    service.ensure_schema(conn)
    rec = service.get(conn, cid, rid)
    if rec is None:
        raise HTTPException(404)
    return _client(conn, cid), rec


@router.get("/client/{cid}/gst/{rid}", response_class=HTMLResponse)
def gst_result(request: Request, cid: int, rid: int, show: str = "differs", ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        client, rec = _load(conn, cid, rid)
    rows = [r for r in rec["result"]["rows"] if r["status"] == show]
    return page(request, "gst_result.html", ctx, client=client, rec=rec, res=rec["result"], show=show,
                rows=rows[:SHOW], labels=service.LABELS, statuses=recon.STATUSES, buckets=recon.BUCKETS, limit=SHOW)


@router.get("/client/{cid}/gst/{rid}/excel")
def gst_excel(cid: int, rid: int, ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        client, rec = _load(conn, cid, rid)
        audit.log(conn, ctx.actor, "EXPORT", {"gst_recon": rid, "client_id": cid}, ctx.ip)
    name = f'{client["name"]} - GST reconciliation {rec["period"]}.xlsx'
    return Response(service.excel(rec, client["name"]),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": attachment(name)})
