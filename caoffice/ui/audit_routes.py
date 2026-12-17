"""Audit report screens: choose the period, read Tally (read only), see the reports, download the Excel."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from caoffice.core.db import session
from caoffice.plugins.audit import service
from caoffice.security import audit_log as audit
from caoffice.tally_connector.client import TallyError

from . import web
from .gst_routes import SHOW, _client
from .web import Ctx, attachment, check_client, flash, page, require

router = APIRouter()


@router.get("/client/{cid}/audit", response_class=HTMLResponse)
def audit_home(request: Request, cid: int, ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        service.ensure_schema(conn)
        client = _client(conn, cid)
        saved = conn.execute("SELECT id, from_date, to_date, created_by, created_at FROM audit_runs "
                             "WHERE client_id = ? ORDER BY id DESC LIMIT 50", (cid,)).fetchall()
    today = date.today()
    start = date(today.year - (today.month < 4), 4, 1)
    return page(request, "audit.html", ctx, client=client, saved=saved, start=start, end=today)


@router.post("/client/{cid}/audit")
def audit_run(cid: int, from_date: date = Form(...), to_date: date = Form(...),
              ctx: Ctx = Depends(require("prepare"))):
    check_client(ctx, cid)
    with session() as conn:
        service.ensure_schema(conn)
        client = _client(conn, cid)
    try:
        result = service.make(client, web.tally(), from_date, to_date)
    except TallyError as exc:
        return flash(f"/client/{cid}/audit", str(exc))
    with session() as conn:
        rid = service.save(conn, cid, from_date, to_date, result, ctx.actor)
    return flash(f"/client/{cid}/audit/{rid}", "Audit reports ready.")


def _load(conn, cid: int, rid: int):
    service.ensure_schema(conn)
    run = service.get(conn, cid, rid)
    if run is None:
        raise HTTPException(404)
    return _client(conn, cid), run


@router.get("/client/{cid}/audit/{rid}", response_class=HTMLResponse)
def audit_result(request: Request, cid: int, rid: int, show: str = "", ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        client, run = _load(conn, cid, rid)
    current = next((r for r in run["result"]["reports"] if r["key"] == show), None)
    return page(request, "audit_result.html", ctx, client=client, run=run, res=run["result"], current=current, limit=SHOW)


@router.get("/client/{cid}/audit/{rid}/excel")
def audit_excel(cid: int, rid: int, ctx: Ctx = Depends(require("view"))):
    check_client(ctx, cid)
    with session() as conn:
        client, run = _load(conn, cid, rid)
        audit.log(conn, ctx.actor, "EXPORT", {"audit_run": rid, "client_id": cid}, ctx.ip)
    return Response(service.excel(run, client["name"]),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": attachment(f'{client["name"]} - audit reports {run["to_date"]}.xlsx')})
