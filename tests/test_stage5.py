"""Milestone 5: pre-flight, duplicate-proof posting, MASTERID, read-back, tie-out, partner-only new ledgers."""
from __future__ import annotations

import threading
import uuid
from datetime import date
from http.server import HTTPServer

import pytest

from caoffice.core import db
from caoffice.plugins.bookkeeping import workflow
from caoffice.security.auth import User
from caoffice.tally_connector import preflight
from caoffice.tally_connector.client import LedgerLine, TallyClient, Voucher

from tests.test_books import FakeTally, FakeLLM, hdfc_like_excel

PARTNER = User(1, "ganesh", "Ganesh", "partner", False)
MANAGER = User(4, "meera", "Meera", "manager", False)


@pytest.fixture()
def tally():
    FakeTally.reset()
    server = HTTPServer(("127.0.0.1", 0), FakeTally)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield TallyClient(f"http://127.0.0.1:{server.server_port}")
    server.shutdown()


def setup_client(tmp_path, vault, tally, company="Demo Pvt Ltd"):
    conn = db.connect(tmp_path / "t.db")
    cid = workflow.add_client(conn, vault, f"Demo{uuid.uuid4().hex[:6]}", company)
    workflow.sync_ledgers(conn, tally, cid)
    workflow.learn_history(conn, tally, cid, "HDFC Bank")
    raw = hdfc_like_excel(tmp_path / "s.xlsx").read_bytes()
    sid, _ = workflow.import_statement(conn, vault, FakeLLM(), cid, "HDFC Bank", "s.xlsx", raw)
    workflow.classify_statement(conn, FakeLLM(), sid)
    ids = [r[0] for r in conn.execute("SELECT id FROM transactions WHERE client_id = ?", (cid,))]
    workflow.approve(conn, ids, PARTNER)
    return conn, cid, sid


def test_preflight_catches_problems(tally):
    v = Voucher("Payment", date(2025, 3, 1), "x", [LedgerLine("Nowhere Ledger", -10), LedgerLine("HDFC Bank", 10)])
    pf = preflight.check(tally, "Other Co", [v])
    assert not pf.ok and "not open" in pf.problems[0]
    pf = preflight.check(tally, "Demo Pvt Ltd", [v], {"HDFC Bank", "Rent"})
    text = " ".join(pf.problems)
    assert "before the company's books begin" in text
    assert "'Nowhere Ledger' is not in Tally" in text
    assert "'Rent' is under 'Indirect Expenses', not a bank group" in text
    ok = Voucher("Payment", date(2026, 9, 1), "x", [LedgerLine("Rent", -10), LedgerLine("HDFC Bank", 10)])
    assert preflight.check(tally, "Demo Pvt Ltd", [ok], {"HDFC Bank"}).ok


def test_preflight_blocks_whole_batch(tmp_path, vault, tally):
    conn, cid, _ = setup_client(tmp_path, vault, tally)
    del FakeTally.ledgers["Mehta Enterprises"]           # someone deleted it in Tally after the sync
    res = workflow.post_approved(conn, tally, cid, PARTNER)
    assert res.created == 0 and "Mehta Enterprises" in res.messages[0]
    assert not FakeTally.vouchers                           # nothing half-posted
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE status = 'approved'").fetchone()[0] == 5


def test_posting_stores_masterid_and_never_duplicates(tmp_path, vault, tally):
    conn, cid, sid = setup_client(tmp_path, vault, tally)
    res = workflow.post_approved(conn, tally, cid, PARTNER)
    assert res.created == 5 and res.errors == 0, res.messages
    rows = conn.execute("SELECT tally_master_id, tally_voucher_no, narration FROM transactions").fetchall()
    assert all(r["tally_master_id"] and r["tally_voucher_no"] for r in rows)
    assert len({r["tally_master_id"] for r in rows}) == 5
    assert all("[CAO:" in v["narration"] for v in FakeTally.vouchers.values())

    # Simulate a crash after Tally accepted the vouchers but before our database saved it.
    conn.execute("UPDATE transactions SET status = 'approved', tally_master_id = NULL")
    res = workflow.post_approved(conn, tally, cid, PARTNER)
    assert res.created == 0 and res.altered == 5
    assert len(FakeTally.vouchers) == 5                     # still five vouchers in Tally
    assert conn.execute("SELECT COUNT(*) FROM transactions WHERE status = 'posted' AND tally_master_id != ''").fetchone()[0] == 5


def test_remote_id_resend_alters_not_duplicates(tally):
    v = Voucher("Payment", date(2026, 9, 1), "x", [LedgerLine("Rent", -10), LedgerLine("HDFC Bank", 10)],
                remote_id="caoffice:Demo:abc")
    a = tally.import_vouchers("Demo Pvt Ltd", [v])
    b = tally.import_vouchers("Demo Pvt Ltd", [v])
    assert a.created == 1 and b.altered == 1 and a.last_vch_id == b.last_vch_id


def test_tie_out(tmp_path, vault, tally):
    conn, cid, sid = setup_client(tmp_path, vault, tally)
    workflow.post_approved(conn, tally, cid, PARTNER)
    st = conn.execute("SELECT * FROM statements WHERE id = ?", (sid,)).fetchone()
    # Opening 1,00,000 in the fake Tally = the statement's opening, so Tally's closing must match exactly.
    assert st["tieout_diff"] == 0.0 and st["tally_closing"] == st["closing_balance"]
    # An extra payment entered directly in Tally shows up as a difference.
    tally.import_vouchers("Demo Pvt Ltd", [Voucher("Payment", date(2026, 9, 2), "manual",
                                                   [LedgerLine("Rent", -500), LedgerLine("HDFC Bank", 500)])])
    t = workflow.tie_out(conn, tally, sid)
    assert t["diff"] == -500.0


def test_new_ledger_only_by_partner(tmp_path, vault, tally):
    conn, cid, sid = setup_client(tmp_path, vault, tally)
    workflow.post_approved(conn, tally, cid, PARTNER)
    tid = conn.execute("SELECT id FROM transactions WHERE in_suspense = 1 ORDER BY id").fetchone()[0]
    conn.execute("UPDATE transactions SET status = 'answered', client_answer = 'stationery', "
                 "resolved_ledger = 'NEW: Printing & Stationery [Indirect Expenses]' WHERE id = ?", (tid,))
    res = workflow.clear_suspense(conn, tally, cid, [tid], MANAGER)
    assert res.created == 0 and any("partner" in m for m in res.messages)
    assert "Printing & Stationery" not in FakeTally.ledgers
    res = workflow.clear_suspense(conn, tally, cid, [tid], PARTNER)
    assert res.created == 1, res.messages
    assert FakeTally.ledgers["Printing & Stationery"] == "Indirect Expenses"
    row = conn.execute("SELECT status, clear_master_id FROM transactions WHERE id = ?", (tid,)).fetchone()
    assert row["status"] == "cleared" and row["clear_master_id"]
    # A wrong group is refused.
    tid2 = conn.execute("SELECT id FROM transactions WHERE in_suspense = 1 AND status != 'cleared'").fetchone()[0]
    conn.execute("UPDATE transactions SET status = 'answered', resolved_ledger = 'NEW: Xyz [No Such Group]' WHERE id = ?", (tid2,))
    res = workflow.clear_suspense(conn, tally, cid, [tid2], PARTNER)
    assert res.created == 0 and any("No Such Group" in m for m in res.messages)
