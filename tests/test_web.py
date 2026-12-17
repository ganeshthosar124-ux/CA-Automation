"""The office screen: setup, login, CSRF, roles, network restriction."""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from caoffice.core import db
from caoffice.security import auth as security
from caoffice.ui.web import app


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


@pytest.fixture(scope="module")
def web(vault):
    return TestClient(app)


def login(client: TestClient, user: str, pw: str):
    return client.post("/login", data={"username": user, "password": pw}, follow_redirects=True)


def test_first_setup_and_roles(web):
    r = web.get("/", follow_redirects=True)
    assert "First-time setup" in r.text
    r = web.post("/setup", data={"username": "ganesh", "full_name": "Ganesh", "password": "Partner2026!x",
                                 "password2": "Partner2026!x"}, follow_redirects=True)
    assert "Log in" in r.text
    # Setup cannot be repeated
    assert web.get("/setup", follow_redirects=False).status_code == 303

    r = login(web, "ganesh", "Partner2026!x")
    assert "Clients" in r.text and "Users, log" in r.text
    token = csrf_of(r.text)

    # A form without the CSRF token is refused
    assert web.post("/clients", data={"name": "X", "tally_company": "X"}).status_code == 403
    r = web.post("/clients", data={"name": "Demo Traders", "tally_company": "Demo Traders", "csrf": token,
                                   "pdf_passwords": "SECRET99"}, follow_redirects=True)
    assert "Client added" in r.text

    r = web.post("/admin/users", data={"username": "ravi", "full_name": "Ravi", "role": "staff",
                                       "password": "Temp2026!xx", "csrf": token}, follow_redirects=True)
    assert "ravi" in r.text

    # Staff: must change password first, then cannot reach admin or approve
    staff = TestClient(app)
    r = login(staff, "ravi", "Temp2026!xx")
    assert "set your own password" in r.text
    r = staff.post("/password", data={"current": "Temp2026!xx", "new": "Ravi2026!new", "new2": "Ravi2026!new",
                                      "csrf": csrf_of(r.text)}, follow_redirects=True)
    r = login(staff, "ravi", "Ravi2026!new")
    assert "Clients" in r.text and "Users, log" not in r.text
    assert staff.get("/admin").status_code == 403
    # Client-level access: not assigned yet -> refused; partner assigns -> allowed
    assert staff.get("/client/1").status_code == 403
    with db.session() as conn:
        rid = conn.execute("SELECT id FROM users WHERE username = 'ravi'").fetchone()[0]
    web.post(f"/admin/users/{rid}/clients", data={"client": "1", "csrf": token})
    assert staff.get("/client/1").status_code == 200
    st = csrf_of(r.text)
    assert staff.post("/client/1/post", data={"csrf": st}).status_code == 403

    # Partner sees the activity log, unbroken
    r = web.get("/admin")
    assert "Audit log intact" in r.text and "create_user" in r.text and "SECRET99" not in r.text


def test_not_logged_in_redirects(web):
    fresh = TestClient(app)
    r = fresh.get("/client/1", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_security_headers(web):
    r = web.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store"


def test_outside_network_blocked():
    outsider = TestClient(app, client=("203.0.113.9", 5000))
    assert outsider.get("/login").status_code == 403


def test_halted_statement_screens(web):
    r = login(web, "ganesh", "Partner2026!x")
    token = csrf_of(r.text)
    with db.session() as conn:
        conn.execute("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (1, 'HDFC Bank', 'Bank Accounts')")
    bad = b"Date,Narration,Debit,Credit,Balance\n01/09/2026,A,100,,900\n02/09/2026,B,,50,951\n"
    r = web.post("/client/1/statement", data={"bank_ledger": "HDFC Bank", "csrf": token},
                 files={"file": ("hdfc.csv", bad, "text/csv")}, follow_redirects=True)
    assert "FAILED" in r.text and "ON HOLD" in r.text
    with db.session() as conn:
        sid = conn.execute("SELECT id FROM statements WHERE gate = 'halted' ORDER BY id DESC").fetchone()[0]
        tid = conn.execute("SELECT id FROM transactions WHERE statement_id = ? ORDER BY id DESC", (sid,)).fetchone()[0]
    r = web.get(f"/client/1/statements/{sid}")
    assert "Balance should be 950.00" in r.text
    web.post(f"/client/1/statements/{sid}/fix", data={"txn_id": tid, "debit": 0, "credit": 50, "balance": 950,
                                                      "reason": "checked PDF", "csrf": token})
    r = web.post(f"/client/1/statements/{sid}/recheck", data={"csrf": token}, follow_redirects=True)
    assert "Still 1 problem" in r.text and "not proven" in r.text      # rows fixed; opening still unproven
    r = web.post(f"/client/1/statements/{sid}/opening", data={"opening": "1000", "reason": "printed on page 1",
                                                              "csrf": token}, follow_redirects=True)
    assert "Opening balance confirmed" in r.text


def test_red_flags_tab_and_close(web):
    r = login(web, "ganesh", "Partner2026!x")
    token = csrf_of(r.text)
    csv = b"Opening Balance,100000.00\nDate,Narration,Debit,Credit,Balance\n05/10/2026,CASH WDL,15000,,85000\n"
    web.post("/client/1/statement", data={"bank_ledger": "ICICI Bank", "csrf": token},
             files={"file": ("cash.csv", csv, "text/csv")}, follow_redirects=True)
    r = web.get("/client/1?tab=flags")
    assert "s.40A(3)" in r.text
    with db.session() as conn:
        fid = conn.execute("SELECT id FROM audit_flags WHERE code = 'FLAG_CASH_40A3' AND status = 'open'").fetchone()[0]
    r = web.post(f"/client/1/flags/{fid}", data={"status": "dismissed", "reason": "", "csrf": token}, follow_redirects=True)
    assert "reason" in r.text.lower()
    r = web.post(f"/client/1/flags/{fid}", data={"status": "dismissed", "reason": "paid to 3 staff", "csrf": token},
                 follow_redirects=True)
    assert "Red flag closed" in r.text
    with db.session() as conn:
        assert conn.execute("SELECT status FROM audit_flags WHERE id = ?", (fid,)).fetchone()[0] == "dismissed"


def test_check_again_runs_the_ai_after_the_database_is_free(web, monkeypatch):
    """Audit fix S4: 'Check again' commits first; the AI step then runs without holding the write lock."""
    from caoffice.ui import web as webmod
    r = login(web, "ganesh", "Partner2026!x")
    token = csrf_of(r.text)
    with db.session() as conn:
        conn.execute("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (1, 'SBI Current', 'Bank Accounts')")
    bad = b"Opening Balance,1000.00\nDate,Narration,Debit,Credit,Balance\n01/09/2026,A,100,,900\n02/09/2026,B,,50,951\n"
    web.post("/client/1/statement", data={"bank_ledger": "SBI Current", "csrf": token},
             files={"file": ("sbi.csv", bad, "text/csv")}, follow_redirects=True)
    with db.session() as conn:
        sid = conn.execute("SELECT id FROM statements WHERE gate = 'halted' AND bank_ledger = 'SBI Current' "
                           "ORDER BY id DESC").fetchone()[0]
        tid = conn.execute("SELECT id FROM transactions WHERE statement_id = ? ORDER BY id DESC", (sid,)).fetchone()[0]
    web.post(f"/client/1/statements/{sid}/fix", data={"txn_id": tid, "debit": 0, "credit": 50, "balance": 950,
                                                      "reason": "checked PDF", "csrf": token})
    seen = {}
    real = webmod.workflow.classify_statement

    def spy(conn, llm, statement_id, actor="agent"):
        other = db.connect()
        other.execute("PRAGMA busy_timeout = 0")
        try:
            other.execute("BEGIN IMMEDIATE")          # another member of staff saving something
            other.rollback()
            seen["free"] = True
        except Exception:
            seen["free"] = False
        finally:
            other.close()
        return real(conn, llm, statement_id, actor)

    monkeypatch.setattr(webmod.workflow, "classify_statement", spy)
    r = web.post(f"/client/1/statements/{sid}/recheck", data={"csrf": token}, follow_redirects=True)
    assert "Balance check passed" in r.text
    assert seen == {"free": True}
