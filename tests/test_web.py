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


def test_inbox_api(web, tmp_path):
    from caoffice.core.config import settings
    from caoffice.ui.web import api_key
    from tests.test_books import hdfc_like_excel

    with db.session() as conn:
        cid = conn.execute("SELECT id FROM clients WHERE name = 'Demo Traders'").fetchone()[0]
        conn.executemany("INSERT OR IGNORE INTO ledgers (client_id, name, parent) VALUES (?, ?, ?)",
                         [(cid, "HDFC Bank", "Bank Accounts"), (cid, "Rent", "Indirect Expenses")])
    folder = settings.inbox_dir / "Demo Traders"
    folder.mkdir(parents=True, exist_ok=True)
    f = hdfc_like_excel(folder / "hdfc sept.xlsx")

    assert web.post("/api/inbox", json={"path": str(f)}).status_code == 401
    outsider = TestClient(app, client=("192.168.1.50", 5000))
    assert outsider.post("/api/inbox", json={"path": str(f)}, headers={"X-API-Key": api_key()}).status_code == 403
    assert web.post("/api/inbox", json={"path": "/etc/passwd"}, headers={"X-API-Key": api_key()}).status_code == 400

    r = web.post("/api/inbox", json={"path": str(f)}, headers={"X-API-Key": api_key()}).json()
    assert r["ok"] and r["lines"] == 5 and r["suspense"] == 5     # no AI, no history: all to Suspense
    assert not f.exists()                                         # plain copy removed

    stray = settings.inbox_dir / "Unknown Client" / "x.pdf"
    stray.parent.mkdir(parents=True, exist_ok=True)
    stray.write_bytes(b"%PDF")
    r = web.post("/api/inbox", json={"path": str(stray)}, headers={"X-API-Key": api_key()}).json()
    assert not r["ok"] and (settings.inbox_dir / "_needs_staff" / "Unknown Client" / "x.pdf").exists()

    s = web.get("/api/summary", headers={"X-API-Key": api_key()}).json()
    assert s["clients"][0]["to_review"] == 5
