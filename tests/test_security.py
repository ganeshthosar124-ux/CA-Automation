"""Logins, audit log tampering, file encryption, backups and the offline guards."""
from __future__ import annotations


import pytest

from caoffice.security.vault import load_or_create_key
from caoffice.security import audit_log as audit
from caoffice.security import backup
from caoffice.core import db
from caoffice.security import auth as security
from caoffice.ai_engine.ollama import LocalLLM, NotOfflineError
from caoffice.tally_connector.client import TallyClient, TallyError
from caoffice.core.config import is_local_url, settings
from caoffice.security.auth import AuthError


@pytest.fixture
def conn(tmp_path, vault):
    return db.connect(tmp_path / "s.db")


def test_password_rules_and_login(conn):
    with pytest.raises(AuthError):
        security.create_user(conn, "ravi", "Ravi", "staff", "short")
    with pytest.raises(AuthError):
        security.create_user(conn, "ravi", "Ravi", "staff", "onlyletterslong")
    uid = security.create_user(conn, "Ravi", "Ravi", "staff", "Office2026!x")
    stored = conn.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()[0]
    assert "Office2026" not in stored and stored.startswith("$argon2id$")
    user = security.authenticate(conn, "RAVI", "Office2026!x")
    assert user.role == "staff" and user.must_change_password
    assert user.can("prepare") and not user.can("approve")


def test_lockout_after_five_wrong(conn):
    security.create_user(conn, "asha", "Asha", "staff", "Office2026!x")
    for _ in range(5):
        with pytest.raises(AuthError):
            security.authenticate(conn, "asha", "wrong-password1")
    with pytest.raises(AuthError, match="locked"):
        security.authenticate(conn, "asha", "Office2026!x")     # even the right password
    uid = conn.execute("SELECT id FROM users WHERE username='asha'").fetchone()[0]
    security.unlock(conn, uid, "ganesh")
    assert security.authenticate(conn, "asha", "Office2026!x").username == "asha"


def test_sessions(conn):
    security.create_user(conn, "ganesh", "Ganesh", "partner", "Partner2026!x", must_change=False)
    user = security.authenticate(conn, "ganesh", "Partner2026!x")
    token, csrf = security.start_session(conn, user)
    assert conn.execute("SELECT COUNT(*) FROM sessions WHERE token_hash = ?", (token,)).fetchone()[0] == 0
    found, found_csrf = security.session_user(conn, token)
    assert found.username == "ganesh" and found_csrf == csrf
    security.set_password(conn, user.id, "NewPartner2026!", "ganesh")   # signs out everywhere
    assert security.session_user(conn, token) is None


def _drop_guards(conn):
    """What an attacker with the database key would have to do first."""
    conn.execute("DROP TRIGGER audit_logs_no_update")
    conn.execute("DROP TRIGGER audit_logs_no_delete")


def test_audit_log_is_append_only(conn):
    audit.log(conn, "ravi", "LEDGER_EDIT", entity_type="transaction", entity_id=5, old="Rent", new="Salary",
              reason="client said salary")
    with pytest.raises(Exception, match="cannot be changed"):
        conn.execute("UPDATE audit_logs SET actor = 'x'")
    with pytest.raises(Exception, match="cannot be deleted"):
        conn.execute("DELETE FROM audit_logs")
    r = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    assert (r["old_value"], r["new_value"], r["reason"]) == ("Rent", "Salary", "client said salary")


def test_audit_tampering_detected(conn):
    for i in range(3):
        audit.log(conn, "ravi", "set_ledger", {"txn": i})
    assert audit.verify(conn)[0]
    _drop_guards(conn)
    conn.execute("UPDATE audit_logs SET actor = 'someone' WHERE id = 2")
    ok, text = audit.verify(conn)
    assert not ok and "entry 2" in text


def test_audit_cannot_be_rewritten_without_key(conn):
    import hashlib, json
    audit.log(conn, "ravi", "approve", "x")
    r = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    # An attacker recomputing a plain SHA-256 cannot forge the keyed hash.
    fake = hashlib.sha256(json.dumps([r["prev_hash"], r["at"], "boss", r["action"], r["detail"], ""]).encode()).hexdigest()
    _drop_guards(conn)
    conn.execute("UPDATE audit_logs SET actor='boss', hash=? WHERE id=?", (fake, r["id"]))
    assert not audit.verify(conn)[0]


def test_vault_roundtrip(vault):
    stored, digest = vault.store(b"%PDF-1.7 secret statement", "a.pdf")
    on_disk = (vault.files_dir / stored).read_bytes()
    assert b"secret" not in on_disk
    assert vault.read(stored) == b"%PDF-1.7 secret statement"
    assert vault.unseal(vault.seal("pass123")) == "pass123"


def test_offline_guards():
    assert is_local_url("http://localhost:11434") and is_local_url("http://192.168.1.20:9000")
    import socket
    real = socket.getaddrinfo
    def fake(host, *a, **k):
        if host == "tallyserver":
            return [(2, 1, 6, "", ("192.168.1.5", 0))]
        if host == "evil.lan":
            return [(2, 1, 6, "", ("93.184.216.34", 0))]
        return real(host, *a, **k)
    socket.getaddrinfo = fake
    try:
        assert is_local_url("http://TALLYSERVER:9000")
        assert not is_local_url("http://evil.lan:9000")          # a name that resolves to the internet
        assert not is_local_url("http://no-such-pc-xyz:9000")
    finally:
        socket.getaddrinfo = real
    assert not is_local_url("https://api.example.com") and not is_local_url("http://8.8.8.8")
    with pytest.raises(NotOfflineError):
        LocalLLM(url="https://some-cloud-ai.com")
    with pytest.raises(TallyError):
        TallyClient("http://tally.example.com:9000")


def test_backup_roundtrip(tmp_path, vault):
    # Live database with some data
    with db.session() as c:
        audit.log(c, "ganesh", "test", "backup me")
    vault.store(b"client file", "x.pdf")
    priv = tmp_path / "usb" / "backup_private.pem"
    backup.make_backup_keys(priv, "correct horse battery")
    blocker = tmp_path / "not-a-drive"
    blocker.write_text("a file, so no folder can be made under it")
    with pytest.raises(backup.BackupError, match="NOT to"):
        backup.make_backup([tmp_path / "b0", blocker / "x"], keep=2)
    out = backup.make_backup([tmp_path / "b1"], keep=2)
    assert out
    blob = out[0].read_bytes()
    assert b"backup me" not in blob and b"client file" not in blob
    assert "Backup OK" in backup.verify_backup(out[0], priv, "correct horse battery")
    with pytest.raises(backup.BackupError):
        backup.verify_backup(out[0], priv, "wrong passphrase!!")
    # Damage one byte -> detected
    bad = tmp_path / "bad.caobk"
    bad.write_bytes(blob[:-10] + bytes([blob[-10] ^ 1]) + blob[-9:])
    with pytest.raises(backup.BackupError):
        backup.verify_backup(bad, priv, "correct horse battery")
    # Truncated -> detected
    cut = tmp_path / "cut.caobk"
    cut.write_bytes(blob[: len(blob) // 2])
    with pytest.raises(backup.BackupError):
        backup.verify_backup(cut, priv, "correct horse battery")
    restored = backup.restore_backup(out[0], priv, "correct horse battery", tmp_path / "restore")
    raw = (restored / "data" / "caoffice.db").read_bytes()
    assert not raw.startswith(b"SQLite format 3") and b"backup me" not in raw      # still encrypted
    rc = db.connect(restored / "data" / "caoffice.db")
    assert rc.execute("SELECT COUNT(*) FROM audit_logs WHERE detail = 'backup me'").fetchone()[0] == 1
    assert (restored / "secrets" / "master.key").read_bytes() == load_or_create_key()   # plain key; on Windows the live file is DPAPI-wrapped
    assert list((restored / "data" / "files").rglob("*.enc"))


def test_database_file_is_encrypted(tmp_path, vault):
    c = db.connect(tmp_path / "enc.db")
    c.execute("INSERT INTO clients (code, name, tally_company, pan) VALUES ('C001', 'Secret Traders', 'ST', 'ABCDE1234F')")
    c.commit()
    c.close()
    raw = (tmp_path / "enc.db").read_bytes()
    assert not raw.startswith(b"SQLite format 3") and b"ABCDE1234F" not in raw and b"Secret Traders" not in raw
    import sqlite3 as plain
    with pytest.raises(plain.DatabaseError):
        plain.connect(tmp_path / "enc.db").execute("SELECT * FROM clients").fetchall()


def test_old_unencrypted_database_is_migrated(tmp_path, vault):
    import sqlite3 as plain
    old = tmp_path / "old.db"
    p = plain.connect(old)
    p.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, full_name TEXT, role TEXT, password_hash TEXT,"
              " active INTEGER, must_change_password INTEGER, created_at TEXT)")
    p.execute("INSERT INTO users VALUES (1, 'ganesh', 'Ganesh', 'partner', 'scrypt$x$y', 1, 0, '2026-12-16')")
    p.commit()
    p.close()
    c = db.connect(old)
    assert c.execute("SELECT username FROM users").fetchone()[0] == "ganesh"
    assert not old.read_bytes().startswith(b"SQLite format 3")
    assert list(tmp_path.glob("caoffice-unencrypted-*.db"))


def test_client_codes_and_assignment(conn, vault):
    from caoffice.plugins.bookkeeping import workflow
    a = workflow.add_client(conn, vault, "Alpha", "Alpha Co")
    b = workflow.add_client(conn, vault, "Beta", "Beta Co")
    codes = [r[0] for r in conn.execute("SELECT code FROM clients ORDER BY id")]
    assert codes == ["C001", "C002"]
    uid = security.create_user(conn, "article1", "Article One", "staff", "Article2026!x")
    staff = security.User(uid, "article1", "Article One", "staff", False)
    assert not security.can_see_client(conn, staff, a)
    security.assign_clients(conn, uid, [a], False, "ganesh")
    assert security.can_see_client(conn, staff, a) and not security.can_see_client(conn, staff, b)
    assert security.visible_client_ids(conn, staff) == [a]
    mgr = security.User(99, "m", "M", "manager", False)
    assert mgr.can("approve") and mgr.can("post") and not mgr.can("admin")


# ---------------------------------------------------------------- Milestone 6
def test_old_scrypt_hash_upgraded_to_argon2id(conn):
    import base64, hashlib, secrets as _s
    uid = security.create_user(conn, "old", "Old", "staff", "Office2026!x")
    salt = _s.token_bytes(16)
    old = "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(
        hashlib.scrypt(b"Office2026!x", salt=salt, n=2 ** 14, r=8, p=1, dklen=32)).decode()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (old, uid))
    security.authenticate(conn, "old", "Office2026!x")
    stored = conn.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()[0]
    assert stored.startswith("$argon2id$") and "m=65536" in stored
    assert security.authenticate(conn, "old", "Office2026!x").username == "old"


def test_idle_timeout(conn, monkeypatch):
    from datetime import datetime, timedelta
    uid = security.create_user(conn, "idle", "Idle", "staff", "Office2026!x")
    user = security.authenticate(conn, "idle", "Office2026!x")
    token, _ = security.start_session(conn, user)
    assert security.session_user(conn, token)
    later = datetime.now() + timedelta(minutes=14)
    monkeypatch.setattr(security, "_now", lambda: later)
    assert security.session_user(conn, token)            # 14 min idle: still signed in, and activity noted
    later2 = later + timedelta(minutes=14)
    monkeypatch.setattr(security, "_now", lambda: later2)
    assert security.session_user(conn, token)            # 14 more minutes since last activity: fine
    later3 = later2 + timedelta(minutes=16)
    monkeypatch.setattr(security, "_now", lambda: later3)
    assert security.session_user(conn, token) is None     # 16 idle minutes: signed out
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_dpapi_wrapping_of_key_file(tmp_path, monkeypatch):
    from caoffice.security import dpapi, vault as vault_mod
    from cryptography.fernet import Fernet
    monkeypatch.setattr(dpapi, "available", lambda: True)
    monkeypatch.setattr(dpapi, "protect", lambda b: bytes(x ^ 0x5A for x in b))
    monkeypatch.setattr(dpapi, "unprotect", lambda b: bytes(x ^ 0x5A for x in b))
    plain = Fernet.generate_key()
    kf = tmp_path / "master.key"
    kf.write_bytes(plain)
    assert vault_mod.load_or_create_key(kf) == plain
    assert kf.read_bytes().startswith(b"DPAPI1:") and plain not in kf.read_bytes()   # wrapped in place
    assert vault_mod.load_or_create_key(kf) == plain
    monkeypatch.setattr(dpapi, "available", lambda: False)
    with pytest.raises(vault_mod.VaultError):
        vault_mod.load_or_create_key(kf)                  # copied to a PC without that Windows user


def test_backup_manifest_and_morning_check(tmp_path, vault, monkeypatch):
    import json, os, time, zipfile
    from caoffice.core import jobs
    priv = tmp_path / "usb" / "p.pem"
    backup.make_backup_keys(priv, "correct horse battery")
    folder = tmp_path / "gdrive"
    monkeypatch.setattr(type(settings), "backup_targets", property(lambda self: [folder]))
    assert jobs.morning_check() is False                  # nothing backed up yet
    with db.session() as c:
        assert "never run" in jobs.current_alert(c)
    assert jobs.nightly_backup() is True
    newest = sorted(folder.glob("*.caobk"))[-1]
    assert (folder / (newest.name + ".sha256")).exists()
    z = backup.open_backup(newest, priv, "correct horse battery")
    manifest = json.loads(z.read("manifest.json"))["sha256"]
    assert "caoffice.db" in manifest and "master.key" in manifest
    assert "Backup OK" in backup.verify_backup(newest, priv, "correct horse battery")
    assert jobs.morning_check() is True
    with db.session() as c:
        assert jobs.current_alert(c) is None
    # A damaged copy is caught in the morning without the private key.
    data = newest.read_bytes()
    newest.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    assert jobs.morning_check() is False
    with db.session() as c:
        assert "damaged" in jobs.current_alert(c)
    # An old backup (PC was off) is flagged too.
    newest.write_bytes(data)
    old = time.time() - 30 * 3600
    os.utime(newest, (old, old))
    assert jobs.morning_check() is False


def test_tls_certificate_created_and_reused():
    from cryptography import x509
    from caoffice.security import tls
    cert_file, key_file = tls.ensure_certificate()
    cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    first = cert_file.read_bytes()
    assert tls.ensure_certificate()[0].read_bytes() == first      # not remade on every start


def test_audit_log_concurrent_writers_and_tail_cut(tmp_path):
    import threading
    path = tmp_path / "chain.db"
    db.connect(path).close()

    def writer(name):
        for i in range(25):
            with db.session(path) as c:
                audit.log(c, name, "tick", {"i": i})
    threads = [threading.Thread(target=writer, args=(f"u{n}",)) for n in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    conn = db.connect(path)
    ok, text = audit.verify(conn)
    assert ok and "100 entries" in text, text
    anchor = tmp_path / "anchor.json"
    audit.write_anchor(conn, anchor)
    assert audit.verify(conn, anchor)[0]
    # Someone with the key removes the triggers and cuts the newest entries off the end.
    conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_logs'").fetchall():
        conn.execute(f"DROP TRIGGER {name}")
    conn.execute("DELETE FROM audit_logs WHERE id > 95")
    assert audit.verify(conn)[0]                         # the chain alone cannot see a cut tail
    ok, text = audit.verify(conn, anchor)
    assert not ok and "missing" in text
