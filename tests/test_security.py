"""Logins, audit log tampering, file encryption, backups and the offline guards."""
from __future__ import annotations


import pytest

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
    assert "Office2026" not in stored and stored.startswith("scrypt$")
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
    assert is_local_url("http://TALLYSERVER:9000")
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
    assert (restored / "secrets" / "master.key").read_bytes() == settings.key_file.read_bytes()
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
