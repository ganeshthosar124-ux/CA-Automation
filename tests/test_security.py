"""Logins, audit log tampering, file encryption, backups and the offline guards."""
from __future__ import annotations

import sqlite3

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


def test_audit_tampering_detected(conn):
    for i in range(3):
        audit.log(conn, "ravi", "set_ledger", {"txn": i})
    assert audit.verify(conn)[0]
    conn.execute("UPDATE audit SET actor = 'someone' WHERE id = 2")
    ok, text = audit.verify(conn)
    assert not ok and "entry 2" in text


def test_audit_cannot_be_rewritten_without_key(conn):
    import hashlib, json
    audit.log(conn, "ravi", "approve", "x")
    r = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    # An attacker recomputing a plain SHA-256 cannot forge the keyed hash.
    fake = hashlib.sha256(json.dumps([r["prev_hash"], r["at"], "boss", r["action"], r["detail"], ""]).encode()).hexdigest()
    conn.execute("UPDATE audit SET actor='boss', hash=? WHERE id=?", (fake, r["id"]))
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
    rc = sqlite3.connect(restored / "data" / "caoffice.db")
    assert rc.execute("SELECT COUNT(*) FROM audit WHERE detail = 'backup me'").fetchone()[0] == 1
    assert (restored / "secrets" / "master.key").read_bytes() == settings.key_file.read_bytes()
    assert list((restored / "data" / "files").rglob("*.enc"))
