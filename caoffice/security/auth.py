"""Staff logins, roles and sessions.

Roles:
  partner : everything, including approving entries, posting to Tally and managing users
  staff   : prepares work (uploads, classifies, sets ledgers, drafts client questions)
  viewer  : read only
Passwords are stored as scrypt hashes. 5 wrong passwords lock the account for 15 minutes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from caoffice.security import audit_log as audit
from caoffice.core.config import settings

PERMISSIONS = {
    "partner": {"view", "prepare", "approve", "post", "admin"},
    "staff": {"view", "prepare"},
    "viewer": {"view"},
}
MAX_FAILED = 5
LOCK_MINUTES = 15
_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class User:
    id: int
    username: str
    full_name: str
    role: str
    must_change_password: bool

    def can(self, permission: str) -> bool:
        return permission in PERMISSIONS.get(self.role, set())


def _now() -> datetime:
    return datetime.now()


# ---------------------------------------------------------------- passwords
def check_strength(password: str) -> None:
    if len(password) < 10:
        raise AuthError("Password must be at least 10 characters.")
    if password.isdigit() or password.isalpha():
        raise AuthError("Password must mix letters with numbers or symbols.")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), **_SCRYPT)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


# ---------------------------------------------------------------- users
def _user(row: sqlite3.Row) -> User:
    return User(row["id"], row["username"], row["full_name"], row["role"], bool(row["must_change_password"]))


def create_user(conn: sqlite3.Connection, username: str, full_name: str, role: str, password: str,
                actor: str = "setup", must_change: bool = True) -> int:
    if role not in PERMISSIONS:
        raise AuthError(f"Unknown role {role}.")
    username = username.strip().lower()
    if not username.replace(".", "").replace("_", "").isalnum():
        raise AuthError("Username may contain only letters, numbers, dot and underscore.")
    check_strength(password)
    cur = conn.execute(
        "INSERT INTO users (username, full_name, role, password_hash, must_change_password, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, full_name.strip(), role, hash_password(password), int(must_change), _now().isoformat(timespec="seconds")))
    audit.log(conn, actor, "create_user", {"username": username, "role": role})
    return cur.lastrowid


def user_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def set_password(conn: sqlite3.Connection, user_id: int, new_password: str, actor: str) -> None:
    check_strength(new_password)
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                 (hash_password(new_password), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))   # sign out everywhere
    audit.log(conn, actor, "set_password", {"user_id": user_id})


def set_active(conn: sqlite3.Connection, user_id: int, active: bool, actor: str) -> None:
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))
    if not active:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    audit.log(conn, actor, "set_user_active", {"user_id": user_id, "active": active})


def authenticate(conn: sqlite3.Connection, username: str, password: str, ip: str = "") -> User:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
    # Same work whether or not the user exists, so timing does not reveal usernames.
    ok = verify_password(password, row["password_hash"] if row else hash_password("x" * 12))
    if row is None or not row["active"]:
        audit.log(conn, username[:40] or "?", "login_failed", "unknown or disabled user", ip)
        raise AuthError("Wrong username or password.")
    if row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > _now():
        audit.log(conn, row["username"], "login_blocked", "account locked", ip)
        raise AuthError(f"Account locked after {MAX_FAILED} wrong passwords. Try again after "
                        f"{datetime.fromisoformat(row['locked_until']):%H:%M}, or ask a partner.")
    if not ok:
        failed = row["failed_logins"] + 1
        locked = (_now() + timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="seconds") if failed >= MAX_FAILED else None
        conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                     (0 if locked else failed, locked, row["id"]))
        audit.log(conn, row["username"], "login_failed", {"locked": bool(locked)}, ip)
        raise AuthError("Wrong username or password.")
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (row["id"],))
    audit.log(conn, row["username"], "login", "", ip)
    return _user(row)


def unlock(conn: sqlite3.Connection, user_id: int, actor: str) -> None:
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))
    audit.log(conn, actor, "unlock_user", {"user_id": user_id})


# ---------------------------------------------------------------- sessions
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(conn: sqlite3.Connection, user: User, ip: str = "") -> tuple[str, str]:
    """Returns (cookie token, csrf token). Only a hash of the cookie is stored."""
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    now = _now()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(timespec="seconds"),))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, ip, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                 (_token_hash(token), user.id, csrf, ip, now.isoformat(timespec="seconds"),
                  (now + timedelta(minutes=settings.session_minutes)).isoformat(timespec="seconds")))
    return token, csrf


def session_user(conn: sqlite3.Connection, token: str | None) -> tuple[User, str] | None:
    """(user, csrf) for a valid cookie, else None."""
    if not token:
        return None
    row = conn.execute(
        "SELECT u.*, s.csrf, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (_token_hash(token),)).fetchone()
    if row is None or not row["active"] or datetime.fromisoformat(row["expires_at"]) < _now():
        return None
    return _user(row), row["csrf"]


def end_session(conn: sqlite3.Connection, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
