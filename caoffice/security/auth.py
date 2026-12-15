"""Staff logins, roles and sessions.

Roles:
  partner : everything, including managing users, and sees every client
  manager : approves and posts to Tally (audit manager); sees assigned clients
  staff   : prepares work (uploads, classifies, sets ledgers, drafts client questions); assigned clients
  viewer  : read only
Passwords are stored as Argon2id hashes (older scrypt hashes are upgraded at the next login).
5 wrong passwords lock the account for 15 minutes. 15 minutes without activity signs a person out.
"""
from __future__ import annotations

import base64

from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from caoffice.security import audit_log as audit
from caoffice.core.config import settings

PERMISSIONS = {
    "partner": {"view", "prepare", "approve", "post", "admin"},
    "manager": {"view", "prepare", "approve", "post"},
    "staff": {"view", "prepare"},
    "viewer": {"view"},
}
MAX_FAILED = 5
LOCK_MINUTES = 15
_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)      # old hashes only
# Argon2id, RFC 9106 second recommended option (64 MiB, 3 passes): about 0.1-0.3 s on the office PC.
_ARGON = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2, hash_len=32, salt_len=16,
                        type=Argon2Type.ID)
_DUMMY_HASH = _ARGON.hash("not-a-real-password-0000")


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
    return _ARGON.hash(password)


def needs_rehash(stored: str) -> bool:
    if not stored.startswith("$argon2id$"):
        return True
    try:
        return _ARGON.check_needs_rehash(stored)
    except InvalidHashError:
        return True


def verify_password(password: str, stored: str) -> bool:
    if stored.startswith("$argon2"):
        try:
            return _ARGON.verify(stored, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    try:                                   # scrypt hash from before Milestone 6
        _, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), **_SCRYPT)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


# ---------------------------------------------------------------- users
def _user(row) -> User:
    return User(row["id"], row["username"], row["full_name"], row["role"], bool(row["must_change_password"]))


def create_user(conn: object, username: str, full_name: str, role: str, password: str,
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


def user_count(conn: object) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def set_password(conn: object, user_id: int, new_password: str, actor: str) -> None:
    check_strength(new_password)
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                 (hash_password(new_password), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))   # sign out everywhere
    audit.log(conn, actor, "set_password", {"user_id": user_id})


def set_active(conn: object, user_id: int, active: bool, actor: str) -> None:
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))
    if not active:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    audit.log(conn, actor, "set_user_active", {"user_id": user_id, "active": active})


def authenticate(conn: object, username: str, password: str, ip: str = "") -> User:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
    # Same work whether or not the user exists, so timing does not reveal usernames.
    ok = verify_password(password, row["password_hash"] if row else _DUMMY_HASH)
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
    if needs_rehash(row["password_hash"]):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
        audit.log(conn, row["username"], "password_rehash", {"to": "argon2id"}, ip)
    audit.log(conn, row["username"], "login", "", ip)
    return _user(row)


def unlock(conn: object, user_id: int, actor: str) -> None:
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))
    audit.log(conn, actor, "unlock_user", {"user_id": user_id})


# ---------------------------------------------------------------- sessions
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(conn: object, user: User, ip: str = "") -> tuple[str, str]:
    """Returns (cookie token, csrf token). Only a hash of the cookie is stored."""
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    now = _now()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(timespec="seconds"),))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, ip, created_at, last_seen, expires_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (_token_hash(token), user.id, csrf, ip, now.isoformat(timespec="seconds"), now.isoformat(timespec="seconds"),
                  (now + timedelta(minutes=settings.session_minutes)).isoformat(timespec="seconds")))
    return token, csrf


def session_user(conn: object, token: str | None) -> tuple[User, str] | None:
    """(user, csrf) for a valid cookie, else None."""
    if not token:
        return None
    th = _token_hash(token)
    row = conn.execute(
        "SELECT u.*, s.csrf, s.expires_at, s.last_seen FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ?", (th,)).fetchone()
    now = _now()
    if row is None or not row["active"]:
        return None
    idle = now - datetime.fromisoformat(row["last_seen"])
    if datetime.fromisoformat(row["expires_at"]) < now or idle > timedelta(minutes=settings.idle_minutes):
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
        audit.log(conn, row["username"], "session_timeout", {"idle_minutes": round(idle.total_seconds() / 60)})
        return None
    if idle > timedelta(seconds=30):
        conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now.isoformat(timespec="seconds"), th))
    return _user(row), row["csrf"]


def can_see_client(conn, user: User, client_id: int) -> bool:
    if user.role == "partner":
        return True
    row = conn.execute("SELECT all_clients FROM users WHERE id = ?", (user.id,)).fetchone()
    if row and row[0]:
        return True
    return conn.execute("SELECT 1 FROM user_clients WHERE user_id = ? AND client_id = ?",
                        (user.id, client_id)).fetchone() is not None


def visible_client_ids(conn, user: User) -> list[int] | None:
    """None means every client."""
    if user.role == "partner" or conn.execute("SELECT all_clients FROM users WHERE id = ?", (user.id,)).fetchone()[0]:
        return None
    return [r[0] for r in conn.execute("SELECT client_id FROM user_clients WHERE user_id = ?", (user.id,))]


def assign_clients(conn, user_id: int, client_ids: list[int], all_clients: bool, actor: str) -> None:
    old = [r[0] for r in conn.execute("SELECT client_id FROM user_clients WHERE user_id = ?", (user_id,))]
    conn.execute("DELETE FROM user_clients WHERE user_id = ?", (user_id,))
    conn.executemany("INSERT INTO user_clients (user_id, client_id) VALUES (?, ?)", [(user_id, c) for c in client_ids])
    conn.execute("UPDATE users SET all_clients = ? WHERE id = ?", (int(all_clients), user_id))
    audit.log(conn, actor, "ASSIGN_CLIENTS", entity_type="user", entity_id=user_id, old=old,
              new={"clients": client_ids, "all": all_clients})


def end_session(conn: object, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
