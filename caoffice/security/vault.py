"""Encryption of client documents and secrets at rest.

One master key file (secrets/master.key) is created on first start. Client files are stored
encrypted with it (AES-128-CBC + HMAC-SHA256, via Fernet), so a copied data folder is unreadable.
KEEP A COPY OF THE KEY on a pen drive in the office safe: without it, files cannot be opened.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from caoffice.core.config import settings
from caoffice.security import dpapi


class VaultError(RuntimeError):
    pass


def _restrict(path: Path) -> None:
    try:
        os.chmod(path, 0o600)       # on Windows this only sets read-only bits; NTFS rights are set by setup
    except OSError:
        pass


def _write_key(path: Path, key: bytes) -> None:
    """On Windows the key is wrapped with DPAPI before it touches the disk."""
    data = dpapi.PREFIX + base64.b64encode(dpapi.protect(key)) if dpapi.available() else key
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    _restrict(tmp)
    os.replace(tmp, path)


def load_or_create_key(path: Path | None = None) -> bytes:
    path = Path(path or settings.key_file)
    if path.exists():
        raw = path.read_bytes().strip()
        if raw.startswith(dpapi.PREFIX):
            if not dpapi.available():
                raise VaultError("master.key is protected by Windows on another PC. Use the pen-drive copy.")
            key = dpapi.unprotect(base64.b64decode(raw[len(dpapi.PREFIX):])).strip()
        else:
            key = raw
        Fernet(key)          # raises if the file is damaged
        if not raw.startswith(dpapi.PREFIX) and dpapi.available():
            _write_key(path, key)          # first start on Windows: wrap the plain key in place
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    _write_key(path, key)
    return key


def export_plain_key(target: Path) -> Path:
    """Plain copy of the key for the pen drive in the office safe."""
    target = Path(target)
    target.write_bytes(load_or_create_key())
    return target


class Vault:
    def __init__(self, key: bytes | None = None, files_dir: Path | None = None):
        self.key = key or load_or_create_key()
        self.fernet = Fernet(self.key)
        self.files_dir = Path(files_dir or settings.files_dir)
        self.files_dir.mkdir(parents=True, exist_ok=True)

    # ---- small secrets (PDF passwords etc.)
    def seal(self, text: str) -> str:
        return self.fernet.encrypt(text.encode("utf-8")).decode("ascii") if text else ""

    def unseal(self, token: str) -> str:
        if not token:
            return ""
        try:
            return self.fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise VaultError("Could not decrypt: wrong key file?") from exc

    def subkey(self, purpose: str) -> bytes:
        return hmac.new(base64.urlsafe_b64decode(self.key), purpose.encode(), hashlib.sha256).digest()

    # ---- files
    def store(self, data: bytes, original_name: str) -> tuple[str, str]:
        """Encrypt and save. Returns (stored_name, sha256 of the original)."""
        digest = hashlib.sha256(data).hexdigest()
        stored = f"{datetime.now():%Y%m}/{secrets.token_hex(12)}.enc"
        target = self.files_dir / stored
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.fernet.encrypt(data))
        return stored, digest

    def read(self, stored_name: str) -> bytes:
        target = (self.files_dir / stored_name).resolve()
        if self.files_dir.resolve() not in target.parents:
            raise VaultError("Bad file path.")
        try:
            return self.fernet.decrypt(target.read_bytes())
        except InvalidToken as exc:
            raise VaultError(f"File {stored_name} is damaged or was encrypted with another key.") from exc


def open_vault() -> "Vault":
    """Open the vault and hand the derived keys to the activity log and the database."""
    from ..core import db
    from . import audit_log

    v = Vault()
    audit_log.set_key(v.subkey("audit"))
    db.set_key(v.subkey("database"))
    return v
