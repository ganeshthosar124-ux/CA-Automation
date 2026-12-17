"""Encrypted backups.

Each backup is one file: the database, the encrypted client files and the master key, packed
into a zip and encrypted for a BACKUP KEY PAIR.
  * The public key stays on the server, so the nightly backup runs unattended.
  * The private key is protected by a passphrase and kept OFF the server (pen drive in the safe,
    plus a printed copy of the passphrase). Even someone holding the backup and the server
    cannot open a backup without it.
Restoring needs the private key file + its passphrase.

File format: b"CAOBK1" | 32-byte ephemeral X25519 public key | chunks of
             [4-byte length][12-byte nonce][AES-256-GCM ciphertext], last chunk flagged in its AAD.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from caoffice.core.config import settings

MAGIC = b"CAOBK1"
CHUNK = 4 * 1024 * 1024


class BackupError(RuntimeError):
    pass


def public_key_path() -> Path:
    return settings.key_file.parent / "backup_public.pem"


# ---------------------------------------------------------------- keys
def make_backup_keys(private_out: Path, passphrase: str, public_out: Path | None = None) -> Path:
    if len(passphrase) < 12:
        raise BackupError("Backup passphrase must be at least 12 characters.")
    private = X25519PrivateKey.generate()
    private_out = Path(private_out)
    private_out.parent.mkdir(parents=True, exist_ok=True)
    private_out.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode())))
    public_out = Path(public_out or public_key_path())
    public_out.parent.mkdir(parents=True, exist_ok=True)
    public_out.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return public_out


def _derive(shared: bytes, eph_pub: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=eph_pub, info=b"caoffice-backup-v1").derive(shared)


# ---------------------------------------------------------------- encrypt / decrypt streams
def _encrypt_stream(src, dst, public: X25519PublicKey) -> None:
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    aes = AESGCM(_derive(eph.exchange(public), eph_pub))
    dst.write(MAGIC + eph_pub)
    index = 0
    chunk = src.read(CHUNK)
    while True:
        nxt = src.read(CHUNK)
        last = not nxt
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, chunk, struct.pack(">Q?", index, last))
        dst.write(struct.pack(">I", len(ct)) + nonce + ct)
        if last:
            return
        chunk, index = nxt, index + 1


class _Sealer:
    """A write-only file that encrypts as it is written, in the same format as _encrypt_stream.
    Audit fix S2: the backup zip (which holds the plain master key) is written straight into this, so
    it never exists unencrypted on disk, not even for a few seconds in the temp folder."""

    def __init__(self, dst, public: X25519PublicKey):
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._aes = AESGCM(_derive(eph.exchange(public), eph_pub))
        self._dst = dst
        self._buf = bytearray()
        self._index = 0
        self._closed = False
        dst.write(MAGIC + eph_pub)

    def _emit(self, chunk: bytes, last: bool) -> None:
        nonce = os.urandom(12)
        ct = self._aes.encrypt(nonce, chunk, struct.pack(">Q?", self._index, last))
        self._dst.write(struct.pack(">I", len(ct)) + nonce + ct)
        self._index += 1

    def write(self, data) -> int:
        self._buf += data
        while len(self._buf) > CHUNK:            # more data follows, so this chunk is not the last
            self._emit(bytes(self._buf[:CHUNK]), False)
            del self._buf[:CHUNK]
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._emit(bytes(self._buf), True)
            self._buf.clear()


def _decrypt_stream(src, dst, private: X25519PrivateKey) -> None:
    if src.read(len(MAGIC)) != MAGIC:
        raise BackupError("Not a CA Office backup file.")
    eph_pub = src.read(32)
    aes = AESGCM(_derive(private.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub))
    index = 0
    head = src.read(4)
    while True:
        if len(head) < 4:
            raise BackupError("Backup file is cut short (incomplete copy?).")
        (n,) = struct.unpack(">I", head)
        nonce, ct = src.read(12), src.read(n)
        head = src.read(4)
        last = len(head) == 0
        try:
            dst.write(aes.decrypt(nonce, ct, struct.pack(">Q?", index, last)))
        except Exception as exc:
            raise BackupError("Backup file is damaged, or this is the wrong private key.") from exc
        if last:
            return
        index += 1


# ---------------------------------------------------------------- backup
def _snapshot_db(target: Path) -> None:
    """Consistent copy of the live encrypted database, even while staff are working.
    The copy stays encrypted with the same database key."""
    from ..core import db

    src = db.connect()
    src.execute("PRAGMA wal_checkpoint(FULL)")
    src.execute(f"ATTACH DATABASE ? AS snap KEY \"x'{db._KEY_HEX}'\"", (str(target),))
    src.execute("SELECT sqlcipher_export('snap')")
    src.execute("DETACH DATABASE snap")
    src.close()


def make_backup(targets: list[Path] | None = None, keep: int | None = None) -> list[Path]:
    pub_path = public_key_path()
    if not pub_path.exists():
        raise BackupError("No backup key yet. Run:  python -m caoffice.cli backup-keys")
    public = serialization.load_pem_public_key(pub_path.read_bytes())
    targets = targets or settings.backup_targets
    stamp = f"{datetime.now():%Y-%m-%d_%H%M}"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _snapshot_db(tmp / "caoffice.db")
        from .vault import load_or_create_key
        manifest: dict[str, str] = {}
        sealed = tmp / f"caoffice-{stamp}.caobk"
        with open(sealed, "wb") as d:
            sealer = _Sealer(d, public)
            with zipfile.ZipFile(sealer, "w", zipfile.ZIP_DEFLATED) as z:
                z.write(tmp / "caoffice.db", "caoffice.db")
                manifest["caoffice.db"] = _sha256_file(tmp / "caoffice.db")
                key = load_or_create_key()            # the plain key (the file on disk may be DPAPI-wrapped)
                z.writestr("master.key", key)
                manifest["master.key"] = hashlib.sha256(key).hexdigest()
                if settings.files_dir.exists():
                    for f in sorted(settings.files_dir.rglob("*.enc")):
                        name = "files/" + f.relative_to(settings.files_dir).as_posix()
                        z.write(f, name)
                        manifest[name] = _sha256_file(f)
                z.writestr("manifest.json", json.dumps({"created": stamp, "sha256": manifest}, indent=1))
            sealer.close()
        outer = tmp / (sealed.name + ".sha256")       # checkable every morning without the private key
        outer.write_text(f"{_sha256_file(sealed)}  {sealed.name}\n")
        written = []
        for folder in targets:
            try:
                folder.mkdir(parents=True, exist_ok=True)
                out = folder / sealed.name
                shutil.copyfile(sealed, out)
                shutil.copyfile(outer, folder / outer.name)
                if _sha256_file(out) != _sha256_file(sealed):
                    raise OSError("copy does not match")
                written.append(out)
                _prune(folder, keep if keep is not None else settings.backup_keep)
            except OSError:
                continue        # e.g. external drive not plugged in; the others still get a copy
    if not written:
        raise BackupError("No backup folder could be written (is the backup drive connected?).")
    missed = [str(t) for t in targets if not any(w.parent == t for w in written)]
    if missed:
        # Saved somewhere, but not everywhere: say so loudly instead of passing silently.
        raise BackupError(f"Backup saved to {', '.join(str(w.parent) for w in written)} but NOT to "
                          f"{', '.join(missed)} (drive not connected?).")
    return written


def _prune(folder: Path, keep: int) -> None:
    files = sorted(folder.glob("caoffice-*.caobk"))
    for old in files[:-keep] if keep > 0 else []:
        old.unlink()
        side = old.with_name(old.name + ".sha256")
        if side.exists():
            side.unlink()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_latest(targets: list[Path] | None = None, max_age_hours: float = 26) -> list[str]:
    """Morning check without the private key: in every backup folder the newest backup must be recent
    and match its SHA-256 file. Returns problems (empty = all good)."""
    problems = []
    now = datetime.now()
    for folder in targets or settings.backup_targets:
        files = sorted(Path(folder).glob("caoffice-*.caobk")) if Path(folder).exists() else []
        if not files:
            problems.append(f"No backup found in {folder}.")
            continue
        newest = files[-1]
        age = (now - datetime.fromtimestamp(newest.stat().st_mtime)).total_seconds() / 3600
        if age > max_age_hours:
            problems.append(f"Newest backup in {folder} is {age:.0f} hours old ({newest.name}).")
        side = newest.with_name(newest.name + ".sha256")
        if not side.exists():
            problems.append(f"{newest.name} in {folder} has no SHA-256 file.")
        elif side.read_text().split()[0] != _sha256_file(newest):
            problems.append(f"{newest.name} in {folder} does not match its SHA-256: the copy is damaged.")
    return problems


# ---------------------------------------------------------------- restore
def open_backup(backup_file: Path, private_key_file: Path, passphrase: str) -> zipfile.ZipFile:
    try:
        private = serialization.load_pem_private_key(Path(private_key_file).read_bytes(), passphrase.encode())
    except (ValueError, TypeError) as exc:
        raise BackupError("Wrong passphrase for the backup private key.") from exc
    buf = io.BytesIO()
    with open(backup_file, "rb") as f:
        _decrypt_stream(f, buf, private)
    buf.seek(0)
    return zipfile.ZipFile(buf)


def verify_backup(backup_file: Path, private_key_file: Path, passphrase: str) -> str:
    z = open_backup(backup_file, private_key_file, passphrase)
    bad = z.testzip()
    if bad:
        raise BackupError(f"Damaged entry in backup: {bad}")
    names = z.namelist()
    if "manifest.json" in names:
        manifest = json.loads(z.read("manifest.json"))["sha256"]
        for name, digest in manifest.items():
            if hashlib.sha256(z.read(name)).hexdigest() != digest:
                raise BackupError(f"{name} in the backup does not match the manifest.")
        if set(manifest) != {n for n in names if n != "manifest.json"}:
            raise BackupError("The backup's file list does not match its manifest.")
    return f"Backup OK: database + {sum(n.startswith('files/') for n in names)} client files."


def restore_backup(backup_file: Path, private_key_file: Path, passphrase: str, into: Path) -> Path:
    """Unpacks into a NEW folder (never over live data). Point CAOFFICE_DATA_DIR / KEY_FILE at it."""
    into = Path(into)
    if into.exists() and any(into.iterdir()):
        raise BackupError(f"{into} is not empty. Restore into an empty folder.")
    z = open_backup(backup_file, private_key_file, passphrase)
    for name in z.namelist():
        dest = (into / name).resolve()
        if into.resolve() not in dest.parents:
            raise BackupError("Backup contains an unsafe path.")
    (into / "data").mkdir(parents=True)
    (into / "secrets").mkdir()
    for name in z.namelist():
        if name == "master.key":
            (into / "secrets" / "master.key").write_bytes(z.read(name))
        else:
            dest = into / "data" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(z.read(name))
    return into
