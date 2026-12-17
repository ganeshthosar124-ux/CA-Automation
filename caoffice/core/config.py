"""Settings, read from environment variables or a .env file next to the app.

Everything defaults to OFFLINE: the AI runs on this PC (Ollama), Tally on the office network,
and the web screen only answers PCs on the office network.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


ROOT = Path(__file__).resolve().parents[2]   # the install folder, e.g. C:\CAOffice
_load_dotenv(ROOT / ".env")


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    # ---- where things live
    data_dir: Path = field(default_factory=lambda: Path(_env("CAOFFICE_DATA_DIR", str(ROOT / "data"))))
    # The encryption key is kept apart from the data. Keep a copy on a pen drive in the office safe.
    key_file: Path = field(default_factory=lambda: Path(_env("CAOFFICE_KEY_FILE", str(ROOT / "secrets" / "master.key"))))
    # Backup folders (separate with ;), e.g. E:\CAOfficeBackup;G:\My Drive\CAOfficeBackup
    backup_dirs: str = field(default_factory=lambda: _env("BACKUP_DIRS", str(ROOT / "backups")))
    # Staff save client files here: Inbox\<Client name>\<file>. n8n hands each new file to the tool,
    # which encrypts it and deletes the plain copy.
    inbox_dir: Path = field(default_factory=lambda: Path(_env("INBOX_DIR", str(ROOT / "Vault_Inbox"))))
    # How often read-only client folders (Dropbox) are scanned for new statements, in minutes.
    source_scan_minutes: int = field(default_factory=lambda: int(_env("SOURCE_SCAN_MINUTES", "10")))
    backup_keep: int = field(default_factory=lambda: int(_env("BACKUP_KEEP", "30")))

    # ---- web screen
    host: str = field(default_factory=lambda: _env("HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(_env("PORT", "8000")))
    # Only these networks may open the screen. Default: this PC and private office networks.
    allowed_networks: str = field(default_factory=lambda: _env(
        "ALLOWED_NETWORKS", "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"))
    session_minutes: int = field(default_factory=lambda: int(_env("SESSION_MINUTES", "480")))
    https: bool = field(default_factory=lambda: _env("HTTPS", "1") == "1")
    idle_minutes: int = field(default_factory=lambda: int(_env("IDLE_MINUTES", "15")))
    backup_time: str = field(default_factory=lambda: _env("BACKUP_TIME", "23:30"))
    backup_check_time: str = field(default_factory=lambda: _env("BACKUP_CHECK_TIME", "09:00"))
    max_upload_mb: int = field(default_factory=lambda: int(_env("MAX_UPLOAD_MB", "50")))

    # ---- Tally (TallyPrime on the server PC: "acts as Both", port 9000)
    tally_url: str = field(default_factory=lambda: _env("TALLY_URL", "http://localhost:9000"))

    # ---- local AI (Ollama). Must be on this PC or the office network: checked at start.
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "qwen2.5:7b"))
    ollama_vision_model: str = field(default_factory=lambda: _env("OLLAMA_VISION_MODEL", "qwen2.5vl:7b"))

    # ---- bookkeeping rules
    suspense_ledger: str = field(default_factory=lambda: _env("SUSPENSE_LEDGER", "Suspense Account"))
    min_confidence: float = field(default_factory=lambda: float(_env("MIN_CONFIDENCE", "0.85")))
    review_above_amount: float = field(default_factory=lambda: float(_env("REVIEW_ABOVE_AMOUNT", "100000")))
    # Audit fix A3: the person who set a ledger by hand cannot also approve that line (maker-checker).
    # A one-person office can turn this off with SECOND_PERSON_APPROVAL=0 (it is then logged on every approval).
    second_person_approval: bool = field(default_factory=lambda: _env("SECOND_PERSON_APPROVAL", "1") != "0")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "caoffice.db"

    @property
    def files_dir(self) -> Path:
        return self.data_dir / "files"

    @property
    def networks(self) -> list[ipaddress._BaseNetwork]:
        return [ipaddress.ip_network(n.strip()) for n in self.allowed_networks.split(",") if n.strip()]

    @property
    def backup_targets(self) -> list[Path]:
        return [Path(p.strip()) for p in self.backup_dirs.split(";") if p.strip()]


def is_local_url(url: str) -> bool:
    """True if the URL points at this PC or a private office address (never the internet)."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        # A PC name such as "TALLYSERVER": it must RESOLVE to an office address, whatever its spelling.
        import socket
        try:
            addresses = [ipaddress.ip_address(info[4][0].split("%")[0])
                         for info in socket.getaddrinfo(host, None)]
        except (OSError, ValueError):
            return False
    return bool(addresses) and all((ip.is_private or ip.is_loopback) and not ip.is_unspecified
                                   for ip in addresses)


settings = Settings()
