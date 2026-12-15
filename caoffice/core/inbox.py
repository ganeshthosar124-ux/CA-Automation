"""Stage 1: file intake.

1. Vault_Inbox (staff drop box), watched live with Watchdog:
     Vault_Inbox/<Client_Code>/Bank_Statements/<file>
     Vault_Inbox/<Client_Code>/Bank_Statements/<Tally bank ledger name>/<file>   (clients with several banks)
   Each file is encrypted into the vault, then the plain copy is deleted. Anything the tool cannot
   take (unknown client, unknown bank, unreadable) moves to Vault_Inbox/_needs_staff/<Client_Code>/.
   Password-protected PDFs are kept and listed on the client page, where staff type the password.

2. Read-only client folders (e.g. the client's Dropbox folder), scanned every few minutes.
   Files there are only READ, never moved, changed or deleted. A file is taken once (path, size
   and modified time are remembered; the vault also refuses the same content twice).
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from . import db
from .config import settings

log = logging.getLogger("caoffice.inbox")
STATEMENT_TYPES = (".pdf", ".xlsx", ".xls", ".xlsm", ".csv")
NEEDS_STAFF = "_needs_staff"


def ensure_client_folders(code: str) -> Path:
    folder = settings.inbox_dir / code / "Bank_Statements"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _wait_until_stable(path: Path, seconds: float = 1.0, tries: int = 30) -> bool:
    """A file being copied keeps growing; take it only once its size stops changing."""
    last = -1
    for _ in range(tries):
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return False
        if size == last and size > 0:
            return True
        last = size
        time.sleep(seconds)
    return False


def _guess_bank(conn, client_id: int, filename: str, subfolder: str) -> Optional[str]:
    from ..ai_engine.classify import BANK_GROUPS

    banks = [r["name"] for r in conn.execute("SELECT name, parent FROM ledgers WHERE client_id = ?", (client_id,))
             if r["parent"].lower() in BANK_GROUPS]
    known = {r[0] for r in conn.execute("SELECT tally_ledger FROM bank_accounts WHERE client_id = ?", (client_id,))}
    banks = sorted(set(banks) | known)
    if subfolder:
        hits = [b for b in banks if b.lower() == subfolder.lower()]
        return hits[0] if hits else None
    if len(banks) == 1:
        return banks[0]
    name = filename.lower()
    hits = [b for b in banks if any(w in name for w in b.lower().split()
                                    if len(w) >= 3 and w not in ("bank", "a/c", "account", "current", "savings"))]
    return hits[0] if len(hits) == 1 else None


class Ingestor:
    """Takes one file into the tool. Shared by the watcher, the Dropbox scan and the tests."""

    def __init__(self, vault, llm_factory: Callable[[], object]):
        self.vault = vault
        self.llm_factory = llm_factory
        self.lock = threading.Lock()

    def _llm(self):
        try:
            return self.llm_factory()
        except Exception:
            return None

    def take(self, path: Path, client_id: int, subfolder: str = "", source: str = "inbox",
             actor: str = "watcher") -> dict:
        from ..plugins.bookkeeping import workflow

        raw = path.read_bytes()
        with self.lock, db.session() as conn:
            bank = _guess_bank(conn, client_id, path.name, subfolder)
            if bank is None:
                return {"ok": False, "reason": "Cannot tell which bank account this is. Put the file in a folder "
                                               "named after the Tally bank ledger."}
            try:
                sid, data = workflow.import_statement(conn, self.vault, self._llm(), client_id, bank, path.name, raw,
                                                      actor=actor, source=source)
            except workflow.NeedsPassword as exc:
                return {"ok": True, "needs_password": True, "document_id": exc.document_id}
            except workflow.DocumentFailed as exc:   # kept in the vault; staff map columns on screen
                return {"ok": True, "failed": True, "document_id": exc.document_id, "reason": str(exc)}
        if data.passed:                    # after the import is committed: the AI never holds the write lock
            with self.lock, db.session() as conn:
                workflow.classify_statement(conn, self._llm(), sid, actor=actor)
        return {"ok": True, "statement_id": sid, "gate": "passed" if data.passed else "halted",
                "lines": len(data.txns)}

    # ---- Vault_Inbox
    def handle_inbox_file(self, path: Path) -> dict:
        path = Path(path)
        inbox = settings.inbox_dir.resolve()
        try:
            rel = path.resolve().relative_to(inbox)
        except ValueError:
            return {"ok": False, "reason": "outside inbox"}
        parts = rel.parts
        if len(parts) < 3 or parts[0].startswith("_") or parts[1].lower() != "bank_statements":
            return {"ok": False, "skipped": True}
        if path.suffix.lower() not in STATEMENT_TYPES or path.name.startswith(("~$", ".")):
            return {"ok": False, "skipped": True}
        code, subfolder = parts[0], (parts[2] if len(parts) == 4 else "")
        if not _wait_until_stable(path):
            return {"ok": False, "reason": "file still being copied"}
        with db.session() as conn:
            client = conn.execute("SELECT id FROM clients WHERE upper(code) = upper(?) AND active = 1", (code,)).fetchone()
        if client is None:
            return self._to_staff(path, code, f"No client with code {code}.")
        try:
            result = self.take(path, client["id"], subfolder)
        except Exception as exc:          # unreadable file etc.: keep it for a person
            return self._to_staff(path, code, str(exc))
        if not result["ok"]:
            return self._to_staff(path, code, result["reason"])
        path.unlink()                      # the encrypted copy is now in the vault
        return result

    def _to_staff(self, path: Path, code: str, reason: str) -> dict:
        dest = settings.inbox_dir / NEEDS_STAFF / code
        dest.mkdir(parents=True, exist_ok=True)
        target = dest / path.name
        if target.exists():
            target = dest / f"{path.stem}-{datetime.now():%H%M%S}{path.suffix}"
        path.replace(target)
        (target.with_suffix(target.suffix + ".why.txt")).write_text(reason, encoding="utf-8")
        log.warning("Moved %s to _needs_staff: %s", path.name, reason)
        return {"ok": False, "reason": reason, "moved_to": str(target)}

    def scan_inbox(self) -> list[dict]:
        """Catch files dropped while the tool was off."""
        out = []
        for f in sorted(settings.inbox_dir.glob("*/*/**/*")):
            if f.is_file():
                r = self.handle_inbox_file(f)
                if not r.get("skipped"):
                    out.append(r)
        return out

    # ---- read-only client folders (Dropbox)
    def scan_sources(self) -> list[dict]:
        out = []
        with db.session() as conn:
            clients = conn.execute("SELECT id, code, source_folder FROM clients WHERE active = 1 AND "
                                   "source_folder IS NOT NULL AND source_folder != ''").fetchall()
        for c in clients:
            root = Path(c["source_folder"])
            if not root.is_dir():
                continue
            for f in sorted(root.rglob("*")):
                if not f.is_file() or f.suffix.lower() not in STATEMENT_TYPES or f.name.startswith(("~$", ".")):
                    continue
                st = f.stat()
                with db.session() as conn:
                    seen = conn.execute("SELECT 1 FROM source_files WHERE path = ? AND mtime = ? AND size = ?",
                                        (str(f), st.st_mtime, st.st_size)).fetchone()
                if seen:
                    continue
                sub = f.parent.name if f.parent != root else ""
                try:
                    r = self.take(f, c["id"], sub if sub.lower() != "bank_statements" else "", source="dropbox")
                except ValueError as exc:            # already in the vault (same content)
                    r = {"ok": False, "reason": str(exc)}
                except Exception as exc:
                    r = {"ok": False, "reason": str(exc)}
                with db.session() as conn:
                    conn.execute("INSERT OR IGNORE INTO source_files (path, mtime, size, seen_at) VALUES (?, ?, ?, ?)",
                                 (str(f), st.st_mtime, st.st_size, datetime.now().isoformat(timespec="seconds")))
                r["file"] = str(f)
                out.append(r)
        return out


def start_watcher(ingestor: Ingestor):
    """Live watch of Vault_Inbox (Watchdog). Returns the observer; call .stop() to end it."""
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    class Handler(FileSystemEventHandler):
        def on_created(self, event):
            if not event.is_directory:
                threading.Thread(target=ingestor.handle_inbox_file, args=(Path(event.src_path),), daemon=True).start()

        def on_moved(self, event):
            if not event.is_directory:
                threading.Thread(target=ingestor.handle_inbox_file, args=(Path(event.dest_path),), daemon=True).start()

    settings.inbox_dir.mkdir(parents=True, exist_ok=True)
    observer = Observer()
    observer.schedule(Handler(), str(settings.inbox_dir), recursive=True)
    observer.start()
    return observer
