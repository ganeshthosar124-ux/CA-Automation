"""Command line for the server PC.

  python -m caoffice.cli serve                     start the office screen
  python -m caoffice.cli backup-keys E:\\backup_private.pem   make the backup key pair (once)
  python -m caoffice.cli backup                    encrypted backup now (Task Scheduler runs this nightly)
  python -m caoffice.cli verify-backup FILE KEY    check a backup can be opened
  python -m caoffice.cli restore FILE KEY FOLDER   unpack a backup into an empty folder
  python -m caoffice.cli verify-log                check nobody altered the activity log
  python -m caoffice.cli add-partner               create a partner login from the keyboard
  python -m caoffice.cli export-key E:\\master.key  plain copy of the master key for the pen drive
  python -m caoffice.cli check-backup              check the newest backup copies (no key needed)
"""
from __future__ import annotations

import getpass
import sys
from pathlib import Path

from caoffice.security import audit_log as audit
from caoffice.security import backup
from caoffice.security import auth as security
from caoffice.core.db import session
from caoffice.security.vault import Vault, open_vault


def _boot() -> Vault:
    return open_vault()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args.pop(0) if args else "help"
    if cmd == "serve":
        from .ui.web import main as serve
        serve()
        return 0
    _boot()
    if cmd == "backup-keys":
        if not args:
            print("Give where to save the PRIVATE key, ideally a pen drive, e.g. E:\\caoffice_backup_private.pem")
            return 2
        p1 = getpass.getpass("Backup passphrase (12+ characters, write it down and keep it safe): ")
        if p1 != getpass.getpass("Again: "):
            print("Passphrases differ.")
            return 2
        pub = backup.make_backup_keys(Path(args[0]), p1)
        print(f"Public key: {pub} (stays on this PC)\nPrivate key: {args[0]} -> keep it OFF this PC.")
    elif cmd == "backup":
        from .core import jobs
        ok = jobs.nightly_backup()
        with session() as conn:
            print(conn.execute("SELECT message FROM job_runs WHERE job = 'nightly_backup' ORDER BY id DESC").fetchone()[0])
        return 0 if ok else 1
    elif cmd == "check-backup":
        from .core import jobs
        ok = jobs.morning_check()
        with session() as conn:
            print(conn.execute("SELECT message FROM job_runs WHERE job = 'backup_check' ORDER BY id DESC").fetchone()[0])
        return 0 if ok else 1
    elif cmd == "export-key":
        if not args:
            print("Give where to save the copy, e.g. E:\\master.key (a pen drive kept in the safe).")
            return 2
        from .security.vault import export_plain_key
        out = export_plain_key(Path(args[0]))
        with session() as conn:
            audit.log(conn, "cli", "KEY_EXPORT", entity_type="key", entity_id="master", new={"to": str(out)})
        print(f"Key copied to {out}. Keep it in the safe, never on this PC or in Google Drive.")
    elif cmd == "verify-backup":
        print(backup.verify_backup(Path(args[0]), Path(args[1]), getpass.getpass("Backup passphrase: ")))
    elif cmd == "restore":
        out = backup.restore_backup(Path(args[0]), Path(args[1]), getpass.getpass("Backup passphrase: "), Path(args[2]))
        print(f"Restored into {out}. Set CAOFFICE_DATA_DIR={out / 'data'} and CAOFFICE_KEY_FILE={out / 'secrets' / 'master.key'}")
    elif cmd == "verify-log":
        with session() as conn:
            ok, text = audit.verify(conn, audit.anchor_file())
        print(text)
        return 0 if ok else 1
    elif cmd == "add-partner":
        username = input("Username: ")
        name = input("Full name: ")
        pw = getpass.getpass("Password: ")
        with session() as conn:
            security.create_user(conn, username, name, "partner", pw, actor="cli", must_change=False)
        print("Partner created.")
    else:
        print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
