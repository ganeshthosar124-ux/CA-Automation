"""Scheduled jobs: 11:30 PM encrypted backup and the morning backup check.

Each run is written to job_runs (shown on the home page) and to the activity log. If the night's
backup failed, or a copy is missing/damaged in the morning, partners see a red alert on the home
page until a good backup is made.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from ..security import audit_log as audit
from ..security import backup
from .db import session


def _record(job: str, started: datetime, ok: bool, message: str) -> None:
    with session() as conn:
        conn.execute("INSERT INTO job_runs (job, started_at, finished_at, ok, message) VALUES (?, ?, ?, ?, ?)",
                     (job, started.isoformat(timespec="seconds"), datetime.now().isoformat(timespec="seconds"),
                      int(ok), message[:2000]))
        audit.log(conn, "scheduler", job.upper(), entity_type="job", entity_id=job, new={"ok": ok, "message": message[:500]})


def nightly_backup() -> bool:
    started = datetime.now()
    try:
        written = backup.make_backup()
        with session() as conn:
            audit.write_anchor(conn)
        _record("nightly_backup", started, True, "Saved to " + "; ".join(str(p.parent) for p in written))
        return True
    except Exception as exc:          # recorded, never crashes the scheduler
        _record("nightly_backup", started, False, str(exc))
        return False


def morning_check() -> bool:
    started = datetime.now()
    problems = backup.check_latest()
    with session() as conn:
        last = conn.execute("SELECT * FROM job_runs WHERE job = 'nightly_backup' ORDER BY id DESC LIMIT 1").fetchone()
    if last is None:
        problems.insert(0, "The nightly backup has never run.")
    elif not last["ok"]:
        problems.insert(0, f"Last night's backup FAILED: {last['message']}")
    elif datetime.fromisoformat(last["started_at"]) < started - timedelta(hours=26):
        problems.insert(0, f"No backup since {last['started_at'][:16]}. Was the PC switched off at night?")
    ok = not problems
    _record("backup_check", started, ok, "All backup copies are present and match their SHA-256." if ok
            else " | ".join(problems))
    return ok


def current_alert(conn) -> str | None:
    """Text of the red home-page alert, or None when the latest backup check / backup is good."""
    check = conn.execute("SELECT * FROM job_runs WHERE job = 'backup_check' ORDER BY id DESC LIMIT 1").fetchone()
    last_backup = conn.execute("SELECT * FROM job_runs WHERE job = 'nightly_backup' ORDER BY id DESC LIMIT 1").fetchone()
    if last_backup is not None and not last_backup["ok"]:
        return f"Backup failed on {last_backup['started_at'][:16]}: {last_backup['message']}"
    if check is not None and not check["ok"]:
        if last_backup is not None and last_backup["ok"] and last_backup["started_at"] > check["started_at"]:
            return None          # a good backup was made after the failed check
        return f"Backup check {check['started_at'][:16]}: {check['message']}"
    return None


def schedule(scheduler) -> None:
    from .config import settings

    bh, bm = (int(x) for x in settings.backup_time.split(":"))
    ch, cm = (int(x) for x in settings.backup_check_time.split(":"))
    scheduler.add_job(nightly_backup, "cron", hour=bh, minute=bm, id="nightly_backup",
                      max_instances=1, coalesce=True, misfire_grace_time=3 * 3600)
    scheduler.add_job(morning_check, "cron", hour=ch, minute=cm, id="backup_check",
                      max_instances=1, coalesce=True, misfire_grace_time=6 * 3600)
