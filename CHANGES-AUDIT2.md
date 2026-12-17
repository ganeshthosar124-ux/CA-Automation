# Changes after the 16 December 2026 audit

Base: the trial copy `CAOffice-shan-trial.zip` (commit abb8d83). Each fix is one commit, has a test in
`tests/test_audit2_fixes.py` (S4's test is in `tests/test_web.py`), and the full suite was run after each.
Final run: **106 passed** (the trial copy had 89). On the trial copy the new tests fail, apart from two
"guard" tests that check a fix did not break what already worked. The four tests from the audit that
proved the bugs (`ca-office-code-audit/repro-tests`) now fail on this code, because the bugs are gone.

## A1. Bank charges rule no longer takes client payments
`ai_engine/classify.py`
- The "charges" rule now skips any line that names a party (UPI id, IFSC code or UPI name).
- On a credit it applies only when the narration is a reversal or refund (e.g. "RVSL EDC RENTAL").
- A client's own party rule wins over it.
- Lines it does catch get confidence 0.8, so a person checks them, instead of 0.95.

## A2, A6, A11. Held statements and corrected re-uploads
`plugins/bookkeeping/workflow.py`, `core/db.py`, `statement.html`, `client.html`
- Lines of a held (halted) statement get no duplicate key until the statement is released, so a
  corrected file for the same period brings in every line.
- When a corrected statement passes the check, a held statement of the same account wholly inside its
  period is marked "Replaced by a corrected statement"; its lines can no longer be fixed, re-checked or accepted.
- Keys are given out on release; a line that already exists elsewhere is marked duplicate then.
- A held statement that overlapped an earlier one now keeps all its lines, so "Check again" can pass (A6).
- Fixing a line no longer sets a key, so it can't clash with another statement's line (A11).
- The database is migrated on start: new columns are added and keys on held lines are cleared.

## A3. "Approve confident" and approving your own work
`workflow.py`, `ui/web.py`, `client.html`, `core/config.py`, `.env.example`
- Bulk approval (button now "Approve lines matched by past entries") takes only lines matched by a
  learned rule, not in Suspense, not the small-UPI policy, and with no open audit flag. Only those are pre-ticked.
- The person who set a line's ledger can't approve that line. This is on by default
  (`SECOND_PERSON_APPROVAL=1`); a one-person office can set it to 0 in `.env`.

## A4 (old H6). "Accept anyway" needs a second person
`workflow.py`, `ui/web.py`, `statement.html`
- A held statement that has a balance column (so the difference is real) needs two different
  approvers: the first records the request and reason, a second person releases it.
- A statement with no balance column can still be accepted by one partner or manager.

## A5. Own-bank transfers
`workflow.py`
- The second bank's line is marked posted only after Tally has accepted the Contra voucher from the
  first line. If Tally refuses it, the line stays unposted with a note saying what it waits for.

## S4. "Check again", "Accept" and "Ask AI again" no longer lock the database
`ui/web.py`
- These save first, then run the AI on a fresh connection, as uploads already did.

## S1. Office certificate
`security/tls.py`, `README.md`
- The certificate is now a plain server certificate (not an authority), so its key can't be used to
  fake other websites. An old authority certificate is replaced automatically on next start.
- **Action on each staff PC:** remove the old "CA Office" certificate from Trusted Root and trust the
  new one, as the README now says. Not yet tried on Windows and Chrome.

## S2. Nightly backup
`security/backup.py`
- The backup zip is now encrypted as it is written, so the plain master key is never written to the
  temp folder. Backup file format is unchanged, so old backups still restore.

## T1. New ledger names
`tally_connector/client.py`, `workflow.py`
- A new ledger name with a double quote or a control character is refused with a message; the
  name attribute is now quoted safely. Names with & or < still work.

## Still open
- T2/H1: never run against a real TallyPrime company. Needs a test company on the office PC.
- T3 (H3-H5): GST split on bank charges, bill-wise allocation, bank reconciliation date.
- G1-G4: the GST code is on a branch that is not in this copy.
- Not changed this round: A7-A10, A12, A13, S3, S5-S8, T4, H7, H8. S9 (public repository) is a setting on GitHub.
