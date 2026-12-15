# CA Office: folder blueprint (Milestone 1)

Built to Ganesh's master spec. Package `caoffice/`:

| Folder | Holds | Spec stages |
|---|---|---|
| `core/` | settings (`config.py`), database (`db.py`), plugin interface (`plugin.py`: `BaseCompliancePlugin`, registry) | shared core |
| `parsers/` | bank statement readers (Excel, CSV, text PDF, scanned via local AI) and the running-balance checks | 2 |
| `ai_engine/` | Ollama client (refuses non-local addresses) and the rules + AI ledger classifier | 3 |
| `audit_rules/` | statutory red-flag engine (40A(3), 269SS/T, 269ST, TDS, RCM, drawings, duplicates, EMI, capex) | 3 (milestone 4) |
| `tally_connector/` | TallyPrime XML client: ledgers, past vouchers, voucher import | 5 |
| `security/` | logins and roles (`auth.py`), file encryption (`vault.py`), keyed hash-chained log (`audit_log.py`), encrypted backups (`backup.py`) | 6 |
| `plugins/bookkeeping/` | Module 1 workflow and suspense loop. GST, TDS, ITR and ROC are added here later as `plugins/gst/` and so on | 1-5 |
| `ui/` | office screen (FastAPI + Jinja2) and its templates | 5 |
| `cli.py` | server commands: serve, backup, verify-backup, restore, verify-log | 6 |
| `tests/` | runs against a fake Tally and a fake AI, with temporary data | all |

## Milestone 2: database (done)

`core/db.py`: a single **SQLCipher** file (AES-256). Its key is derived from the master key, so a copied
`caoffice.db` can't be opened anywhere else. An old unencrypted file is moved aside automatically and
its logins are carried over.

| Stage | Tables |
|---|---|
| masters (all modules) | `clients` (auto code C001..., entity type, PAN/GSTIN/TAN/CIN), `financial_years` (Apr-Mar, created automatically), `bank_accounts`, `ledgers` (with GSTIN and opening balance) |
| 1 Ingestion | `documents` (SHA-256 per client blocks duplicates, status received/needs_password/parsed/halted/failed, who and when) |
| 2 Parsing | `statements` (totals, gate passed/halted), `statement_issues` (exact page/row) |
| 3 Classification | `transactions` (value date, source page/row, idempotency key, AI question), `audit_flags`, `rules` (counterparty memory) |
| 4 Client queries | `client_queries` (grouped by counterparty, "remember rule"), `client_query_items` |
| 5 Approval and Tally | `approval_batches` (draft, ready_for_review, approved, posted, with the tie-out result), plus Tally MASTERID and voucher number on each transaction |
| 6 Security | `users` (partner/manager/staff/viewer), `user_clients` (client-level access), `sessions` (last seen, for the idle timeout), `audit_logs` (who, action, entity, old/new value, reason, keyed hash chain; triggers refuse UPDATE/DELETE) |
| plugins and jobs | `plugins_installed`, `job_runs` (nightly backup result for the morning alert) |

The idempotency key is SHA-256 of client + bank account + date + amount + ref, plus the running balance.
This keeps two same-day lines with the same amount and no reference apart.

## Milestone 3: stages 1-2 (done)

* `core/inbox.py`: a live Watchdog watcher on `Vault_Inbox/<Client_Code>/Bank_Statements/[<bank ledger>/]`.
  It waits for the copy to finish, refuses duplicates by SHA-256, encrypts the file into the vault, deletes
  the plain copy, and moves problem files to `_needs_staff` with the reason. It also scans for files
  dropped while the tool was off. Dropbox folders are scanned read-only every 10 minutes by APScheduler.
* Password-protected PDFs: kept with status `needs_password`, and staff type the password on screen.
  The password can be remembered (encrypted). Plain passwords are never stored.
* `parsers/banks.py`: a registry of 9 banks (detected by IFSC prefix, name, file name or ledger name),
  plus a generic reader and a column-mapping screen saved per bank account.
* Readers: text PDF (exact, checks the bank's printed summary), pdfplumber tables (page and row of each
  line), Excel/CSV (multi-line and merged-cell narrations joined, repeated headers after page breaks
  skipped), and the local AI vision model for scans (rendered with PyMuPDF).
* `parsers/verify.py`: the zero-tolerance gate in whole paise. On failure the statement is HALTED, with
  exact page/row issues, and staff fix lines with a reason (logged old/new). *Check again* releases it;
  partner/manager override needs a written reason.
* n8n removed. The tool now runs its own watcher and scheduler.

## Gaps against the spec, closed one milestone at a time

4. **Stages 3-4:** a confidence gate of 0.85 (today 0.75), an ambiguous-narration rule, the full AI
   JSON (with a draft client question), the 9 red flags, grouped client questions, a locked Excel
   sheet, and a "Remember this rule" tick box.
5. **Stage 5:** a pre-flight check of the Tally company and year, ledger creation only with partner
   approval, an idempotency key in each voucher, MASTERID storage, and a bank-balance tie-out with Tally.
6. **Stage 6:** Argon2id passwords, a 15-minute idle timeout, client-level access, a log that cannot be
   changed or deleted, the key protected by Windows DPAPI, and an 11:30 PM backup with a SHA-256
   manifest and a morning alert if it failed.
