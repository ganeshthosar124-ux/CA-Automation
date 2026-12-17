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

## Milestone 4: stages 3-4 (done)

* `ai_engine/classify.py`, three tiers. Tier 1: remembered rules by UPI id, account number or party
  words (exact), then a fuzzy match on the party name (>= 90% similar). Tier 2: the local AI returns
  the spec JSON (voucher_type, suggested_ledger, confidence_score, reasoning, needs_client_query,
  draft_client_question). Below 0.85, or if it asks for a query, the line goes to Suspense. The
  voucher type is always set by code from the ledger's Tally group. Tier 3: bare UPI/IMPS/NEFT
  transfers, ATM/cash withdrawals, cash deposits and "self" lines never reach the AI. They go
  straight to Suspense with a question.
* `audit_rules/engine.py`, deterministic red flags run after every statement: 40A(3) (10k/day, 35k
  transport), 269SS/269T, 269ST, TDS (194C/J/I/H/A at the Finance Act 2025 limits, yearly or monthly
  per party), GST RCM, personal spends, duplicates within 7 days, loan EMI split, capex check. Flags
  never block the books. Staff close each one with a reason, and the reason goes to the activity log.
  They appear on the client's **Red flags** tab and next to the line under review.
* `plugins/bookkeeping/suspense.py`: open Suspense lines are grouped by UPI id or party and direction
  into one question each (Q No). The Excel sheet is protected, and only the two yellow answer
  columns can be typed in. The reply (sheet or pasted text) is matched by Q No and applies to every
  line of that question. "Remember this rule" is ticked per line when clearing.

## Milestone 5: stage 5 (done)

* `tally_connector/preflight.py`: before anything is sent, it checks that Tally answers and the
  client's company is open. Every date must be on or after the company's books-from date. Every
  ledger and voucher type must exist in the live company. The bank ledger must sit under a bank
  group, and every voucher must balance. If any check fails, nothing is posted.
* Duplicate-proof posting: each voucher carries `REMOTEID=caoffice:<company>:<idempotency key>`, so
  Tally alters it instead of adding a second copy. Each voucher also carries a `[CAO:key]` marker in
  its narration. Before posting, the tool reads the Day Book range. Lines already in Tally (for
  example after a crash half-way) are marked posted, not sent again. The downloaded import file
  uses the same keys.
* Tally's MASTERID (`LASTVCHID`) and voucher number are stored per line after a read-back. Lines
  Tally accepted but that can't be read back are reported.
* Tie-out: after posting, the bank ledger's closing balance in Tally is compared with the
  statement's closing balance to the paisa. The result is shown per statement and logged.
* New ledgers while clearing Suspense: only a partner can create one, and only under a group that
  exists in Tally. Each one is logged.

## Milestone 6: stage 6 (done)

* Passwords: Argon2id (64 MiB, 3 passes). Old scrypt hashes are upgraded at the next login. 5 wrong
  tries lock the account for 15 minutes.
* Sessions: 15 minutes without activity signs a person out (IDLE_MINUTES). There is an 8-hour
  absolute limit. Cookies are HttpOnly and SameSite=Strict, and only their hash is stored.
* Roles partner / manager / staff / viewer, with client-level access (staff see only their assigned
  clients). The activity log is hash-chained, and database triggers refuse any change or deletion.
* `security/dpapi.py`: on Windows, master.key is wrapped with DPAPI for the Windows user running the
  tool. A copied key file is useless on another PC or account. `export-key` writes the plain copy for
  the pen drive.
* `core/jobs.py`: an 11:30 PM encrypted backup to every backup folder (local plus Google Drive). Each
  backup holds a SHA-256 manifest of every file inside, and a `.sha256` file sits beside it. At 9:00
  AM a check confirms every folder has a fresh copy that matches its SHA-256. If not, partners see a
  red alert on the home page until a good backup is made.

## GST reconciliation (first version done)

`plugins/gst/`: `readers.py` (GSTR-2B JSON/Excel, GSTR-1 and GSTR-3B JSON, purchase and sales registers),
`recon.py` (matching, no AI), `service.py` (saved results, Excel), with screens in `ui/gst_routes.py`.

* Purchases: GSTR-2B against books gives matched, amount differs, probable, only in portal, only in books.
  It also lists the section 16(4) last date, the 180-day rule (Rule 37) and reverse charge.
* Sales: GSTR-1 against GSTR-3B by month and type of supply, and GSTR-1 against the sales register by
  month and by invoice.
* Amounts are whole paise, and every run proves that each document is in exactly one list.
* Sections that are not compared (imports, ISD, GSTR-1 amendments, e-commerce) are named on the screen.
* Books come from an Excel/CSV register. Reading them straight from Tally is not built.
* Tested only on made-up files in the portal's layout, not yet on a real download.

## Audit reports (first version done)

`tally_connector/books.py` reads the whole books from Tally (Export requests only) and proves that opening +
entries = Tally's own closing for every ledger. `plugins/audit/reports.py` makes 13 working papers: cash paid
(40A(3)), cash received (269ST), loans (269SS/269T, clause 31), negative cash, TDS working, journals, repeated
vouchers, balance sheet checks, parties without GSTIN/PAN, month-by-month figures, clause 44, GST ledgers and the
trial balance. Limits come from `audit_rules/engine.py`. Tested on a stand-in for Tally, not yet on real Tally.
TCS working and a clause-wise 3CD workbook are not built.

## Feature list compared with CAtool

Made by using CAtool 0.9.18 normally (its screens only). Nothing of its code or design is used.

| Feature | CA Office |
|---|---|
| Bank statement to Tally, with suspense and approval | Already there |
| Office use from several PCs, logins, encrypted backup | Already there |
| GSTR-2B against books, 16(4), Rule 37, RCM | Built (this module) |
| GSTR-1 against GSTR-3B against books | Built (this module) |
| Audit reports: trial balance, TDS/TCS working, cash limits, journal scrutiny, variance, balance sheet checks, 3CD clauses 31 and 44 | Built (`plugins/audit/`) |
| GSTR-9 / 9C working from the year's returns | Not built |
| Share accounting: contract notes to FIFO gains and vouchers | Not built |
| 26AS / AIS / TIS party-wise Excel | Not built |
| Automatic download from the income-tax and GST portals with saved passwords | Not built: needs the partner's decision |
| Emailing reports, client list import from Excel | Not built |
| PDF editor, opening old Tally data folders, phone control | Not planned |

## Next

GSTR-9/9C, 26AS/AIS reading, share accounting, then ROC, on BaseCompliancePlugin.
