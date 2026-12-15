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

## Gaps against the spec, closed one milestone at a time

2. **Database:** move to SQLCipher (an encrypted database file). Add the `financial_years`, `documents`,
   `audit_flags`, `client_queries` and `approval_batches` tables, a Manager role, assigning clients to
   staff, and old/new values plus a reason in the activity log.
3. **Stages 1-2:** a Watchdog folder watcher on `Vault_Inbox/<Client_Code>/Bank_Statements/`, a prompt
   for PDF passwords, a parser registry for 9 banks plus a column-mapping screen, `value_date` and
   source page/row on every line, and a HALT when the balances don't tie to the paisa (today the
   tool only flags it).
4. **Stages 3-4:** a confidence gate of 0.85 (today 0.75), an ambiguous-narration rule, the full AI
   JSON (with a draft client question), the 9 red flags, grouped client questions, a locked Excel
   sheet, and a "Remember this rule" tick box.
5. **Stage 5:** a pre-flight check of the Tally company and year, ledger creation only with partner
   approval, an idempotency key in each voucher, MASTERID storage, and a bank-balance tie-out with Tally.
6. **Stage 6:** Argon2id passwords, a 15-minute idle timeout, client-level access, a log that cannot be
   changed or deleted, the key protected by Windows DPAPI, and an 11:30 PM backup with a SHA-256
   manifest and a morning alert if it failed.
