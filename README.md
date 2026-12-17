# CA Office

A tool that runs the firm's work on the office server PC, built only from free software
(Python and the free local AI Ollama). Client data stays inside the office.

**Built so far:** the secure base, plus bookkeeping (bank statement, then entries, then a suspense
list, then client answers, then clearing the suspense in Tally).
**Next modules:** GSTR-1, GSTR-2B reconciliation and 3B, TDS, ITR (Computax), MCA/ROC, audit.

## How client data is protected

| Protection | How |
|---|---|
| Nothing goes to the internet | The AI runs on this PC (Ollama). The tool refuses any AI or Tally address outside the office network. |
| Office network only | The screen answers only office PCs. The Windows firewall rule allows the local subnet only. |
| One login per person | Passwords are scrypt-hashed and must be 10 or more characters. 5 wrong tries lock the account for 15 minutes. Staff must change their temporary password on first login. |
| Maker-checker | **Staff** upload, classify and prepare. Only a **partner** approves, posts to Tally or clears Suspense. Approved lines are locked. |
| Encrypted files | Every statement and answer sheet is stored encrypted. Files dropped in `Vault_Inbox` are deleted once encrypted. Dropbox folders are only read, never changed. Statement PDF passwords are encrypted too. |
| Tamper-proof activity log | Every action records who, what, when and from which PC. The entries are chained with a secret key, so editing the database by hand shows up in the log check. |
| Encrypted backups | Every night at 11:30 PM to every backup folder (local disk and Google Drive), keeping the last 30. They can only be opened with the backup private key and passphrase, which are kept **off** the server. |
| Browser hardening | CSRF tokens on every form, strict security headers, and no caching of client pages. |

Also recommended: turn on **BitLocker** on the server PC's drive (Windows Pro, free).

## Setup on the server PC (one time)

1. Install **Python 3.12+** (python.org; tick "Add to PATH"), **Ollama** (ollama.com).
2. Copy this folder to `D:\CAOffice`, then right-click `setup.bat` and choose *Run as administrator*.
3. Copy the master key to a pen drive and keep it in the safe:
   `.venv\Scripts\python -m caoffice export-key E:\master.key`
   (On the PC the key file itself is locked by Windows to this Windows user, so a copied file is useless.)
4. Create the backup key, with the private half on the pen drive:
   `.venv\Scripts\python -m caoffice backup-keys E:\caoffice_backup_private.pem`
5. In TallyPrime, go to F1 > Settings > Connectivity and set *TallyPrime acts as* to **Both**, port **9000**.
6. Double-click `start.bat`. On the server PC, open https://localhost:8000 and create the partner login.
   Add staff from **Users, log & backup**. Other PCs open `https://<server-pc-name>:8000`. The first time, each staff PC downloads `https://<server-pc-name>:8000/office-cert.crt`, opens it, and installs it under "Trusted Root Certification Authorities", so the browser trusts the office server. Since the December 2026 audit fix this is a plain certificate for the office server only (it cannot vouch for any other website). After updating, remove the old "CA Office" certificate from each staff PC (certmgr.msc > Trusted Root Certification Authorities) and install the new one.

## Daily use

* **Statements come in three ways:**
  - Staff save them in `Vault_Inbox\<Client code>\Bank_Statements\`. If the client has several banks,
    use one sub-folder per bank, named exactly as the bank ledger in Tally. Each file is taken within
    seconds, encrypted, and the plain copy is deleted. Files the tool can't take move to
    `Vault_Inbox\_needs_staff\` with a note saying why.
  - The client's Dropbox folder, set in the client settings, is checked every 10 minutes and only read.
  - Upload on the client page.
* Password-protected PDFs wait under **Files waiting** until someone types the password. It can be
  remembered for that client, stored encrypted. Excel/CSV files with unusual columns get a
  **Map columns** screen, and the map is reused for that bank account every month.
* **Balance gate:** opening + credits - debits must equal closing to the paisa, and every line's running
  balance must follow from the line before. If not, the statement goes **ON HOLD**: its lines don't reach
  the AI or Tally. The screen shows the exact page and row. Staff correct the line with a reason and
  click *Check again*. A partner or manager can accept a statement with no balance column, with a written reason.
* The tool reads every line and checks it against the bank's running balance. It then proposes
  ledgers from the client's past Tally entries first and the local AI second. Anything unclear
  goes to Suspense; nothing is guessed.
* **Red flags:** cash over the 40A(3)/269ST limits, possible missed TDS, reverse charge, personal
  spends, duplicates, EMIs and large asset purchases are listed on the **Red flags** tab. Each one is
  closed with a reason, which is kept in the activity log.
* **Partner** reviews the lines (yellow = large amount or low confidence), approves them, and
  posts to Tally or downloads a Tally import file.
* **Suspense:** repeated payments to the same party become one question. Download the question sheet, send it on WhatsApp or email, then upload the
  filled sheet or paste the reply. The AI matches the answers to ledgers, and the partner ticks
  and clears them in Tally.

## Commands

```
python -m caoffice serve                          start the screen
python -m caoffice backup                         backup now
python -m caoffice check-backup                   check the newest copies match their SHA-256
python -m caoffice export-key E:\master.key       plain key copy for the pen drive
python -m caoffice verify-backup FILE KEYFILE     check a backup opens
python -m caoffice restore FILE KEYFILE FOLDER    restore into an empty folder
python -m caoffice verify-log                     check the activity log
python -m pytest                                  tests (fake Tally, fake AI, temporary data)
```

## Not yet tried for real

* Posting to Tally over port 9000 has been tested only against a fake Tally. The import-file route
  worked on real Tally with the HDFC demo.
* Bank profiles for ICICI, SBI, Axis, Kotak, Yes, IndusInd, PNB and BoB are built from their usual column
  names but haven't been tried on real statements from those banks yet. If a statement doesn't read,
  *Map columns* covers it, and the balance gate stops any misreading.
* Scanned statements are read by the local vision model. No separate OCR is installed.
