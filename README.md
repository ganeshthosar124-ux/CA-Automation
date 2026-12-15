# CA Office

A tool that runs the firm's work on the office server PC, built only from free software
(Python, the free local AI Ollama, and n8n). Client data stays inside the office.

**Built so far:** the secure base, plus bookkeeping (bank statement, then entries, then a suspense
list, then client answers, then clearing the suspense in Tally).
**Next modules:** GSTR-1, GSTR-2B reconciliation and 3B, TDS, ITR (Computax), MCA/ROC, audit.

## How client data is protected

| Protection | How |
|---|---|
| Nothing goes to the internet | The AI runs on this PC (Ollama). The tool refuses any AI or Tally address outside the office network. |
| Office network only | The screen answers only office PCs. The Windows firewall rule allows the local subnet only. n8n listens on this PC only. |
| One login per person | Passwords are scrypt-hashed and must be 10 or more characters. 5 wrong tries lock the account for 15 minutes. Staff must change their temporary password on first login. |
| Maker-checker | **Staff** upload, classify and prepare. Only a **partner** approves, posts to Tally or clears Suspense. Approved lines are locked. |
| Encrypted files | Every statement and answer sheet is stored encrypted. Files dropped in the Inbox are deleted once encrypted. Statement PDF passwords are encrypted too. |
| Tamper-proof activity log | Every action records who, what, when and from which PC. The entries are chained with a secret key, so editing the database by hand shows up in the log check. |
| Encrypted backups | Nightly at 9 PM (n8n) to every backup folder, keeping the last 30. They can only be opened with the backup private key and passphrase, which are kept **off** the server. |
| Browser hardening | CSRF tokens on every form, strict security headers, and no caching of client pages. |

Also recommended: turn on **BitLocker** on the server PC's drive (Windows Pro, free).

## Setup on the server PC (one time)

1. Install **Python 3.12+** (python.org; tick "Add to PATH"), **Ollama** (ollama.com) and
   **Node.js 22+** (nodejs.org, for n8n).
2. Copy this folder to `D:\CAOffice`, then right-click `setup.bat` and choose *Run as administrator*.
3. Copy `secrets\master.key` to a pen drive and keep it in the safe.
4. Create the backup key, with the private half on the pen drive:
   `.venv\Scripts\python -m caoffice backup-keys E:\caoffice_backup_private.pem`
5. In TallyPrime, go to F1 > Settings > Connectivity and set *TallyPrime acts as* to **Both**, port **9000**.
6. Double-click `start.bat`. On the server PC, open http://localhost:8000 and create the partner login.
   Add staff from **Users, log & backup**. Other PCs open `http://<server-pc-name>:8000`.
7. n8n opens at http://localhost:5678. Import the 3 files in the `n8n` folder and switch them on.

## Daily use

* **Staff** save a client's statement in `Inbox\<Client name exactly as in the list>\`.
  Put the bank name in the file name if the client has more than one bank.
  n8n hands each file to the tool. Files the tool can't handle move to `Inbox\_needs_staff`.
  Staff can also upload on the client page.
* The tool reads every line and checks it against the bank's running balance. It then proposes
  ledgers from the client's past Tally entries first and the local AI second. Anything unclear
  goes to Suspense; nothing is guessed.
* **Partner** reviews the lines (yellow = large amount or low confidence), approves them, and
  posts to Tally or downloads a Tally import file.
* **Suspense:** download the question sheet, send it on WhatsApp or email, then upload the
  filled sheet or paste the reply. The AI matches the answers to ledgers, and the partner ticks
  and clears them in Tally.

## Commands

```
python -m caoffice serve                          start the screen
python -m caoffice backup                         backup now
python -m caoffice verify-backup FILE KEYFILE     check a backup opens
python -m caoffice restore FILE KEYFILE FOLDER    restore into an empty folder
python -m caoffice verify-log                     check the activity log
python -m pytest                                  tests (fake Tally, fake AI, temporary data)
```

## Not yet tried for real

* n8n flow files follow n8n's formats but haven't been imported into a running n8n yet.
  The Inbox flow needs n8n's Local File Trigger, which `start.bat` enables.
* Tally posting over port 9000 is tested only against a fake Tally. The import-file route was
  tried on real Tally with the HDFC demo.
* Local AI accuracy on your clients' narrations hasn't been measured yet.
