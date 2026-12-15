@echo off
REM CA Office - one-time setup on the SERVER PC. Right-click > Run as administrator.
cd /d "%~dp0"
echo === 1/6 Python packages (private copy in .venv) ===
if not exist .venv ( py -3 -m venv .venv || python -m venv .venv )
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip >nul
pip install -r requirements.txt || goto :fail

echo === 2/6 Folders ===
if not exist data mkdir data
if not exist secrets mkdir secrets
if not exist Vault_Inbox mkdir Vault_Inbox
if not exist backups mkdir backups
if not exist .env copy .env.example .env >nul

echo === 3/6 Lock the secrets folder (only Administrators and SYSTEM) ===
icacls secrets /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "%USERNAME%:(OI)(CI)F" >nul
icacls data /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "%USERNAME%:(OI)(CI)F" >nul

echo === 4/6 Windows firewall: office network only, port 8000 ===
netsh advfirewall firewall delete rule name="CA Office" >nul 2>&1
netsh advfirewall firewall add rule name="CA Office" dir=in action=allow protocol=TCP localport=8000 remoteip=localsubnet >nul

echo === 5/6 Local AI models (free, runs on this PC). Needs Ollama from ollama.com ===
where ollama >nul 2>&1 && ( ollama pull qwen2.5:7b & ollama pull qwen2.5vl:7b ) || echo   Ollama not found: install it from https://ollama.com and run setup again.

echo === 6/6 Encryption key ===
python -c "from caoffice.security.vault import load_or_create_key; load_or_create_key()"
echo === HTTPS certificate for the office network (trusted on this PC) ===
python -c "from caoffice.security.tls import ensure_certificate; ensure_certificate()"
certutil -addstore -f Root secrets\tls\office-cert.pem >nul

echo.
echo Done. Next:
echo   1. Plug in the pen drive, then run:  .venv\Scripts\python -m caoffice export-key E:\master.key   (keep it in the safe)
echo   2. Then run:  .venv\Scripts\python -m caoffice backup-keys E:\caoffice_backup_private.pem
echo   3. Double-click start.bat, open https://localhost:8000 on THIS PC and create the partner login.
pause
exit /b 0
:fail
echo Setup failed. Send a screenshot of this window.
pause
exit /b 1
