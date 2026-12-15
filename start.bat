@echo off
REM Starts CA Office: the office screen (port 8000), the Vault_Inbox folder watcher and the scheduler.
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python -m caoffice serve
