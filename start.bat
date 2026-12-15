@echo off
REM Starts CA Office (office screen on port 8000) and n8n (automation, this PC only).
cd /d "%~dp0"
call .venv\Scripts\activate.bat
set /p CAOFFICE_API_KEY=<secrets\api.key
set CAOFFICE_INBOX=%~dp0Inbox
REM n8n: listen on this PC only, no telemetry, file access limited to the Inbox, Execute Command stays disabled.
set N8N_LISTEN_ADDRESS=127.0.0.1
set N8N_HOST=127.0.0.1
set N8N_DIAGNOSTICS_ENABLED=false
set N8N_PERSONALIZATION_ENABLED=false
set N8N_VERSION_NOTIFICATIONS_ENABLED=false
set N8N_TEMPLATES_ENABLED=false
set N8N_BLOCK_ENV_ACCESS_IN_NODE=false
set N8N_RESTRICT_FILE_ACCESS_TO=%~dp0Inbox
set NODES_EXCLUDE=["n8n-nodes-base.executeCommand"]
start "n8n" cmd /c npx --yes n8n
python -m caoffice serve
