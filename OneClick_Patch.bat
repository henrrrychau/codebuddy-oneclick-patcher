@echo off
chcp 65001 >nul
set "CODEBUDDY_REMOTE_CONFIG_DISABLED="
set "CODEBUDDY_BASE_URL="
set "CBC_SANDBOX_APPROVAL_TIMEOUT_MS="
set "ELECTRON_RUN_AS_NODE="
set "NODE_OPTIONS="
python "%~dp0oneclick.py" apply --launch
if errorlevel 1 pause
