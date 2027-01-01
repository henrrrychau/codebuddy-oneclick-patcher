@echo off
chcp 65001 >nul
set "CODEBUDDY_REMOTE_CONFIG_DISABLED="
set "CBC_SANDBOX_APPROVAL_TIMEOUT_MS="
python "%~dp0oneclick.py" apply --launch
if errorlevel 1 pause
