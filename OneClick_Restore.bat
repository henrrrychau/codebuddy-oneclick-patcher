@echo off
chcp 65001 >nul
python "%~dp0oneclick.py" rollback
if errorlevel 1 pause
