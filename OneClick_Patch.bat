@echo off
chcp 65001 >nul
python "%~dp0oneclick.py" apply --launch
if errorlevel 1 pause
