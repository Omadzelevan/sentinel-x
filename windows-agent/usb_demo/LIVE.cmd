@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Complete step 3 in START-HERE.txt first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" usb_demo\desk.py --live
if errorlevel 1 pause
