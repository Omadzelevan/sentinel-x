@echo off
cd /d "%~dp0"
py -3 usb_demo\desk.py
if errorlevel 1 pause
