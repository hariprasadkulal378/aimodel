@echo off
cd /d "%~dp0.."
if not exist .venv (call scripts\setup.bat)
call .venv\Scripts\activate.bat
start "Cyber Threat API" cmd /k "cd /d %CD% && set PYTHONPATH=%CD%\backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
start "Cyber Threat UI" cmd /k "cd /d %CD%\frontend && npm run dev -- --host 127.0.0.1"
