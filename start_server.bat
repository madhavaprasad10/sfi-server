@echo off
echo Starting SmartFileGuard Central Server...
set FLASK_APP=central_server.py
python central_server.py
pause
