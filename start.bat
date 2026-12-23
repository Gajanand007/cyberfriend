@echo off
cd /d "%~dp0"
py -3 --version >nul 2>&1 && (py -3 serve.py & goto end)
python --version >nul 2>&1 && (python serve.py & goto end)
echo Python was not found, so the app opens as a file instead. It works the same way.
start "" "%~dp0index.html"
:end
pause
