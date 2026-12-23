@echo off
rem Opens Cyberfriend in its own window. It uses Microsoft Edge or Chrome without the browser bars.
setlocal DisableDelayedExpansion
if not exist "%~dp0index.html" goto inzip
if not exist "%~dp0js\ui\app.js" goto inzip
set "PAGE=%~dp0index.html"
set "PAGE=%PAGE:\=/%"
rem A folder name with # or % does not work in a page address, so the page opens in the normal browser then.
echo "%PAGE%"| findstr "# %%" >nul && goto browser
set "APP=%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
if exist "%APP%" goto open
set "APP=%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"
if exist "%APP%" goto open
set "APP=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if exist "%APP%" goto open
set "APP=%LocalAppData%\Google\Chrome\Application\chrome.exe"
if exist "%APP%" goto open
goto browser
:open
start "" "%APP%" --app="file:///%PAGE%" --window-size=1280,860
exit /b
:browser
start "" "%~dp0index.html"
exit /b
:inzip
echo Cyberfriend is still inside the ZIP file, so it cannot open.
echo.
echo 1. Close this window.
echo 2. Right-click the ZIP file and choose Extract All.
echo 3. Open the new folder and double-click "Open-Cyberfriend-Windows".
echo.
pause
