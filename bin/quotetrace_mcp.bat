@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "INSTALL_ROOT=%%~fI"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 "%INSTALL_ROOT%\bin\quotetrace_mcp.py" %*
    exit /b %ERRORLEVEL%
)
python "%INSTALL_ROOT%\bin\quotetrace_mcp.py" %*
exit /b %ERRORLEVEL%
