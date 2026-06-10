@echo off
:: Automatically resolve and switch to the exact directory where this batch file lives
cd /d "%~dp0"

:: Check if the executable is in the current root folder or inside the standard dist directory
if exist link_auditor.exe (
    link_auditor.exe -h
) else if exist dist\link_auditor.exe (
    cd dist
    link_auditor.exe -h
) else (
    echo [!] Critical Error: link_auditor.exe could not be found in this environment.
    echo Please compile the script or ensure the .exe file is placed in this directory.
)

echo.
echo ================================================================================
echo [+] Tool loaded. You can now type your commands below:
echo ================================================================================
echo.

:: Keeps the command prompt persistent so users can execute commands natively
cmd /k