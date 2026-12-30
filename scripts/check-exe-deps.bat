@echo off
setlocal
set "ROOT=%~dp0.."
set "OBJDUMP=%ROOT%\.tmp\w64\w64devkit\bin\objdump.exe"
set "EXE=%ROOT%\target\release\bold-browser.exe"
if not exist "%OBJDUMP%" (
    echo ERROR: w64devkit objdump.exe not found.
    exit /b 1
)
if not exist "%EXE%" (
    echo ERROR: release binary not found at "%EXE%".
    exit /b 1
)
"%OBJDUMP%" -p "%EXE%" | findstr /i "DLL Name"
