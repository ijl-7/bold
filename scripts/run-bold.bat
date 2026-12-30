@echo off
rem Launches the built Bold browser executable (bundled copy or Cargo release output).
setlocal
set "ROOT=%~dp0.."
if exist "%ROOT%\bold-browser.exe" (
    start "" "%ROOT%\bold-browser.exe" %*
) else if exist "%ROOT%\target\release\bold-browser.exe" (
    start "" "%ROOT%\target\release\bold-browser.exe" %*
) else (
    echo Bold has not been built yet. Run: scripts\build-gnu.bat build --release --bin bold-browser
    pause
    exit /b 1
)
endlocal
