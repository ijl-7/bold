@echo off
setlocal
rem Build Bold with Rust's GNU (MinGW-w64) toolchain.
rem Uses the local w64devkit when present under .tmp\w64\w64devkit; otherwise
rem falls back to gcc/dlltool found on PATH.
set "W64=%~dp0..\.tmp\w64\w64devkit\bin"
if exist "%W64%\gcc.exe" set "PATH=%W64%;%PATH%"
cargo +stable-x86_64-pc-windows-gnu %*
exit /b %ERRORLEVEL%
