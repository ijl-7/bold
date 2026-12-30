@echo off
echo W64=%~dp0..\.tmp\w64\w64devkit\bin
set "PATH=%~dp0..\.tmp\w64\w64devkit\bin;%PATH%"
where.exe dlltool.exe
where.exe gcc.exe
where.exe ld.exe
