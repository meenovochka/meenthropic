@echo off
if not exist "%~dp0meenthropic.exe" (
    echo Run Build.cmd first.
    exit /b 1
)
start "" "%~dp0meenthropic.exe"
