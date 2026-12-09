@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not exist bin mkdir bin
set "GOOS=windows"
set "GOARCH=amd64"
set "CGO_ENABLED=0"
go build -trimpath -tags ts_omit_logtail -ldflags=-H=windowsgui -o "bin\meenthropic-network.exe" ./cmd/native
if errorlevel 1 goto done
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0launcher\BuildLauncher.ps1"
:done
set "MEENTHROPIC_BUILD_EXIT=%ERRORLEVEL%"
popd
exit /b %MEENTHROPIC_BUILD_EXIT%
