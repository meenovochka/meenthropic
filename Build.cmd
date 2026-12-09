@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not exist bin mkdir bin
go build -trimpath -tags ts_omit_logtail -o "bin\meenthropic-network.exe" ./cmd/native
set "MEENTHROPIC_BUILD_EXIT=%ERRORLEVEL%"
popd
exit /b %MEENTHROPIC_BUILD_EXIT%
