Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$automation = [System.Management.Automation.PowerShell].Assembly.Location
$icon = Join-Path $root 'assets\meenthropic.ico'
$output = Join-Path $root 'meenthropic.exe'
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 "/reference:$automation" "/win32icon:$icon" "/out:$output" (Join-Path $PSScriptRoot 'Program.cs')
exit $LASTEXITCODE
