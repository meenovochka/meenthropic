param([Parameter(Mandatory = $true)][string]$Result)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Windows.ps1')

try {
    $state = Stop-MeenthropicClaude (Get-ClaudePackage) -IncludeCowork
    if ($state.DesktopRunning -or $state.CanStop) { throw 'Windows всё ещё видит процессы или службу Claude.' }
    $data = @{ Stopped = $true; Error = '' }
} catch {
    $data = @{ Stopped = $false; Error = $_.Exception.Message }
}
[IO.File]::WriteAllText($Result, ($data | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
