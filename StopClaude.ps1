Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. ([scriptblock]::Create([Meenthropic.GuardHost]::ReadScript('Windows.ps1')))

try {
    $state = Stop-MeenthropicClaude (Get-ClaudePackage) -IncludeCowork
    if ($state.DesktopRunning -or $state.CanStop) { throw 'Windows всё ещё видит процессы или службу Claude.' }
    $data = @{ Stopped = $true; Error = '' }
} catch {
    $data = @{ Stopped = $false; Error = $_.Exception.Message }
}
$data | ConvertTo-Json -Compress
