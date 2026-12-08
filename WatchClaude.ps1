param(
    [Parameter(Mandatory = $true)][int]$LauncherPid,
    [Parameter(Mandatory = $true)][long]$LauncherStart,
    [Parameter(Mandatory = $true)][ValidatePattern('^Local\\meenthropic-claude-[a-f0-9]{32}$')][string]$WatchEvent
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Windows.ps1')

$launcher = Get-Process -Id $LauncherPid
try {
    [void]$launcher.Handle
    if ($launcher.HasExited -or $launcher.StartTime.ToUniversalTime().Ticks -ne $LauncherStart) { exit 1 }
    $sessionId = $launcher.SessionId
    $package = Get-ClaudePackage
    $active = [Threading.EventWaitHandle]::OpenExisting($WatchEvent)
    try {
        $ready = [Threading.EventWaitHandle]::OpenExisting($WatchEvent + '-ready')
        try {
            [void]$ready.Set()
            $launcher.WaitForExit()
            if ($active.WaitOne(0)) {
                # AppX activation runs out-of-process and can finish just after the launcher dies.
                Stop-MeenthropicClaude $package -IncludeCowork -SessionId $sessionId | Out-Null
                Start-Sleep -Milliseconds 400
                Stop-MeenthropicClaude $package -IncludeCowork -SessionId $sessionId | Out-Null
            }
        } finally { [void]$ready.Reset(); $ready.Dispose() }
    } finally { $active.Dispose() }
} finally { $launcher.Dispose() }
