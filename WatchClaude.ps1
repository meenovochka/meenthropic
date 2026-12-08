param(
    [Parameter(Mandatory = $true)][int]$LauncherPid,
    [Parameter(Mandatory = $true)][long]$LauncherStart,
    [int]$EnginePid,
    [long]$EngineStart,
    [Parameter(Mandatory = $true)][ValidatePattern('^Local\\meenthropic-claude-[a-f0-9]{32}$')][string]$WatchEvent
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Windows.ps1')
. (Join-Path $PSScriptRoot 'NetworkPolicy.ps1')

$launcher = Get-Process -Id $LauncherPid
$engine = $null
$mutex = $null
$lease = $null
$sessionOwned = $false
try {
    [void]$launcher.Handle
    if ($launcher.HasExited -or $launcher.StartTime.ToUniversalTime().Ticks -ne $LauncherStart) { exit 1 }
    $sessionId = $launcher.SessionId
    $package = Get-ClaudePackage
    if ($EnginePid) {
        $engine = Get-Process -Id $EnginePid
        [void]$engine.Handle
        if ($engine.HasExited -or $engine.StartTime.ToUniversalTime().Ticks -ne $EngineStart -or
            $engine.Path -ne (Join-Path $PSScriptRoot 'bin\meenthropic-network.exe')) { exit 1 }
        $mutex = [Threading.Mutex]::new($false, 'Global\meenthropic-native-session')
        try { $sessionOwned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $sessionOwned = $true }
        if (-not $sessionOwned) { exit 1 }
        $lease = [Threading.EventWaitHandle]::new($true, 'ManualReset', (Get-GuardObjectName $WatchEvent 'lease'))
    }
    $active = [Threading.EventWaitHandle]::OpenExisting($WatchEvent)
    try {
        $ready = [Threading.EventWaitHandle]::OpenExisting($WatchEvent + '-ready')
        try {
            [void]$ready.Set()
            if ($engine) {
                while (-not $launcher.WaitForExit(250) -and -not $engine.HasExited) { }
            } else { $launcher.WaitForExit() }
            if ($active.WaitOne(0)) {
                if ($engine) { Stop-NamedClaudeJob (Get-GuardObjectName $WatchEvent 'job') }
                # AppX activation runs out-of-process and can finish just after the launcher dies.
                Stop-MeenthropicClaude $package -IncludeCowork -SessionId $sessionId | Out-Null
                Start-Sleep -Milliseconds 400
                Stop-MeenthropicClaude $package -IncludeCowork -SessionId $sessionId | Out-Null
            }
            if ($engine) {
                # Release waits for an in-flight Arm and rechecks clients before lifting the firewall.
                for ($attempt = 0; $attempt -lt 3; $attempt++) {
                    $state = & (Join-Path $PSScriptRoot 'Guard.ps1') -Action Release -Recovery
                    if ($state.Verified -and -not $state.HasRules) { break }
                    Start-Sleep -Milliseconds 500
                }
            }
        } finally { [void]$ready.Reset(); $ready.Dispose() }
    } finally { $active.Dispose() }
} finally {
    if ($lease) { $lease.Dispose() }
    if ($sessionOwned) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
    if ($engine) { $engine.Dispose() }
    $launcher.Dispose()
}
