$ErrorActionPreference = 'Stop'
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'Windows.ps1')

$temp = Join-Path ([IO.Path]::GetTempPath()) ('meenthropic-lifecycle-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
$fixtureFiles = @('owner.ps1', 'root.ps1', 'child.ps1', 'WatchClaude.ps1', 'Windows.ps1', 'NetworkPolicy.ps1', 'Guard.ps1', 'job-ready', 'spawn', 'child', 'grandchild', 'observed', 'job-stopped', 'recovered')
$mockBin = Join-Path $temp 'bin'
$mockEnginePath = Join-Path $mockBin 'meenthropic-network.exe'
$shell = Join-Path $PSHOME 'powershell.exe'
$testProcesses = [Collections.Generic.List[Diagnostics.Process]]::new()

function Wait-ForTestMarker([string]$Name) {
    $path = Join-Path $temp $Name
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 12) {
        if ([IO.File]::Exists($path) -and (Get-Item -LiteralPath $path).Length -gt 0) { return [IO.File]::ReadAllText($path) }
        Start-Sleep -Milliseconds 50
    }
    throw "Test marker did not arrive: $Name"
}

function Start-TestProcess([string[]]$Arguments) {
    $process = Start-Process -FilePath $shell -ArgumentList $Arguments -WindowStyle Hidden -PassThru
    $testProcesses.Add($process)
    return $process
}

try {
    @'
param([string]$AppRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $AppRoot 'Windows.ps1')
Import-MeenthropicWindows
$job = [Meenthropic.ClaudeJob]::new()
$rootScript = Quote-MeenthropicArgument (Join-Path $PSScriptRoot 'root.ps1')
$root = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList "-NoProfile -File $rootScript" -WindowStyle Hidden -PassThru
$job.Attach($root)
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'job-ready'), [string]$root.Id)
Start-Sleep -Seconds 120
'@ | Set-Content -LiteralPath (Join-Path $temp 'owner.ps1') -Encoding ASCII
    @'
$ErrorActionPreference = 'Stop'
$clock = [Diagnostics.Stopwatch]::StartNew()
while (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'spawn'))) {
    if ($clock.Elapsed.TotalSeconds -gt 15) { exit 1 }
    Start-Sleep -Milliseconds 50
}
$childScript = '"' + (Join-Path $PSScriptRoot 'child.ps1') + '"'
$child = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList "-NoProfile -File $childScript" -WindowStyle Hidden -PassThru
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'child'), [string]$child.Id)
Start-Sleep -Seconds 120
'@ | Set-Content -LiteralPath (Join-Path $temp 'root.ps1') -Encoding ASCII
    @'
$leaf = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 120' -WindowStyle Hidden -PassThru
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'grandchild'), [string]$leaf.Id)
Start-Sleep -Seconds 120
'@ | Set-Content -LiteralPath (Join-Path $temp 'child.ps1') -Encoding ASCII
    $owner = Start-TestProcess @('-NoProfile', '-File', (Quote-MeenthropicArgument (Join-Path $temp 'owner.ps1')),
        '-AppRoot', (Quote-MeenthropicArgument $appRoot))
    $root = Get-Process -Id ([int](Wait-ForTestMarker 'job-ready'))
    $testProcesses.Add($root)
    [IO.File]::WriteAllText((Join-Path $temp 'spawn'), '')
    $child = Get-Process -Id ([int](Wait-ForTestMarker 'child'))
    $testProcesses.Add($child)
    $grandchild = Get-Process -Id ([int](Wait-ForTestMarker 'grandchild'))
    $testProcesses.Add($grandchild)
    $tree = @(Get-ClaudeProcessTree @($root))
    try {
        if ($tree.Id -notcontains $child.Id -or $tree.Id -notcontains $grandchild.Id) {
            throw 'The verified process tree missed a running descendant.'
        }
    } finally { foreach ($process in $tree) { if ($process -ne $root) { $process.Dispose() } } }

    $unrelated = Start-TestProcess @('-NoProfile', '-Command', 'Start-Sleep -Seconds 120')
    $owner.Kill()
    foreach ($process in @($owner, $root, $child, $grandchild)) {
        if (-not $process.WaitForExit(5000)) { throw 'Killing the launcher left one of its processes alive.' }
    }
    if ($unrelated.HasExited) { throw 'The job terminated an unrelated process.' }

    Import-MeenthropicWindows
    $named = 'Local\meenthropic-test-job-' + [guid]::NewGuid().ToString('N')
    $watchTarget = Start-TestProcess @('-NoProfile', '-Command', 'Start-Sleep -Seconds 120')
    $job = [Meenthropic.ClaudeJob]::new($named)
    try {
        $job.Attach($watchTarget)
        Stop-NamedClaudeJob $named
        if (-not $watchTarget.WaitForExit(5000) -or $unrelated.HasExited) {
            throw 'The watcher could not terminate just the named job while the launcher was still alive.'
        }
    } finally { $job.Dispose() }

    $watchSource = [IO.File]::ReadAllText((Join-Path $appRoot 'WatchClaude.ps1'))
    foreach ($scriptName in 'Windows.ps1', 'NetworkPolicy.ps1', 'Guard.ps1') {
        $embeddedCall = "([scriptblock]::Create([Meenthropic.GuardHost]::ReadScript('$scriptName')))"
        $watchSource = $watchSource.Replace($embeddedCall, "(Join-Path `$PSScriptRoot '$scriptName')")
    }
    # The fixture runs without elevation and uses a fake engine and a private mutex.
    $watchSource = $watchSource.Replace('[void][Meenthropic.GuardHost]::VerifySession($launcher, $engine)', '')
    $watchSource = $watchSource.Replace('New-GuardWatchLease (Get-GuardObjectName $WatchEvent ''lease'') $sessionUser',
        '[Threading.EventWaitHandle]::new($true, ''ManualReset'', (Get-GuardObjectName $WatchEvent ''lease''))')
    [IO.File]::WriteAllText((Join-Path $temp 'WatchClaude.ps1'), $watchSource, [Text.UTF8Encoding]::new($true))
    Copy-Item -LiteralPath (Join-Path $appRoot 'NetworkPolicy.ps1') -Destination (Join-Path $temp 'NetworkPolicy.ps1')
    @'
function Get-ClaudePackage { return 'test-package' }
function Stop-NamedClaudeJob($Name) {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'job-stopped'), $Name)
}
function Stop-MeenthropicClaude($Package, [switch]$IncludeCowork, [int]$SessionId) {
    if ($Package -ne 'test-package' -or -not $IncludeCowork) { throw 'Unexpected cleanup request.' }
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'observed'), [string]$SessionId)
}
'@ | Set-Content -LiteralPath (Join-Path $temp 'Windows.ps1') -Encoding ASCII

    foreach ($armed in @($false, $true)) {
        $launcher = Start-TestProcess @('-NoProfile', '-Command', 'Start-Sleep -Seconds 120')
        $eventName = 'Local\meenthropic-claude-' + [guid]::NewGuid().ToString('N')
        $active = [Threading.EventWaitHandle]::new($armed, 'ManualReset', $eventName)
        $ready = [Threading.EventWaitHandle]::new($false, 'ManualReset', $eventName + '-ready')
        try {
            $watch = Start-TestProcess @('-NoProfile', '-File', (Quote-MeenthropicArgument (Join-Path $temp 'WatchClaude.ps1')),
                '-LauncherPid', $launcher.Id, '-LauncherStart', $launcher.StartTime.ToUniversalTime().Ticks,
                '-WatchEvent', (Quote-MeenthropicArgument $eventName))
            if (-not $ready.WaitOne(12000)) { throw 'The exit watcher did not start.' }
            $sessionId = $launcher.SessionId
            $launcher.Kill()
            if (-not $watch.WaitForExit(10000) -or $watch.ExitCode -ne 0) { throw 'The exit watcher failed after the launcher was killed.' }
            $observed = Join-Path $temp 'observed'
            if (([IO.File]::Exists($observed)) -ne $armed) { throw 'The exit watcher did not respect the session ownership flag.' }
            if ($armed -and [int][IO.File]::ReadAllText($observed) -ne $sessionId) { throw 'The exit watcher did not pass the launcher session.' }
        } finally { $active.Dispose(); $ready.Dispose() }
    }
    [IO.File]::Delete((Join-Path $temp 'observed'))
    $scriptPath = Join-Path $temp 'WatchClaude.ps1'
    $isolatedMutex = 'Local\' + [IO.Path]::GetFileName($temp)
    [IO.File]::WriteAllText($scriptPath, [IO.File]::ReadAllText($scriptPath).Replace('Global\meenthropic-native-session', $isolatedMutex),
        [Text.UTF8Encoding]::new($true))
    @'
param([string]$Action, [switch]$Recovery)
if ($Action -ne 'Release' -or -not $Recovery -or -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'observed')) -or
    -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'job-stopped'))) { throw 'Cleanup must precede network recovery.' }
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'recovered'), $Action)
@{ Verified = $true; HasRules = $false } | ConvertTo-Json -Compress
'@ | Set-Content -LiteralPath (Join-Path $temp 'Guard.ps1') -Encoding ASCII
    [void][IO.Directory]::CreateDirectory($mockBin)
    $engineCode = 'public static class MeenthropicTestEngine { public static void Main() { System.Threading.Thread.Sleep(120000); } }'
    Add-Type -TypeDefinition $engineCode -OutputAssembly $mockEnginePath -OutputType ConsoleApplication
    $engine = Start-Process -FilePath $mockEnginePath -WindowStyle Hidden -PassThru
    $testProcesses.Add($engine)
    $launcher = Start-TestProcess @('-NoProfile', '-Command', 'Start-Sleep -Seconds 120')
    $eventName = 'Local\meenthropic-claude-' + [guid]::NewGuid().ToString('N')
    $active = [Threading.EventWaitHandle]::new($true, 'ManualReset', $eventName)
    $ready = [Threading.EventWaitHandle]::new($false, 'ManualReset', $eventName + '-ready')
    try {
        $watch = Start-TestProcess @('-NoProfile', '-File', (Quote-MeenthropicArgument $scriptPath),
            '-LauncherPid', $launcher.Id, '-LauncherStart', $launcher.StartTime.ToUniversalTime().Ticks,
            '-EnginePid', $engine.Id, '-EngineStart', $engine.StartTime.ToUniversalTime().Ticks, '-WatchEvent', (Quote-MeenthropicArgument $eventName))
        if (-not $ready.WaitOne(12000)) { throw 'The recovery watcher did not start.' }
        $engine.Kill()
        if (-not $watch.WaitForExit(10000) -or $watch.ExitCode -ne 0 -or $launcher.HasExited -or
            -not [IO.File]::Exists((Join-Path $temp 'recovered'))) {
            throw 'The engine crash did not restore policy while its launcher was alive.'
        }
    } finally { $active.Dispose(); $ready.Dispose() }
} finally {
    foreach ($process in $testProcesses) {
        try {
            if (-not $process.HasExited) { $process.Kill(); [void]$process.WaitForExit(3000) }
        } finally { $process.Dispose() }
    }
    foreach ($file in $fixtureFiles) { [IO.File]::Delete((Join-Path $temp $file)) }
    if ([IO.Directory]::Exists($mockBin)) {
        [IO.File]::Delete($mockEnginePath)
        [IO.Directory]::Delete($mockBin)
    }
    [IO.Directory]::Delete($temp)
}
'Abrupt shutdown reaped the job tree. The watcher restored test policy after stopping the clients when the backend crashed.'
