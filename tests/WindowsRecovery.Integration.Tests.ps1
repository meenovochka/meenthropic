$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$who = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this integration test in elevated Windows PowerShell.' }
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'Windows.ps1')
. (Join-Path $appRoot 'NetworkPolicy.ps1')
. (Join-Path $appRoot 'NetworkRecovery.ps1')
if (@(Get-OwnedDns).Count -or @(Get-SessionFirewall PersistentStore).Count -or (Test-ClaudeRunning)) {
    throw 'The Windows integration test needs an idle Claude and meenthropic session.'
}
if (Get-ScheduledTask -TaskName $recoveryTask -TaskPath '\' -ErrorAction SilentlyContinue) {
    throw 'The meenthropic recovery task name is occupied; the test leaves the existing task untouched.'
}

$id = [guid]::NewGuid().ToString('N')
$temp = Join-Path ([IO.Path]::GetTempPath()) "meenthropic-integration-$id"
[void][IO.Directory]::CreateDirectory($temp)
$fixtureProgram = Join-Path $temp 'fixture.exe'
$watchScript = Join-Path $temp 'lease.ps1'
$shell = Join-Path $PSHOME 'powershell.exe'
$itPrefix = "meenthropic-it-$id-"
$helper = Join-Path $env:ProgramFiles 'meenthropic\meenthropic-guard.exe'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'Install meenthropic with Setup.exe before the integration test.' }
$watchEvent = 'Local\meenthropic-claude-' + [guid]::NewGuid().ToString('N')
$state = [pscustomobject]@{
    Task = $recoveryTask; Description = $recoveryTag + $watchEvent
    Lease = Get-GuardObjectName $watchEvent 'lease'; Job = Get-GuardObjectName $watchEvent 'job'
    LauncherPid = $PID; LauncherStart = [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks
    EnginePid = 0; EngineStart = 0L; EnginePath = $fixtureProgram
    ClaudeWatchEvent = $watchEvent
}
$ownedFirewall = 'meenthropic-native-v1-it-' + $id
$sessionFirewall = $prefix + 'dns-Outbound'
$foreignFirewall = $itPrefix + 'foreign'
$foreignMarker = $itPrefix + 'another-dns'
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
$nrptNames = [Collections.Generic.List[string]]::new()
$job = $null

function Wait-Until([scriptblock]$Condition) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 25) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'Timed out waiting for the real Windows recovery task.'
}
function New-OwnedFixtureRules {
    New-NetFirewallRule -Name $sessionFirewall -DisplayName $sessionFirewall -Group $group -Program $fixtureProgram -Direction Outbound -Action Block -Enabled False | Out-Null
    $nrptNames.Add((Add-DnsClientNrptRule -Namespace ".$itPrefix.invalid" -NameServers @('127.0.0.1') -DisplayName $marker -Comment $marker -PassThru).Name)
}
function Test-TaskRemoved { return -not (Get-ScheduledTask -TaskName $state.Task -TaskPath '\' -ErrorAction SilentlyContinue) }
function Assert-Restored {
    if (@(Get-SessionFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) { throw 'The production recovery code left session fixtures behind.' }
    if (-not (Get-NetFirewallRule -Name $ownedFirewall -ErrorAction SilentlyContinue)) { throw 'Recovery removed the persistent Claude protection.' }
    if (-not (Get-NetFirewallRule -Name $foreignFirewall -ErrorAction SilentlyContinue) -or
        -not @(Get-DnsClientNrptRule | Where-Object Comment -eq $foreignMarker).Count) { throw 'Recovery removed an unrelated rule.' }
}

try {
    $engineCode = 'public static class MeenthropicIntegrationEngine { public static void Main() { System.Threading.Thread.Sleep(120000); } }'
    Add-Type -TypeDefinition $engineCode -OutputAssembly $fixtureProgram -OutputType ConsoleApplication
    $leaseFixture = @'
param([string]$Name)
$ErrorActionPreference = 'Stop'
__LEASE_FUNCTIONS__
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $sessionUser = $identity.User } finally { $identity.Dispose() }
$event = New-GuardWatchLease $Name $sessionUser
try { Start-Sleep -Seconds 120 } finally { $event.Dispose() }
'@
    $leaseFunctions = foreach ($name in 'New-GuardWatchLeaseAcl', 'New-GuardWatchLease') {
        "function $name {$((Get-Command -Name $name -CommandType Function).Definition)}"
    }
    $leaseFixture.Replace('__LEASE_FUNCTIONS__', ($leaseFunctions -join [Environment]::NewLine)) |
        Set-Content -LiteralPath $watchScript -Encoding UTF8
    $watch = Start-Process -FilePath $shell -WindowStyle Hidden -PassThru -ArgumentList @('-NoProfile', '-NonInteractive',
        '-File', (Quote-MeenthropicArgument $watchScript), '-Name', (Quote-MeenthropicArgument $state.Lease))
    $processes.Add($watch)
    Wait-Until { Test-GuardWatchLease $state.Lease }
    $engine = Start-Process -FilePath $fixtureProgram -WindowStyle Hidden -PassThru
    $processes.Add($engine)
    $state.EnginePid = $engine.Id
    $state.EngineStart = $engine.StartTime.ToUniversalTime().Ticks
    Import-MeenthropicWindows
    $job = [Meenthropic.ClaudeJob]::new($state.Job)
    $client = Start-Process -FilePath $fixtureProgram -WindowStyle Hidden -PassThru
    $processes.Add($client)
    $job.Attach($client)

    New-NetFirewallRule -Name $ownedFirewall -DisplayName $ownedFirewall -Group $group -Program $fixtureProgram -Direction Outbound -Action Block -Enabled False | Out-Null
    New-OwnedFixtureRules
    New-NetFirewallRule -Name $foreignFirewall -DisplayName $foreignFirewall -Group 'meenthropic Windows integration control' -Program $fixtureProgram -Direction Outbound -Action Block -Enabled False | Out-Null
    Add-DnsClientNrptRule -Namespace ".foreign-$id.invalid" -NameServers @('127.0.0.1') -DisplayName $marker -Comment $foreignMarker | Out-Null
    Restore-OwnedNetworkPolicy
    if (@(Get-SessionFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) { throw 'Restore left session fixtures behind while a recorded program was alive.' }
    if (-not (Get-NetFirewallRule -Name $ownedFirewall -ErrorAction SilentlyContinue)) { throw 'Restore removed the persistent Claude protection.' }
    New-OwnedFixtureRules

    Register-NetworkRecoveryTask $state $helper
    $action = (Get-ScheduledTask -TaskName $state.Task).Actions[0]
    if (-not [string]::Equals($action.Execute, $helper, [StringComparison]::OrdinalIgnoreCase) -or
        $action.Arguments -notlike '--recover *' -or $action.Arguments.Length -gt 300 -or
        $action.Arguments -notlike "*$watchEvent*") {
        throw 'The recovery task does not run the installed helper with short session data.'
    }
    [xml]$registered = Export-ScheduledTask -TaskName $state.Task -TaskPath '\'
    if (-not $registered.SelectSingleNode('//*[local-name()="BootTrigger"]') -or
        $registered.SelectSingleNode('//*[local-name()="Repetition"]/*[local-name()="Interval"]').InnerText -ne 'PT1M') {
        throw 'The task has no boot or repeating trigger.'
    }
    $before = (Get-ScheduledTaskInfo -TaskName $state.Task).LastRunTime
    Start-ScheduledTask -TaskName $state.Task
    Wait-Until {
        $task = Get-ScheduledTask -TaskName $state.Task -ErrorAction SilentlyContinue
        $task -and $task.State -ne 'Running' -and (Get-ScheduledTaskInfo -TaskName $state.Task).LastRunTime -gt $before
    }
    $lastResult = (Get-ScheduledTaskInfo -TaskName $state.Task).LastTaskResult
    $dnsCount = @(Get-OwnedDns).Count
    if ($lastResult -ne 0 -or -not $dnsCount -or $client.HasExited -or $engine.HasExited) {
        throw "Healthy task run failed: result=$lastResult, args=$($action.Arguments.Length), DNS=$dnsCount, client exited=$($client.HasExited), engine exited=$($engine.HasExited)."
    }

    $watch.Kill()
    [void]$watch.WaitForExit(5000)
    Start-ScheduledTask -TaskName $state.Task
    Wait-Until { Test-TaskRemoved }
    Assert-Restored
    if (-not $engine.WaitForExit(5000) -or -not $client.WaitForExit(5000)) { throw 'Recovery failed to contain the live backend or client.' }

    # A new client can already be running when the startup trigger runs after a restart.
    New-OwnedFixtureRules
    $startupClient = Start-Process -FilePath $fixtureProgram -WindowStyle Hidden -PassThru
    $processes.Add($startupClient)
    $state.LauncherStart = 1L
    Register-NetworkRecoveryTask $state $helper
    Start-ScheduledTask -TaskName $state.Task
    Wait-Until { Test-TaskRemoved }
    Assert-Restored
    if ($startupClient.HasExited) { throw 'Recovery stopped a client that started after the previous session ended.' }
} finally {
    $remaining = Get-ScheduledTask -TaskName $state.Task -TaskPath '\' -ErrorAction SilentlyContinue
    if ($remaining -and $remaining.Description -ceq $state.Description) {
        Stop-ScheduledTask -TaskName $state.Task -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $state.Task -Confirm:$false
    }
    if ($job) { $job.Dispose() }
    foreach ($process in $processes) {
        try { if (-not $process.HasExited) { $process.Kill(); [void]$process.WaitForExit(3000) } }
        finally { $process.Dispose() }
    }
    foreach ($ruleName in $ownedFirewall, $sessionFirewall, $foreignFirewall) {
        $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        if ($rule) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
    }
    # Cleanup is best-effort: a failure here must never mask the primary result.
    foreach ($nrptName in $nrptNames) {
        try { Remove-DnsClientNrptRule -Name $nrptName -Force -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    }
    foreach ($rule in @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $foreignMarker })) {
        try { Remove-DnsClientNrptRule -Name $rule.Name -Force -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    }
    foreach ($file in $fixtureProgram, $watchScript) {
        try { [IO.File]::Delete($file) } catch { }
    }
    try { [IO.Directory]::Delete($temp) } catch { }
}
'Windows Task Scheduler, live watcher crash, previous-boot recovery with a new client, persistent protection survival and scoped Firewall/NRPT cleanup passed.'
