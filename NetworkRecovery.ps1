$recoveryTask = 'meenthropic-native-network-recovery'
$recoveryTag = 'meenthropic: network recovery '

function Get-GuardProcessIdentity([int]$Id, [long]$Start) {
    $process = Get-Process -Id $Id -ErrorAction SilentlyContinue
    if (-not $process) { return }
    if ($process.HasExited -or $process.StartTime.ToUniversalTime().Ticks -ne $Start) { $process.Dispose(); return }
    return $process
}

function Test-RecoverySessionAlive($State) {
    if (-not (Test-GuardWatchLease $State.Lease)) { return $false }
    $launcher = Get-GuardProcessIdentity $State.LauncherPid $State.LauncherStart
    $engine = Get-GuardProcessIdentity $State.EnginePid $State.EngineStart
    try { return ($null -ne $launcher -and $null -ne $engine) }
    finally {
        if ($launcher) { $launcher.Dispose() }
        if ($engine) { $engine.Dispose() }
    }
}

function Invoke-ScheduledNetworkRecovery($State) {
    if (Test-RecoverySessionAlive $State) { return }
    $mutex = [Threading.Mutex]::new($false, $guardMutexName)
    $acquired = $false
    try {
        try { $acquired = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { return }
        $task = Get-ScheduledTask -TaskName $State.Task -TaskPath '\' -ErrorAction SilentlyContinue
        if (-not $task -or $task.Description -cne $State.Description -or (Test-RecoverySessionAlive $State)) { return }
        if (@(Get-OwnedFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) {
            $boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 5).LastBootUpTime
            if ($boot -and $boot.ToUniversalTime().Ticks -gt $State.LauncherStart) {
                # Processes from the protected session cannot survive a restart. Leave new clients alone.
                Restore-OwnedNetworkPolicy -PreviousBoot
                Unregister-ScheduledTask -TaskName $State.Task -TaskPath '\' -Confirm:$false
                return
            }
            # The GUI may still be alive when its watcher dies. Close the job before restoring direct networking.
            Stop-NamedClaudeJob $State.Job
            $engine = Get-GuardProcessIdentity $State.EnginePid $State.EngineStart
            if ($engine) {
                try {
                    [void]$engine.Handle
                    if (-not $engine.HasExited -and $engine.StartTime.ToUniversalTime().Ticks -eq $State.EngineStart -and
                        $engine.Path -eq $State.EnginePath) {
                        $engine.Kill()
                        if (-not $engine.WaitForExit(5000)) { throw 'Сетевое ядро meenthropic ещё работает.' }
                    }
                } finally { $engine.Dispose() }
            }
            $cowork = Get-RecoveryCoworkService
            if ($cowork) {
                if ($cowork.Status -ne 'StopPending') { $cowork.Stop() }
                $cowork.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(10))
            }
            Restore-OwnedNetworkPolicy
        }
        Unregister-ScheduledTask -TaskName $State.Task -TaskPath '\' -Confirm:$false
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function New-RecoveryTaskArguments($State, [string]$PolicySource) {
    $payload = @(
        'Set-StrictMode -Version Latest'
        '$ErrorActionPreference = ''Stop'''
        $PolicySource
        foreach ($name in 'Stop-NamedClaudeJob', 'Get-GuardProcessIdentity', 'Test-RecoverySessionAlive', 'Invoke-ScheduledNetworkRecovery') {
            "function $name {"
            (Get-Command -Name $name -CommandType Function).Definition
            '}'
        }
        '$state = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' +
            [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($State | ConvertTo-Json -Compress))) + ''')) | ConvertFrom-Json'
        'Invoke-ScheduledNetworkRecovery $state'
    ) -join [Environment]::NewLine
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    $arguments = '-NoProfile -NonInteractive -EncodedCommand ' + $encoded
    if ($arguments.Length -gt 30000) { throw 'Команда задачи восстановления превышает предел Windows.' }
    return $arguments
}

function Register-NetworkRecoveryTask($State, [string]$PolicySource) {
    $existing = Get-ScheduledTask -TaskName $State.Task -TaskPath '\' -ErrorAction SilentlyContinue
    if ($existing -and -not $existing.Description.StartsWith($recoveryTag, [StringComparison]::Ordinal)) {
        throw 'Имя задачи восстановления meenthropic занято другой задачей.'
    }
    $parameters = @{
        TaskName = $State.Task; TaskPath = '\'; Description = $State.Description
        Action = New-ScheduledTaskAction -Execute (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -Argument (New-RecoveryTaskArguments $State $PolicySource)
        Trigger = @(
            (New-ScheduledTaskTrigger -AtStartup),
            (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval ([TimeSpan]::FromMinutes(1)))
        )
        Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    }
    $parameters.Settings.ExecutionTimeLimit = 'PT90S'
    # The task definition is protected by Task Scheduler. It never loads scripts from the checkout after registration.
    Register-ScheduledTask @parameters -Force | Out-Null
}

function Remove-NetworkRecoveryTask {
    $task = Get-ScheduledTask -TaskName $recoveryTask -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task -and $task.Description.StartsWith($recoveryTag, [StringComparison]::Ordinal)) {
        Unregister-ScheduledTask -TaskName $recoveryTask -TaskPath '\' -Confirm:$false
    }
}
