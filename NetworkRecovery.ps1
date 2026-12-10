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

function New-RecoveryTaskArguments($State) {
    if (-not [regex]::IsMatch([string]$State.ClaudeWatchEvent, '^Local\\meenthropic-claude-[a-f0-9]{32}$')) {
        throw 'Некорректное имя сеанса восстановления.'
    }
    foreach ($pair in @(@('LauncherPid', $State.LauncherPid), @('EnginePid', $State.EnginePid))) {
        $number = 0
        if (-not [int]::TryParse([string]$pair[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or $number -le 0) {
            throw 'Некорректные идентификаторы процессов сеанса восстановления.'
        }
    }
    foreach ($pair in @(@('LauncherStart', $State.LauncherStart), @('EngineStart', $State.EngineStart))) {
        $number = 0L
        if (-not [long]::TryParse([string]$pair[1], [ref]$number) -or $number -le 0) {
            throw 'Некорректное время старта процессов сеанса восстановления.'
        }
    }
    $path = [string]$State.EnginePath
    if ($path.Length -eq 0 -or $path.Length -gt 512 -or $path.IndexOf('"') -ge 0 -or -not [IO.Path]::IsPathRooted($path)) {
        throw 'Некорректный путь сетевого ядра в задаче восстановления.'
    }
    return '--recover ' + [string]$State.LauncherPid + ' ' + [string]$State.LauncherStart + ' ' +
        [string]$State.EnginePid + ' ' + [string]$State.EngineStart + ' ' + [string]$State.ClaudeWatchEvent + ' "' + $path + '"'
}

function Register-NetworkRecoveryTask($State, [string]$ExecutePath) {
    $existing = Get-ScheduledTask -TaskName $State.Task -TaskPath '\' -ErrorAction SilentlyContinue
    if ($existing -and -not $existing.Description.StartsWith($recoveryTag, [StringComparison]::Ordinal)) {
        throw 'Имя задачи восстановления meenthropic занято другой задачей.'
    }
    if (-not $ExecutePath) { $ExecutePath = [Meenthropic.InstalledGuard]::Path }
    $parameters = @{
        TaskName = $State.Task; TaskPath = '\'; Description = $State.Description
        Action = New-ScheduledTaskAction -Execute $ExecutePath -Argument (New-RecoveryTaskArguments $State)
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
