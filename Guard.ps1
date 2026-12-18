param(
    [ValidateSet('Inspect', 'Arm', 'Release', 'Recover', 'Protect', 'Uninstall', 'UpdatePolicy')][string]$Action = 'Inspect',
    [switch]$Worker,
    [switch]$Recovery,
    [int]$LauncherPid,
    [long]$LauncherStart,
    [int]$EnginePid,
    [long]$EngineStart,
    [ValidatePattern('^Local\\meenthropic-claude-[a-f0-9]{32}$')][string]$ClaudeWatchEvent,
    [string]$EnginePath,
    [ValidateSet('Disable', 'Enable')][string]$ClaudeUpdates = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$embedded = $null -ne ('Meenthropic.GuardHost' -as [type])
if ($embedded) {
    . ([scriptblock]::Create([Meenthropic.GuardHost]::ReadScript('Windows.ps1')))
    . ([scriptblock]::Create([Meenthropic.GuardHost]::ReadScript('NetworkPolicy.ps1')))
    . ([scriptblock]::Create([Meenthropic.GuardHost]::ReadScript('NetworkRecovery.ps1')))
} else {
    if ($Action -ne 'Inspect') { throw 'Управление правилами доступно через установленный meenthropic-guard.exe.' }
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    . (Join-Path $PSScriptRoot 'Windows.ps1')
    . (Join-Path $PSScriptRoot 'NetworkPolicy.ps1')
}

function Get-GuardSpec($Package) {
    Import-MeenthropicWindows
    [pscustomobject]@{ Key = 'package'; Kind = 'Package'; Value = [Meenthropic.NativeWindows]::PackageSid($Package.Family); Ranges = $protectedRanges }
    $executables = @($Package.Executables)
    foreach ($rel in 'app\resources\claude.exe', 'app\resources\claude-code.exe', 'app\resources\cowork-svc.exe') {
        $candidate = Join-Path $Package.Directory $rel
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $executables += $candidate }
    }
    $executables = @($executables + @(Get-ClaudeBundledCodePaths $Package) | Sort-Object -Unique)
    for ($index = 0; $index -lt $executables.Count; $index++) {
        [pscustomobject]@{ Key = ('exe-' + $index); Kind = 'Program'; Value = $executables[$index]; Ranges = $protectedRanges }
    }
    [pscustomobject]@{ Key = 'dns'; Kind = 'Service'; Value = 'Dnscache'; Ranges = $dnsBlockRanges }
}

function Get-ExpectedRules($Package) {
    foreach ($spec in @(Get-GuardSpec $Package)) {
        $directions = if ($spec.Kind -eq 'Service') { @('Outbound') } else { @('Inbound', 'Outbound') }
        foreach ($direction in $directions) {
            [pscustomobject]@{
                Key = $prefix + $spec.Key + '-' + $direction; Direction = $direction
                Kind = $spec.Kind; Value = $spec.Value; Ranges = $spec.Ranges
            }
        }
    }
}

function Test-ProfilesEnabled {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    return ($profiles.Count -eq 3 -and
        @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count -eq 0)
}

function Assert-Profiles {
    if (-not (Test-ProfilesEnabled)) {
        throw 'Для защиты требуется активный брандмауэр Windows, который применяет локальные правила во всех профилях.'
    }
}

function Get-StandaloneExpectedRules {
    Import-MeenthropicWindows
    $value = [Meenthropic.NativeWindows]::PackageSid($claudeFamily)
    @(
        [pscustomobject]@{ Key = $prefix + 'package-Inbound'; Direction = 'Inbound'; Kind = 'Package'; Value = $value; Ranges = $protectedRanges },
        [pscustomobject]@{ Key = $prefix + 'package-Outbound'; Direction = 'Outbound'; Kind = 'Package'; Value = $value; Ranges = $protectedRanges }
    )
}

function Get-PersistentExpectedRules {
    $package = $null
    try { $package = Get-ClaudePackage } catch { }
    if ($package) { return @(Get-ExpectedRules $package | Where-Object { $_.Kind -ne 'Service' }) }
    return @(Get-StandaloneExpectedRules)
}

function Test-PersistentProtection {
    try {
        if (-not (Test-ProfilesEnabled)) { return $false }
        $rules = @(Get-OwnedFirewall ActiveStore)
        foreach ($spec in @(Get-PersistentExpectedRules)) {
            $rule = @($rules | Where-Object Name -eq $spec.Key)
            if ($rule.Count -ne 1 -or -not (Test-ExpectedRule $rule[0] $spec)) { return $false }
        }
        return $true
    } catch { return $false }
}

function Test-Guard($Package) {
    Assert-Profiles
    $rules = @(Get-OwnedFirewall ActiveStore)
    $expected = @(Get-ExpectedRules $Package)
    if ($rules.Count -ne $expected.Count) { return $false }
    foreach ($spec in $expected) {
        $rule = @($rules | Where-Object Name -eq $spec.Key)
        if ($rule.Count -ne 1 -or -not (Test-ExpectedRule $rule[0] $spec)) { return $false }
    }
    $own = @(Get-OwnedDns)
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    return ($own.Count -eq 1 -and $effective.Count -eq 1 -and
        (@($effective[0].Namespace) -join ',') -eq '.' -and
        (@($effective[0].NameServers) -join ',') -eq '127.0.0.1')
}

function Get-GuardSnapshot {
    $session = @(Get-SessionFirewall PersistentStore)
    $dns = @(Get-OwnedDns)
    $locked = Test-PersistentProtection
    if ($session.Count -eq 0 -and $dns.Count -eq 0) {
        return [pscustomobject]@{ Armed = $false; HasRules = $false; Version = ''; Locked = $locked }
    }
    $version = ''
    try { $package = Get-ClaudePackage; $version = $package.Version; $armed = Test-Guard $package } catch { $armed = $false }
    [pscustomobject]@{ Armed = $armed; HasRules = $true; Version = $version; Locked = $locked }
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Разрешите meenthropic изменение правил через окно UAC.'
    }
}

function Set-ClaudeUpdatePolicy([ValidateSet('Disable', 'Enable')][string]$Mode, [string]$Path = 'HKLM:\SOFTWARE\Policies\Claude') {
    if ($Mode -eq 'Disable') {
        if (-not (Test-Path -LiteralPath $Path)) { [void](New-Item -Path $Path -Force) }
        [void](New-ItemProperty -LiteralPath $Path -Name 'disableAutoUpdates' -PropertyType DWord -Value 1 -Force)
        if ([int](Get-ItemProperty -LiteralPath $Path -Name 'disableAutoUpdates').disableAutoUpdates -ne 1) {
            throw 'Windows не подтвердила политику отключения автообновления Claude.'
        }
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Remove-ItemProperty -LiteralPath $Path -Name 'disableAutoUpdates' -ErrorAction SilentlyContinue
    $item = Get-Item -LiteralPath $Path
    if (@($item.GetValueNames() | Where-Object { $_ }).Count -eq 0 -and @($item.GetSubKeyNames()).Count -eq 0) {
        Remove-Item -LiteralPath $Path
    }
}

function Invoke-GuardWorker([Diagnostics.ProcessStartInfo]$Info, [int]$TimeoutMilliseconds = 60000) {
    $Info.RedirectStandardOutput = $true
    $Info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($Info)
    try {
        $response = $process.StandardOutput.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            try { $process.Kill() } catch { if (-not $process.HasExited) { throw } }
            if (-not $process.WaitForExit(3000)) { throw 'Windows ещё завершает операцию с сетевыми правилами. Повторите позже.' }
            throw 'Windows не ответила за отведённое время. Операция остановлена. Повторите подготовку подключения или завершите защиту.'
        }
        if ($process.ExitCode -ne 0 -or -not $response.Wait(1000) -or -not $response.Result) {
            throw 'Windows не подтвердила состояние сетевых правил.'
        }
        $response.Result | ConvertFrom-Json
    } finally {
        $process.Dispose()
    }
}

function New-GuardChild([string[]]$Options) {
    $info = [Diagnostics.ProcessStartInfo]::new([Meenthropic.InstalledGuard]::Path)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = [Environment]::SystemDirectory
    $info.Arguments = $Options -join ' '
    $info
}

function Start-ClaudeExitWatch {
    $ready = [Threading.EventWaitHandle]::OpenExisting($ClaudeWatchEvent + '-ready')
    try {
        $leaseName = Get-GuardObjectName $ClaudeWatchEvent 'lease'
        if ($ready.WaitOne(0) -and (Test-GuardWatchLease $leaseName)) { return }
        [void]$ready.Reset()
        $options = @('--watch', $LauncherPid, $LauncherStart, $EnginePid, $EngineStart, $ClaudeWatchEvent)
        $watch = [Diagnostics.Process]::Start((New-GuardChild $options))
        try {
            if (-not $ready.WaitOne(10000) -or $watch.HasExited -or -not (Test-GuardWatchLease $leaseName)) {
                if (-not $watch.HasExited) { $watch.Kill() }
                throw 'Не удалось запустить восстановление сети. Возможно, защита уже запущена в другом окне.'
            }
        } finally { $watch.Dispose() }
    } finally { $ready.Dispose() }
}

function Test-GuardSessionOwner {
    if (-not $ClaudeWatchEvent) { return $false }
    try { $ready = [Threading.EventWaitHandle]::OpenExisting($ClaudeWatchEvent + '-ready') }
    catch [Threading.WaitHandleCannotBeOpenedException] { return $false }
    try { return ($ready.WaitOne(0) -and (Test-GuardWatchLease (Get-GuardObjectName $ClaudeWatchEvent 'lease'))) }
    finally { $ready.Dispose() }
}

function Invoke-OwnedUninstall {
    foreach ($name in 'meenthropic', 'meenthropic-network') {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) {
            throw 'Выйдите из meenthropic через значок в трее и повторите удаление.'
        }
    }
    Restore-OwnedNetworkPolicy
    Remove-NetworkRecoveryTask
    Assert-GuardClientsStopped @(Get-OwnedFirewall PersistentStore)
    Remove-OwnedProtection
    $install = Split-Path -Parent ([Meenthropic.InstalledGuard]::Path)
    $marker = Join-Path $install 'instance.id'
    if (Test-Path -LiteralPath $marker -PathType Leaf) {
        $instanceId = (Get-Content -LiteralPath $marker -Raw).Trim()
    } else {
        $instanceId = [guid]::NewGuid().ToString('N')
        [IO.File]::WriteAllText($marker, $instanceId)
    }
    Remove-OwnedShortcut $install
    foreach ($item in @(Get-ChildItem -LiteralPath $install -Force)) {
        if ($item.Name -eq 'meenthropic-guard.exe' -or $item.Name -eq 'instance.id') { continue }
        Remove-Item -LiteralPath $item.FullName -Recurse -Force
    }
    Start-Process -FilePath (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe') `
        -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', (New-DeferredCleanup $install $instanceId))
    Remove-OwnedUninstallEntry ([Meenthropic.InstalledGuard]::Path)
}

function New-DeferredCleanup([string]$Install, [string]$InstanceId) {
    return '$path = ''' + $Install + '''; $id = ''' + $InstanceId + '''; $marker = Join-Path $path ''instance.id''; $quarantine = $path + ''.removed-'' + $id; $mutex = [Threading.Mutex]::new($false, ''Global\meenthropic-setup''); $acquired = $false; try { try { $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds(180)) } catch [Threading.AbandonedMutexException] { $acquired = $true } } catch { $acquired = $false }; if ($acquired) { try { for ($i = 0; $i -lt 10; $i++) { if (-not (Test-Path -LiteralPath $path)) { break }; if (-not (Test-Path -LiteralPath $marker)) { break }; if ((Get-Content -LiteralPath $marker -Raw -ErrorAction SilentlyContinue).Trim() -ne $id) { break }; try { Rename-Item -LiteralPath $path -NewName ([IO.Path]::GetFileName($quarantine)) -ErrorAction Stop; break } catch { Start-Sleep -Seconds 2 } } } finally { $mutex.ReleaseMutex(); $mutex.Dispose() } } else { try { $mutex.Dispose() } catch { } }; if (Test-Path -LiteralPath $quarantine) { for ($i = 0; $i -lt 180; $i++) { Remove-Item -LiteralPath $quarantine -Recurse -Force -ErrorAction SilentlyContinue; if (-not (Test-Path -LiteralPath $quarantine)) { break }; Start-Sleep -Seconds 1 } }'
}

function Invoke-Guard {
    if ($Action -eq 'Recover') {
        if (-not $LauncherPid -or -not $EnginePid -or -not $ClaudeWatchEvent -or -not $EnginePath) {
            throw 'Не переданы данные сеанса восстановления.'
        }
        Invoke-ScheduledNetworkRecovery ([pscustomobject]@{
            Task = $recoveryTask; Description = $recoveryTag + $ClaudeWatchEvent
            Lease = Get-GuardObjectName $ClaudeWatchEvent 'lease'; Job = Get-GuardObjectName $ClaudeWatchEvent 'job'
            LauncherPid = $LauncherPid; LauncherStart = $LauncherStart; EnginePid = $EnginePid; EngineStart = $EngineStart
            EnginePath = $EnginePath
        })
        return [pscustomobject]@{
            Armed = $false; HasRules = $false; Version = ''
            Locked = @(Get-PersistentFirewall PersistentStore).Count -gt 0
        }
    }
    if ($Action -eq 'Inspect') { return Get-GuardSnapshot }
    $mutex = [Threading.Mutex]::new($false, $guardMutexName)
    $acquired = $false
    try {
        $waitSeconds = if ($Recovery) { 50 } else { 5 }
        try { $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds($waitSeconds)) }
        catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Другая операция meenthropic меняет правила сети. Повторите после её завершения.' }
        if ($Action -eq 'Release') {
            Restore-OwnedNetworkPolicy
            try { Remove-NetworkRecoveryTask } catch { Write-Verbose $_.Exception.Message }
            return [pscustomobject]@{
                Armed = $false; HasRules = $false; Version = ''
                Locked = @(Get-PersistentFirewall PersistentStore).Count -gt 0
            }
        }
        if ($Action -eq 'Protect') {
            $package = $null
            try { $package = Get-ClaudePackage } catch { }
            if ($package) {
                Sync-ExpectedRules @(Get-ExpectedRules $package | Where-Object { $_.Kind -ne 'Service' })
            } else {
                Sync-ExpectedRules @(Get-StandaloneExpectedRules)
            }
            if (-not (Test-PersistentProtection)) {
                throw 'Windows не подтвердила постоянную защиту Claude. Запустите Setup.exe ещё раз, чтобы повторить установку.'
            }
            return [pscustomobject]@{
                Armed = $false; HasRules = $false
                Version = if ($package) { $package.Version } else { '' }
                Locked = $true
            }
        }
        if ($Action -eq 'Uninstall') {
            Invoke-OwnedUninstall
            return [pscustomobject]@{ Armed = $false; HasRules = $false; Version = ''; Locked = $false; Uninstalled = $true }
        }

        if (-not $LauncherPid -or -not $EnginePid -or -not $ClaudeWatchEvent) {
            throw 'Подготовьте подключение через окно meenthropic.'
        }
        $launcher = Get-GuardProcessIdentity $LauncherPid $LauncherStart
        $engine = Get-GuardProcessIdentity $EnginePid $EngineStart
        try {
            if (-not $launcher -or -not $engine) { throw 'Лаунчер или сетевое ядро завершились.' }
            $enginePath = [Meenthropic.GuardHost]::VerifySession($launcher, $engine)
        } finally {
            if ($launcher) { $launcher.Dispose() }
            if ($engine) { $engine.Dispose() }
        }
        $state = [pscustomobject]@{
            Task = $recoveryTask; Description = $recoveryTag + $ClaudeWatchEvent
            Lease = Get-GuardObjectName $ClaudeWatchEvent 'lease'; Job = Get-GuardObjectName $ClaudeWatchEvent 'job'
            LauncherPid = $LauncherPid; LauncherStart = $LauncherStart; EnginePid = $EnginePid; EngineStart = $EngineStart
            EnginePath = $enginePath; ClaudeWatchEvent = $ClaudeWatchEvent
        }
        if (-not (Test-RecoverySessionAlive $state)) { throw 'Лаунчер, сетевое ядро или наблюдатель завершились до установки правил.' }
        if (Test-ClaudeRunning) { throw 'Полностью завершите Claude Desktop, включая значок в трее.' }
        $package = Get-ClaudePackage
        $armed = [pscustomobject]@{ Armed = $true; HasRules = $true; Version = $package.Version; Locked = $true }
        $alreadyArmed = Test-Guard $package
        if (-not $alreadyArmed -and (@(Get-OwnedDns).Count -eq 0) -and
            (@(Get-DnsClientNrptPolicy -Effective).Count -or @(Get-DnsClientNrptRule).Count)) {
            throw 'На ПК уже настроена политика NRPT. meenthropic не будет изменять её автоматически.'
        }
        Register-NetworkRecoveryTask $state
        if ($alreadyArmed) { return $armed }
        try {
            Sync-ExpectedRules @(Get-ExpectedRules $package)
            if (@(Get-OwnedDns).Count -eq 0) {
                Add-DnsClientNrptRule -Namespace '.' -NameServers @('127.0.0.1') -DisplayName $marker -Comment $marker | Out-Null
            }
            Clear-DnsClientCache
            if (-not (Test-Guard $package)) { throw 'Windows не подтвердила сетевые правила. Claude остаётся закрыт.' }
        } catch {
            Restore-OwnedNetworkPolicy
            throw
        }
        return $armed
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

try {
    if ($Action -ne 'Inspect') { Assert-Administrator }
    if ($Action -eq 'UpdatePolicy') {
        Set-ClaudeUpdatePolicy $ClaudeUpdates
        $resultData = [ordered]@{ Updated = $true; Verified = $true; Error = '' }
    } elseif ($Action -ne 'Inspect' -and -not $Worker) {
        $extra = @()
        if ($Recovery) { $extra = @('Recovery') }
        if ($Action -eq 'Arm' -and $ClaudeWatchEvent) {
            Start-ClaudeExitWatch
            $extra = @($LauncherPid, $LauncherStart, $EnginePid, $EngineStart, $ClaudeWatchEvent)
        }
        $workerInfo = New-GuardChild (@('--worker', $Action) + $extra)
        if ($Recovery -or (Test-GuardSessionOwner)) {
            $resultData = Invoke-GuardWorker $workerInfo
        } else {
            $session = [Threading.Mutex]::new($false, 'Global\meenthropic-native-session')
            $available = $false
            try {
                try { $available = $session.WaitOne(0) } catch [Threading.AbandonedMutexException] { $available = $true }
                if (-not $available) { throw 'Защита используется другим окном meenthropic или ещё восстанавливается.' }
                $resultData = Invoke-GuardWorker $workerInfo
            } finally {
                if ($available) { $session.ReleaseMutex() }
                $session.Dispose()
            }
        }
    } else {
        $snapshot = Invoke-Guard
        $resultData = [ordered]@{ Armed = $snapshot.Armed; HasRules = $snapshot.HasRules; Version = $snapshot.Version; Locked = $snapshot.Locked; Error = ''; Verified = $true }
    }
} catch {
    $resultData = [ordered]@{ Armed = $false; HasRules = $true; Version = ''; Locked = $false; Error = $_.Exception.Message; Verified = $false }
}
$resultData | ConvertTo-Json -Compress
