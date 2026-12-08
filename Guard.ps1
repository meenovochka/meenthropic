param(
    [ValidateSet('Inspect', 'Arm', 'Release')][string]$Action = 'Inspect',
    [string]$Result = '',
    [switch]$Worker,
    [switch]$Recovery,
    [int]$LauncherPid,
    [long]$LauncherStart,
    [int]$EnginePid,
    [long]$EngineStart,
    [ValidatePattern('^Local\\meenthropic-claude-[a-f0-9]{32}$')][string]$ClaudeWatchEvent
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Windows.ps1')

$group = 'meenthropic: защищённый Claude'
$marker = 'meenthropic-nrpt-loopback-v1'
$prefix = 'meenthropic-native-v1-'
$outsideLoopback = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255', '::/128', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')

function Get-OwnedFirewall([string]$Store) {
    Get-NetFirewallRule -PolicyStore $Store | Where-Object {
        $_.Group -eq $group -and $_.Name.StartsWith($prefix, [StringComparison]::Ordinal)
    }
}

function Get-OwnedDns {
    Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq $marker -and $_.Comment -eq $marker }
}

function Remove-OwnedDns {
    foreach ($rule in @(Get-OwnedDns)) {
        # The DNS provider asks for its own confirmation unless Force is set.
        Remove-DnsClientNrptRule -Name $rule.Name -Force -Confirm:$false
    }
}

function Get-GuardSpec($Package) {
    Import-MeenthropicWindows
    [pscustomobject]@{ Key = 'package'; Kind = 'Package'; Value = [Meenthropic.NativeWindows]::PackageSid($Package.Family) }
    $executables = @($Package.Executables)
    foreach ($rel in 'app\resources\claude.exe', 'app\resources\claude-code.exe', 'app\resources\cowork-svc.exe') {
        $candidate = Join-Path $Package.Directory $rel
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $executables += $candidate }
    }
    for ($index = 0; $index -lt $executables.Count; $index++) {
        [pscustomobject]@{ Key = ('exe-' + $index); Kind = 'Program'; Value = $executables[$index] }
    }
    [pscustomobject]@{ Key = 'dns'; Kind = 'Service'; Value = 'Dnscache' }
}

function Get-ExpectedRules($Package) {
    foreach ($spec in @(Get-GuardSpec $Package)) {
        $directions = if ($spec.Kind -eq 'Service') { @('Outbound') } else { @('Inbound', 'Outbound') }
        foreach ($direction in $directions) {
            [pscustomobject]@{
                Key = $prefix + $spec.Key + '-' + $direction; Direction = $direction
                Kind = $spec.Kind; Value = $spec.Value
            }
        }
    }
}

function Assert-Profiles {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count -gt 0) {
        throw 'Для защиты требуется активный брандмауэр Windows, который применяет локальные правила во всех профилях.'
    }
}

function Test-Guard($Package) {
    Assert-Profiles
    $rules = @(Get-OwnedFirewall ActiveStore)
    $expected = @(Get-ExpectedRules $Package)
    if ($rules.Count -ne $expected.Count) { return $false }
    foreach ($spec in $expected) {
        $rule = @($rules | Where-Object Name -eq $spec.Key)
        if ($rule.Count -ne 1 -or $rule[0].Enabled -ne 'True' -or $rule[0].Action -ne 'Block' -or
            $rule[0].Direction -ne $spec.Direction -or $rule[0].Profile -ne 'Any') { return $false }
        $remote = @(($rule[0] | Get-NetFirewallAddressFilter).RemoteAddress)
        $normalized = @($remote | ForEach-Object { if ($_ -eq '::') { '::/128' } else { $_ } })
        if ($normalized.Count -ne $outsideLoopback.Count -or @(Compare-Object $normalized $outsideLoopback).Count -gt 0) { return $false }
        if ($spec.Kind -eq 'Service') { $filter = $rule[0] | Get-NetFirewallServiceFilter }
        else { $filter = $rule[0] | Get-NetFirewallApplicationFilter }
        if ($filter.($spec.Kind) -ne $spec.Value) { return $false }
    }
    $own = @(Get-OwnedDns)
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    return ($own.Count -eq 1 -and $effective.Count -eq 1 -and
        (@($effective[0].Namespace) -join ',') -eq '.' -and
        (@($effective[0].NameServers) -join ',') -eq '127.0.0.1')
}

function Get-GuardSnapshot {
    $rules = @(Get-OwnedFirewall PersistentStore)
    $dns = @(Get-OwnedDns)
    if ($rules.Count -eq 0 -and $dns.Count -eq 0) { return [pscustomobject]@{ Armed = $false; HasRules = $false; Version = '' } }
    $version = ''
    try { $package = Get-ClaudePackage; $version = $package.Version; $armed = Test-Guard $package } catch { $armed = $false }
    [pscustomobject]@{ Armed = $armed; HasRules = $true; Version = $version }
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Разрешите meenthropic изменение правил через окно UAC.'
    }
}

function Invoke-GuardWorker([string]$ScriptPath, [string]$WorkerResult, [int]$TimeoutMilliseconds = 60000, [string[]]$AdditionalOptions = @()) {
    $options = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
        (Quote-MeenthropicArgument $ScriptPath), '-Action', $Action, '-Result',
        (Quote-MeenthropicArgument $WorkerResult), '-Worker') + $AdditionalOptions
    $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $options -WindowStyle Hidden -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            try { $process.Kill() } catch { if (-not $process.HasExited) { throw } }
            if (-not $process.WaitForExit(3000)) { throw 'Windows ещё завершает операцию с сетевыми правилами. Повторите позже.' }
            throw 'Windows не ответила за отведённое время. Операция остановлена. Повторите подготовку подключения или завершите защиту.'
        }
        if ($process.ExitCode -ne 0 -or -not [IO.File]::Exists($WorkerResult)) {
            throw 'Windows не подтвердила состояние сетевых правил.'
        }
        [IO.File]::ReadAllText($WorkerResult) | ConvertFrom-Json
    } finally {
        $process.Dispose()
        [IO.File]::Delete($WorkerResult)
    }
}

function Start-ClaudeExitWatch {
    $ready = [Threading.EventWaitHandle]::OpenExisting($ClaudeWatchEvent + '-ready')
    try {
        if ($ready.WaitOne(0)) { return }
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'))
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.Arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
            (Quote-MeenthropicArgument (Join-Path $PSScriptRoot 'WatchClaude.ps1')), '-LauncherPid', $LauncherPid,
            '-LauncherStart', $LauncherStart, '-EnginePid', $EnginePid, '-EngineStart', $EngineStart,
            '-WatchEvent', (Quote-MeenthropicArgument $ClaudeWatchEvent)) -join ' '
        $watch = [Diagnostics.Process]::Start($info)
        try {
            if (-not $ready.WaitOne(10000) -or $watch.HasExited) {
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
    try { return $ready.WaitOne(0) } finally { $ready.Dispose() }
}

function Invoke-Guard {
    if ($Action -eq 'Inspect') { return Get-GuardSnapshot }
    $mutex = [Threading.Mutex]::new($false, 'Global\meenthropic-native-guard')
    $acquired = $false
    try {
        $waitSeconds = if ($Recovery) { 50 } else { 5 }
        try { $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds($waitSeconds)) }
        catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Другая операция meenthropic меняет правила сети. Повторите после её завершения.' }
        if ($Action -eq 'Arm' -and $LauncherPid) {
            foreach ($identity in @(@{ Id = $LauncherPid; Start = $LauncherStart }, @{ Id = $EnginePid; Start = $EngineStart })) {
                $process = Get-Process -Id $identity.Id -ErrorAction SilentlyContinue
                try {
                    if (-not $process -or $process.HasExited -or $process.StartTime.ToUniversalTime().Ticks -ne $identity.Start) {
                        throw 'Лаунчер или сетевое ядро завершились до установки правил.'
                    }
                } finally { if ($process) { $process.Dispose() } }
            }
        }
        if (Test-ClaudeRunning) { throw 'Полностью завершите Claude Desktop, включая значок в трее.' }

        if ($Action -eq 'Release') {
            $package = $null
            try { $package = Get-ClaudePackage } catch { }
            if ($package) {
                $roots = @(Get-ClaudeSessionRoots $package (Get-Process -Id $PID).SessionId)
                try {
                    $cowork = Get-OwnedCoworkService $package
                    if ($roots.Count -or ($cowork -and $cowork.Status -ne 'Stopped')) {
                        throw 'Завершите фоновые процессы Claude Desktop и службу Cowork перед снятием защиты.'
                    }
                } finally { foreach ($root in $roots) { $root.Dispose() } }
            }
            $hadDns = @(Get-OwnedDns).Count -gt 0
            if ($hadDns) { Remove-OwnedDns }
            foreach ($rule in @(Get-OwnedFirewall PersistentStore)) {
                Remove-NetFirewallRule -InputObject $rule -Confirm:$false
            }
            if ($hadDns) { Clear-DnsClientCache }
            return Get-GuardSnapshot
        }

        $package = Get-ClaudePackage
        $armed = [pscustomobject]@{ Armed = $true; HasRules = $true; Version = $package.Version }
        if (Test-Guard $package) { return $armed }
        if (@(Get-OwnedFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) {
            throw 'Найдены частичные правила meenthropic. Восстановите сети через «Завершить защиту», затем запустите её заново.'
        }
        if (@(Get-DnsClientNrptPolicy -Effective).Count -or @(Get-DnsClientNrptRule).Count) {
            throw 'На ПК уже настроена политика NRPT. meenthropic не будет изменять её автоматически.'
        }
        $created = [Collections.Generic.List[string]]::new()
        $dnsAdded = $false
        try {
            foreach ($spec in @(Get-ExpectedRules $package)) {
                $parameters = @{
                    Name = $spec.Key; DisplayName = $spec.Key; Group = $group; PolicyStore = 'PersistentStore'
                    Direction = $spec.Direction; Action = 'Block'; Profile = 'Any'; RemoteAddress = $outsideLoopback
                }
                $parameters[$spec.Kind] = $spec.Value
                New-NetFirewallRule @parameters | Out-Null
                $created.Add($spec.Key)
            }
            Add-DnsClientNrptRule -Namespace '.' -NameServers @('127.0.0.1') -DisplayName $marker -Comment $marker | Out-Null
            $dnsAdded = $true
            Clear-DnsClientCache
            if (-not (Test-Guard $package)) { throw 'Windows не подтвердила сетевые правила. Claude остаётся закрыт.' }
        } catch {
            if (-not (Test-ClaudeRunning)) {
                if ($dnsAdded) { Remove-OwnedDns }
                foreach ($name in $created) { Remove-NetFirewallRule -Name $name -PolicyStore PersistentStore -Confirm:$false }
            }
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
    if ($Action -ne 'Inspect' -and -not $Worker) {
        $extra = @()
        if ($Recovery) { $extra = @('-Recovery') }
        if ($Action -eq 'Arm' -and $ClaudeWatchEvent) {
            Start-ClaudeExitWatch
            $extra = @('-LauncherPid', $LauncherPid, '-LauncherStart', $LauncherStart, '-EnginePid', $EnginePid, '-EngineStart', $EngineStart)
        }
        $workerResult = Join-Path ([IO.Path]::GetTempPath()) ('meenthropic-guard-' + [guid]::NewGuid().ToString('N') + '.json')
        if ($Recovery -or (Test-GuardSessionOwner)) {
            $resultData = Invoke-GuardWorker $PSCommandPath $workerResult -AdditionalOptions $extra
        } else {
            $session = [Threading.Mutex]::new($false, 'Global\meenthropic-native-session')
            $available = $false
            try {
                try { $available = $session.WaitOne(0) } catch [Threading.AbandonedMutexException] { $available = $true }
                if (-not $available) { throw 'Защита используется другим окном meenthropic или ещё восстанавливается.' }
                $resultData = Invoke-GuardWorker $PSCommandPath $workerResult -AdditionalOptions $extra
            } finally {
                if ($available) { $session.ReleaseMutex() }
                $session.Dispose()
            }
        }
    } else {
        $snapshot = Invoke-Guard
        $resultData = [ordered]@{ Armed = $snapshot.Armed; HasRules = $snapshot.HasRules; Version = $snapshot.Version; Error = ''; Verified = $true }
    }
} catch {
    $resultData = [ordered]@{ Armed = $false; HasRules = $true; Version = ''; Error = $_.Exception.Message; Verified = $false }
}
if ($Result) { [IO.File]::WriteAllText($Result, ($resultData | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false)) }
else { [pscustomobject]$resultData }
