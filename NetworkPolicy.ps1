$group = 'meenthropic: защищённый Claude'
$marker = 'meenthropic-nrpt-loopback-v1'
$prefix = 'meenthropic-native-v1-'
$guardMutexName = 'Global\meenthropic-native-guard'

function Get-GuardObjectName([string]$WatchEvent, [string]$Suffix) {
    return 'Global\' + $WatchEvent.Substring('Local\'.Length) + '-' + $Suffix
}

function New-GuardWatchLeaseAcl([Security.Principal.SecurityIdentifier]$SessionUser) {
    $administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $systemAccount = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $acl.SetOwner($administrators)
    foreach ($sid in $administrators, $systemAccount) {
        $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($sid, 'FullControl', 'Allow'))
    }
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($SessionUser, 'Synchronize, ReadPermissions', 'Allow'))
    return $acl
}

function New-GuardWatchLease([string]$Name, [Security.Principal.SecurityIdentifier]$SessionUser) {
    $acl = New-GuardWatchLeaseAcl $SessionUser
    $created = $false
    $lease = [Threading.EventWaitHandle]::new($true, 'ManualReset', $Name, [ref]$created, $acl)
    if (-not $created) {
        $lease.Dispose()
        throw 'Имя наблюдателя уже занято.'
    }
    return $lease
}

function Test-GuardWatchLease([string]$Name) {
    try { $lease = [Threading.EventWaitHandle]::OpenExisting($Name, 'Synchronize, ReadPermissions') }
    catch [Threading.WaitHandleCannotBeOpenedException] { return $false }
    catch [UnauthorizedAccessException] { return $false }
    try {
        $owner = $lease.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier])
        return ($owner.Value -eq 'S-1-5-32-544' -and $lease.WaitOne(0))
    } finally { $lease.Dispose() }
}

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
        Remove-DnsClientNrptRule -Name $rule.Name -Force -Confirm:$false
    }
}

function Test-ClaudePackagePath([string]$Path) {
    # WindowsApps can be on a non-system volume. Match the exact family suffix.
    return $Path -match '(?i)\\WindowsApps\\Claude_[0-9.]+_(?:x64|x86|arm64|neutral)__pzs8sxrjxfjjc\\'
}

function Get-RecoveryCoworkService {
    $name = 'CoworkVMService'
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $service -or $service.Status -eq 'Stopped') { return }
    $key = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $name) -Name ImagePath
    $image = [Environment]::ExpandEnvironmentVariables([string]$key.ImagePath)
    if ($image -match '^\s*"([^"]+)"(?:\s|$)' -or $image -match '^\s*(.+?\.exe)(?:\s|$)') {
        $path = $Matches[1]
        if ((Test-ClaudePackagePath $path) -and $path -like '*\app\resources\cowork-svc.exe') { return $service }
    }
}

function Assert-GuardClientsStopped([object[]]$Rules) {
    # Persistent rule filters still contain their exact image paths after uninstallation.
    $programs = @(foreach ($rule in $Rules) {
        foreach ($filter in @($rule | Get-NetFirewallApplicationFilter)) {
            if ($filter.Program -match '^[A-Za-z]:\\') { $filter.Program }
        }
    })
    foreach ($process in @(Get-CimInstance Win32_Process -Property Name, ExecutablePath -OperationTimeoutSec 5)) {
        $path = [string]$process.ExecutablePath
        if ($process.Name -eq 'Claude.exe' -or ($path -and ($programs -contains $path -or (Test-ClaudePackagePath $path))) -or
            (-not $path -and $process.Name -in @('claude-code.exe', 'cowork-svc.exe', 'claude-ssh-proxy.exe'))) {
            throw 'Завершите фоновые процессы Claude перед снятием защиты.'
        }
    }
    if (Get-RecoveryCoworkService) { throw 'Завершите службу Cowork перед снятием защиты.' }
}

function Restore-OwnedNetworkPolicy([switch]$PreviousBoot) {
    $rules = @(Get-OwnedFirewall PersistentStore)
    $hadDns = @(Get-OwnedDns).Count -gt 0
    if (-not $rules.Count -and -not $hadDns) { return }
    if (-not $PreviousBoot) { Assert-GuardClientsStopped $rules }
    if ($hadDns) { Remove-OwnedDns }
    foreach ($rule in $rules) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
    if ($hadDns) { Clear-DnsClientCache }
    if (@(Get-OwnedFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) {
        throw 'Остались сетевые правила meenthropic. Восстановление будет повторено.'
    }
}
