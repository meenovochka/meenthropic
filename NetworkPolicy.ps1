$group = 'meenthropic: защищённый Claude'
$marker = 'meenthropic-nrpt-loopback-v1'
$prefix = 'meenthropic-native-v1-'
$guardMutexName = 'Global\meenthropic-native-guard'
$claudeFamily = 'Claude_pzs8sxrjxfjjc'
$protectedRanges = @('0.0.0.0-127.0.0.1', '127.0.0.3-255.255.255.255', '::/128', '::1/128', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
$dnsBlockRanges = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255', '::/128', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')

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

function Get-SessionFirewall([string]$Store) {
    Get-OwnedFirewall $Store | Where-Object { $_.Name -eq ($prefix + 'dns-Outbound') }
}

function Get-PersistentFirewall([string]$Store) {
    Get-OwnedFirewall $Store | Where-Object { $_.Name -ne ($prefix + 'dns-Outbound') }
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

function Restore-OwnedNetworkPolicy {
    $rules = @(Get-SessionFirewall PersistentStore)
    $hadDns = @(Get-OwnedDns).Count -gt 0
    if (-not $rules.Count -and -not $hadDns) { return }
    if ($hadDns) { Remove-OwnedDns }
    foreach ($rule in $rules) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
    if ($hadDns) { Clear-DnsClientCache }
    if (@(Get-SessionFirewall PersistentStore).Count -or @(Get-OwnedDns).Count) {
        throw 'Остались сетевые правила meenthropic. Восстановление будет повторено.'
    }
}

function Remove-OwnedProtection {
    $rules = @(Get-PersistentFirewall PersistentStore)
    if (-not $rules.Count) { return }
    foreach ($rule in $rules) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
    if (@(Get-PersistentFirewall PersistentStore).Count) {
        throw 'Остались сетевые правила meenthropic. Удаление будет повторено.'
    }
}

function Test-ExpectedRule($Rule, $Spec) {
    if ($Rule.Enabled -ne 'True' -or $Rule.Action -ne 'Block' -or $Rule.Direction -ne $Spec.Direction -or
        $Rule.Profile -ne 'Any') { return $false }
    $remote = @(($Rule | Get-NetFirewallAddressFilter).RemoteAddress)
    $normalized = @($remote | ForEach-Object { if ($_ -eq '::') { '::/128' } else { $_ } })
    if ($normalized.Count -ne $Spec.Ranges.Count -or @(Compare-Object $normalized $Spec.Ranges).Count -gt 0) { return $false }
    if ($Spec.Kind -eq 'Service') { $filter = $Rule | Get-NetFirewallServiceFilter }
    else { $filter = $Rule | Get-NetFirewallApplicationFilter }
    return ($filter.($Spec.Kind) -eq $Spec.Value)
}


function Sync-ExpectedRules([object[]]$Expected) {
    $existing = @(Get-OwnedFirewall PersistentStore)
    $desired = @{}
    foreach ($spec in $Expected) { $desired[$spec.Key] = $true }
    foreach ($rule in $existing) {
        if ($desired.ContainsKey($rule.Name)) { continue }
        $orphan = $true
        foreach ($spec in $Expected) {
            if ($rule.Name.StartsWith($spec.Key + '-replace-', [StringComparison]::Ordinal)) { $orphan = $false; break }
        }
        if ($orphan) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
    }
    foreach ($spec in $Expected) {
        $stale = @($existing | Where-Object Name -eq $spec.Key)
        if ($stale.Count -ne 1 -or -not (Test-ExpectedRule $stale[0] $spec)) {
            $candidate = @($existing | Where-Object {
                $_.Name -like ($spec.Key + '-replace-*') -and (Test-ExpectedRule $_ $spec)
            })
            if ($candidate.Count -ge 1) {
                $replacement = $candidate[0]
            } else {
                $parameters = @{
                    DisplayName = $spec.Key; Group = $group; PolicyStore = 'PersistentStore'
                    Direction = $spec.Direction; Action = 'Block'; Profile = 'Any'; RemoteAddress = $spec.Ranges
                }
                $parameters[$spec.Kind] = $spec.Value
                $temporary = $spec.Key + '-replace-' + [guid]::NewGuid().ToString('N')
                New-NetFirewallRule @parameters -Name $temporary | Out-Null
                $created = @(Get-OwnedFirewall PersistentStore | Where-Object Name -eq $temporary)
                if ($created.Count -ne 1 -or -not (Test-ExpectedRule $created[0] $spec)) {
                    throw 'Windows не подтвердила новое правило блокировки Claude. Действующая блокировка сохранена.'
                }
                $replacement = $created[0]
            }
            $confirmed = $false
            for ($attempt = 0; $attempt -lt 20 -and -not $confirmed; $attempt++) {
                $active = @(Get-OwnedFirewall ActiveStore | Where-Object Name -eq $replacement.Name)
                if ($active.Count -eq 1 -and (Test-ExpectedRule $active[0] $spec)) { $confirmed = $true; break }
                Start-Sleep -Milliseconds 500
            }
            if (-not $confirmed) {
                throw 'Windows не применила правило замены в ActiveStore. Действующая блокировка сохранена.'
            }
            foreach ($rule in $stale) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
            Rename-NetFirewallRule -Name $replacement.Name -NewName $spec.Key
        }
        $leftovers = @(Get-OwnedFirewall PersistentStore | Where-Object {
            $_.Name.StartsWith($spec.Key + '-replace-', [StringComparison]::Ordinal)
        })
        if ($leftovers.Count) {
            $confirmed = $false
            for ($attempt = 0; $attempt -lt 20 -and -not $confirmed; $attempt++) {
                $active = @(Get-OwnedFirewall ActiveStore | Where-Object Name -eq $spec.Key)
                if ($active.Count -eq 1 -and (Test-ExpectedRule $active[0] $spec)) { $confirmed = $true; break }
                Start-Sleep -Milliseconds 500
            }
            if (-not $confirmed) {
                throw 'Windows не подтвердила постоянное правило блокировки Claude в ActiveStore. Временная блокировка сохранена.'
            }
            foreach ($rule in $leftovers) { Remove-NetFirewallRule -InputObject $rule -Confirm:$false }
        }
    }
    $installed = @(Get-OwnedFirewall PersistentStore)
    if ($installed.Count -ne $Expected.Count) { throw 'Windows не подтвердила правила блокировки Claude.' }
    foreach ($spec in $Expected) {
        $rule = @($installed | Where-Object Name -eq $spec.Key)
        if ($rule.Count -ne 1 -or -not (Test-ExpectedRule $rule[0] $spec)) {
            throw 'Windows не подтвердила правила блокировки Claude.'
        }
    }
}

function Remove-OwnedUninstallEntry([string]$GuardPath) {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\meenthropic'
    if (-not (Test-Path -LiteralPath $key)) { return }
    $entry = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    if ($entry -and $entry.UninstallString -and
        $entry.UninstallString.IndexOf($GuardPath, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        Remove-Item -LiteralPath $key -Force -Recurse
    }
}

function Remove-OwnedShortcut([string]$InstallDirectory) {
    $programs = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)
    if ([string]::IsNullOrEmpty($programs)) { return }
    $shortcut = Join-Path $programs 'meenthropic.lnk'
    if (-not (Test-Path -LiteralPath $shortcut -PathType Leaf)) { return }
    $target = [string](Join-Path $InstallDirectory 'meenthropic.exe')
    $shell = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($shortcut)
        if ([string]$link.TargetPath -eq $target) { Remove-Item -LiteralPath $shortcut -Force }
    } finally {
        if ($shell) { [Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null }
    }
}
