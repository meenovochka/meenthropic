$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'Windows.ps1')
. (Join-Path $appRoot 'NetworkPolicy.ps1')
$parseTokens = $null
$parseErrors = $null
$guardScript = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $appRoot 'Guard.ps1'), [ref]$parseTokens, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0] }
foreach ($name in 'Get-GuardSpec', 'Get-ExpectedRules', 'Get-StandaloneExpectedRules', 'Get-GuardSnapshot',
                  'Test-ProfilesEnabled', 'Get-PersistentExpectedRules', 'Test-PersistentProtection', 'New-DeferredCleanup',
                  'Set-ClaudeUpdatePolicy') {
    $definition = $guardScript.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}

$policyRoot = 'HKCU:\SOFTWARE\meenthropic-updatepolicy-' + [guid]::NewGuid().ToString('N')
try {
    Set-ClaudeUpdatePolicy 'Disable' $policyRoot
    if ([int](Get-ItemProperty -LiteralPath $policyRoot -Name 'disableAutoUpdates').disableAutoUpdates -ne 1) {
        throw 'Set-ClaudeUpdatePolicy Disable did not write the DWORD policy value.'
    }
    Set-ClaudeUpdatePolicy 'Disable' $policyRoot
    if ([int](Get-ItemProperty -LiteralPath $policyRoot -Name 'disableAutoUpdates').disableAutoUpdates -ne 1) {
        throw 'A repeated Disable did not keep the policy value.'
    }
    [void](New-ItemProperty -LiteralPath $policyRoot -Name 'otherPolicy' -PropertyType DWord -Value 2 -Force)
    Set-ClaudeUpdatePolicy 'Enable' $policyRoot
    $names = @((Get-Item -LiteralPath $policyRoot).GetValueNames() | Where-Object { $_ })
    if ($names.Count -ne 1 -or $names[0] -ne 'otherPolicy' -or
        [int](Get-ItemProperty -LiteralPath $policyRoot -Name 'otherPolicy').otherPolicy -ne 2) {
        throw 'Enable did not remove only the disableAutoUpdates value and keep the foreign policy intact.'
    }
    Remove-ItemProperty -LiteralPath $policyRoot -Name 'otherPolicy'
    Set-ClaudeUpdatePolicy 'Enable' $policyRoot
    if (Test-Path -LiteralPath $policyRoot) { throw 'Enable left an empty policy key behind.' }
    Set-ClaudeUpdatePolicy 'Enable' $policyRoot
    'Claude update policy Disable/Enable wrote the DWORD, stayed idempotent and removed only its own key.'
} finally {
    if (Test-Path -LiteralPath $policyRoot) { Remove-Item -LiteralPath $policyRoot -Recurse -Force }
}

$script:store = @()
$script:nrpt = @()
$script:flushes = 0
$script:sabotage = $false
$script:failPattern = $null
$script:failRename = $false
$script:activeStore = $null
$script:activateNewRules = $false
$script:firewallEnabled = $true
function Get-ClaudePackage { throw 'Package discovery is mocked for the design test.' }
function Test-Guard($Package) { return $false }
function Get-ClaudeBundledCodePaths($Package) { return @() }
function Get-NetFirewallRule([string]$PolicyStore) {
    if ($PolicyStore -eq 'ActiveStore' -and $null -ne $script:activeStore) { return $script:activeStore }
    return $script:store
}
function Get-NetFirewallAddressFilter([Parameter(ValueFromPipeline)]$Rule) {
    process { [pscustomobject]@{ RemoteAddress = $Rule.RemoteAddress } }
}
function Get-NetFirewallApplicationFilter([Parameter(ValueFromPipeline)]$Rule) {
    process { [pscustomobject]@{ Program = $Rule.Program; Package = $Rule.Package } }
}
function Get-NetFirewallServiceFilter([Parameter(ValueFromPipeline)]$Rule) {
    process { [pscustomobject]@{ Service = $Rule.Service } }
}
function Get-NetFirewallProfile([string]$PolicyStore) {
    if (-not $script:firewallEnabled) { return @() }
    @(
        [pscustomobject]@{ Enabled = 'True'; AllowLocalFirewallRules = 'True' },
        [pscustomobject]@{ Enabled = 'True'; AllowLocalFirewallRules = 'True' },
        [pscustomobject]@{ Enabled = 'True'; AllowLocalFirewallRules = 'True' }
    )
}
function Rename-NetFirewallRule([string]$Name, [string]$NewName) {
    if ($script:failRename) { throw 'Mocked Windows failure while renaming the rule.' }
    $script:store = @($script:store | ForEach-Object { if ($_.Name -eq $Name) { $_.Name = $NewName }; $_ })
    if ($null -ne $script:activeStore) {
        $script:activeStore = @($script:activeStore | ForEach-Object { if ($_.Name -eq $Name) { $_.Name = $NewName }; $_ })
    }
}
function Copy-FixtureRule($Rule) {
    [pscustomobject]@{
        Name = $Rule.Name; DisplayName = $Rule.DisplayName; Group = $Rule.Group; Enabled = $Rule.Enabled
        Action = $Rule.Action; Direction = $Rule.Direction; Profile = $Rule.Profile
        RemoteAddress = @($Rule.RemoteAddress); Program = $Rule.Program; Package = $Rule.Package; Service = $Rule.Service
    }
}
function New-NetFirewallRule {
    param([string]$Name, [string]$DisplayName, [string]$Group, [string]$PolicyStore, [string]$Direction,
          [string]$Action, [string]$Profile, $RemoteAddress, $Package, $Program, $Service)
    if ($script:failPattern -and $Name -like $script:failPattern) { throw 'Mocked Windows failure while creating the rule.' }
    if ($script:sabotage) { $Action = 'Allow' }
    $record = [pscustomobject]@{
        Name = $Name; DisplayName = $DisplayName; Group = $Group; Enabled = 'True'; Action = $Action
        Direction = $Direction; Profile = $Profile; RemoteAddress = @($RemoteAddress)
        Program = $Program; Package = $Package; Service = $Service
    }
    $script:store += $record
    if ($null -ne $script:activeStore -and $script:activateNewRules) { $script:activeStore += (Copy-FixtureRule $record) }
}
function Remove-NetFirewallRule {
    param($InputObject, [switch]$Confirm)
    $script:store = @($script:store | Where-Object Name -ne $InputObject.Name)
    if ($null -ne $script:activeStore) {
        $script:activeStore = @($script:activeStore | Where-Object Name -ne $InputObject.Name)
    }
}
function Get-DnsClientNrptRule { return $script:nrpt }
function Remove-DnsClientNrptRule {
    param($Name, [switch]$Force, [switch]$Confirm)
    if (-not $Force) { throw 'The design test cannot prompt for confirmation.' }
    $script:nrpt = @($script:nrpt | Where-Object Name -ne $Name)
}
function Clear-DnsClientCache { $script:flushes++ }

function New-FixtureRule([string]$Name, [string]$GroupName, [string]$Direction, $Program, $Package, $Service, $Ranges) {
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Group = $GroupName; Enabled = 'True'; Action = 'Block'
        Direction = $Direction; Profile = 'Any'; RemoteAddress = @($Ranges)
        Program = $Program; Package = $Package; Service = $Service
    }
}
function Assert-Ranges($Rule, [string[]]$Expected, [string]$What) {
    $actual = @(($Rule | Get-NetFirewallAddressFilter).RemoteAddress)
    $normalized = @($actual | ForEach-Object { if ($_ -eq '::') { '::/128' } else { $_ } })
    if ($normalized.Count -ne $Expected.Count -or @(Compare-Object $normalized $Expected).Count -gt 0) {
        throw "The $What rule does not carry the expected remote addresses."
    }
}

Import-MeenthropicWindows
$sid = [Meenthropic.NativeWindows]::PackageSid('Claude_pzs8sxrjxfjjc')
$package = [pscustomobject]@{
    Family = 'Claude_pzs8sxrjxfjjc'
    Directory = Join-Path $env:TEMP ('meenthropic-protection-' + [guid]::NewGuid().ToString('N'))
    Executables = @('C:\Fixture\Claude\app\resources\claude.exe', 'C:\Fixture\Claude\app\resources\claude-code.exe')
    Version = '1.2.3'
}
[void][IO.Directory]::CreateDirectory($package.Directory)
try {
    $specs = @(Get-ExpectedRules $package)
    if ($specs.Count -ne 7) { throw 'The expected rule set does not cover the package, executables and DNS.' }
    foreach ($spec in @($specs | Where-Object { $_.Key -ne ($prefix + 'dns-Outbound') })) {
        if (@(Compare-Object @($spec.Ranges) @($protectedRanges)).Count -gt 0) {
            throw 'A Claude rule does not reserve the meenthropic proxy loopback address.'
        }
    }
    $dnsSpec = @($specs | Where-Object { $_.Key -eq ($prefix + 'dns-Outbound') })
    if ($dnsSpec.Count -ne 1 -or $dnsSpec[0].Kind -ne 'Service' -or $dnsSpec[0].Value -ne 'Dnscache' -or
        @(Compare-Object @($dnsSpec[0].Ranges) @($dnsBlockRanges)).Count -gt 0) {
        throw 'The session DNS rule does not keep the local resolver reachable.'
    }
    $standalone = @(Get-StandaloneExpectedRules)
    if ($standalone.Count -ne 2 -or @($standalone | Where-Object {
        $_.Kind -ne 'Package' -or $_.Value -ne $sid -or
        @(Compare-Object @($_.Ranges) @($protectedRanges)).Count -gt 0 }).Count) {
        throw 'The standalone protection does not block the Claude package family.'
    }
    'The expected rules reserve 127.0.0.2 for the meenthropic proxy and keep the local DNS resolver reachable.'

    $old = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255', '::/128', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $old),
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $old),
        (New-FixtureRule ($prefix + 'exe-0-Inbound') $group 'Inbound' 'C:\Old\Claude\claude.exe' $null $null $old),
        (New-FixtureRule ($prefix + 'exe-0-Outbound') $group 'Outbound' 'C:\Old\Claude\claude.exe' $null $null $old),
        (New-FixtureRule ($prefix + 'exe-3-Outbound') $group 'Outbound' 'C:\Old\Claude\removed.exe' $null $null $old),
        (New-FixtureRule 'foreign-rule' 'foreign' 'Outbound' $null $null $null $old)
    )
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $byName = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $byName[$rule.Name] = $rule }
    if ($byName.Count -ne 8 -or -not $byName.ContainsKey('foreign-rule') -or $byName.ContainsKey(($prefix + 'exe-3-Outbound'))) {
        throw 'Synchronization did not keep foreign rules or did not drop rules of a previous Claude version.'
    }
    $packageRule = $byName[($prefix + 'package-Inbound')]
    if ($packageRule.Package -ne $sid -or $packageRule.Action -ne 'Block') { throw 'The package rule lost its target.' }
    Assert-Ranges $packageRule $protectedRanges 'package'
    $exeRule = $byName[($prefix + 'exe-0-Outbound')]
    if ($exeRule.Program -ne 'C:\Fixture\Claude\app\resources\claude.exe') { throw 'The executable rule kept a stale path.' }
    Assert-Ranges $exeRule $protectedRanges 'executable'
    $dnsRule = $byName[($prefix + 'dns-Outbound')]
    if ($dnsRule.Service -ne 'Dnscache') { throw 'The session DNS rule lost its service.' }
    Assert-Ranges $dnsRule $dnsBlockRanges 'DNS'
    'An update from an earlier build replaced stale Claude rules and preserved foreign ones.'

    $script:sabotage = $true
    $script:store = @()
    $failed = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $failed = $true }
    $script:sabotage = $false
    if (-not $failed) { throw 'Synchronization accepted rules that Windows did not confirm as blocking.' }
    'Synchronization failed closed when Windows did not confirm blocking rules.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $old)
    )
    $script:failPattern = '*-replace-*'
    $failed = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $failed = $true }
    $script:failPattern = $null
    if (-not $failed) { throw 'Synchronization accepted a replacement that Windows did not create.' }
    $stale = @($script:store | Where-Object Name -eq ($prefix + 'package-Outbound'))
    if ($stale.Count -ne 1 -or $stale[0].Action -ne 'Block' -or
        @(Compare-Object @($stale[0].RemoteAddress) $old).Count -gt 0) {
        throw 'A failed replacement removed or weakened the working outbound block.'
    }
    if (@($script:store | Where-Object Name -like '*-replace-*').Count -gt 0) {
        throw 'A failed replacement left a temporary rule behind.'
    }
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $retried = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $retried[$rule.Name] = $rule }
    if ($retried.Count -ne 7 -or @($retried.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        @(Compare-Object @($retried[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0) {
        throw 'The retried synchronization did not converge to the full confirmed rule set.'
    }
    'A failed rule replacement kept the working block until the replacement was confirmed, and a retry converged.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $old)
    )
    $script:failRename = $true
    $failed = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $failed = $true }
    $script:failRename = $false
    if (-not $failed) { throw 'Synchronization accepted a replacement that was never renamed to the permanent rule.' }
    if (@($script:store | Where-Object Name -eq ($prefix + 'package-Outbound')).Count) {
        throw 'The rename failure test expected the old rule to be gone before the rename broke.'
    }
    $blocked = @($script:store | Where-Object {
        $_.Name -like ($prefix + 'package-Outbound-replace-*') -and $_.Action -eq 'Block' -and
        @(Compare-Object @($_.RemoteAddress) $protectedRanges).Count -eq 0
    })
    if ($blocked.Count -ne 1) {
        throw 'A rename failure after the old rule was removed left no working outbound block.'
    }
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $recovered = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $recovered[$rule.Name] = $rule }
    if ($recovered.Count -ne 7 -or @($recovered.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        $recovered[($prefix + 'package-Outbound')].Action -ne 'Block' -or
        @(Compare-Object @($recovered[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0) {
        throw 'The retry after a rename failure did not converge to the confirmed permanent rule set.'
    }
    'A rename failure after the old rule was removed kept the confirmed replacement in force, and a retry converged.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $old)
    )
    $script:activeStore = @($script:store | ForEach-Object { Copy-FixtureRule $_ })
    $script:activateNewRules = $false
    $lagged = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $lagged = $true }
    if (-not $lagged) { throw 'Synchronization confirmed a replacement that was not active in ActiveStore.' }
    $heldOld = @($script:store | Where-Object Name -eq ($prefix + 'package-Outbound'))
    if ($heldOld.Count -ne 1 -or $heldOld[0].Action -ne 'Block' -or
        @(Compare-Object @($heldOld[0].RemoteAddress) $old).Count -gt 0) {
        throw 'An inactive replacement removed or weakened the working outbound block.'
    }
    'A replacement written but not active kept the working outbound block in place.'

    $lagged = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $lagged = $true }
    $pending = @($script:store | Where-Object { $_.Name -like ($prefix + 'package-Outbound-replace-*') })
    if (-not $lagged -or $pending.Count -ne 1 -or
        @($script:store | Where-Object Name -eq ($prefix + 'package-Outbound')).Count -ne 1) {
        throw 'The retry did not reuse the single pending replacement while it stayed inactive.'
    }
    'A retry while the replacement stayed inactive reused the pending rule and kept the old block.'

    foreach ($temp in $pending) { $script:activeStore += (Copy-FixtureRule $temp) }
    $script:activateNewRules = $true
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $converged = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $converged[$rule.Name] = $rule }
    if ($converged.Count -ne 7 -or @($converged.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        $converged[($prefix + 'package-Outbound')].Action -ne 'Block' -or
        @(Compare-Object @($converged[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0) {
        throw 'The synchronization after activation did not converge without leftovers.'
    }
    $script:activeStore = $null
    $script:activateNewRules = $false
    'Once the replacement became active, synchronization converged with no temporary leftovers.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $old),
        (New-FixtureRule ($prefix + 'package-Outbound-replace-abandoned') $group 'Outbound' $null $sid $null $protectedRanges)
    )
    $abandoned = @($script:store | Where-Object Name -like '*-replace-abandoned')
    $abandoned[0].Action = 'Allow'
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $healed = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $healed[$rule.Name] = $rule }
    if ($healed.Count -ne 7 -or @($healed.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        $healed[($prefix + 'package-Outbound')].Action -ne 'Block' -or
        @(Compare-Object @($healed[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0) {
        throw 'Recovery did not replace a temporary rule with invalid filters and clean it up.'
    }
    $script:store += (New-FixtureRule ($prefix + 'package-Outbound-replace-straggler') $group 'Outbound' $null $sid $null $old)
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $swept = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $swept[$rule.Name] = $rule }
    if ($swept.Count -ne 7 -or @($swept.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        $swept[($prefix + 'package-Outbound')].Action -ne 'Block' -or
        @(Compare-Object @($swept[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0) {
        throw 'A straggler temporary rule survived synchronization with a correct permanent rule.'
    }
    'Invalid temporary rules were replaced and cleaned up, including stragglers beside a correct permanent rule.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'package-Outbound-replace-lagged') $group 'Outbound' $null $sid $null $protectedRanges)
    )
    $script:activeStore = @(Copy-FixtureRule (@($script:store | Where-Object Name -like '*-replace-lagged'))[0])
    $script:activateNewRules = $true
    $lagged = $false
    try { Sync-ExpectedRules @(Get-ExpectedRules $package) } catch { $lagged = $true }
    if (-not $lagged) { throw 'Synchronization removed a temporary block while the permanent rule was not active yet.' }
    if (@($script:store | Where-Object Name -like '*-replace-lagged').Count -ne 1 -or
        @($script:activeStore | Where-Object Name -like '*-replace-lagged').Count -ne 1) {
        throw 'The timeout did not keep the temporary block that was still in effect.'
    }
    if (@($script:activeStore | Where-Object Name -eq ($prefix + 'package-Outbound')).Count) {
        throw 'The permanent rule was treated as active before Windows activated it.'
    }
    'A leftover temporary rule survived the timeout while the permanent rule was not yet active.'
    $script:activeStore += (Copy-FixtureRule (@($script:store | Where-Object Name -eq ($prefix + 'package-Outbound'))[0]))
    Sync-ExpectedRules @(Get-ExpectedRules $package)
    $sweptStores = @{}
    foreach ($rule in @(Get-NetFirewallRule PersistentStore)) { $sweptStores[$rule.Name] = $rule }
    if ($sweptStores.Count -ne 7 -or @($sweptStores.Keys | Where-Object { $_ -like '*-replace-*' }).Count -gt 0 -or
        $sweptStores[($prefix + 'package-Outbound')].Action -ne 'Block' -or
        @(Compare-Object @($sweptStores[($prefix + 'package-Outbound')].RemoteAddress) $protectedRanges).Count -gt 0 -or
        @($script:activeStore | Where-Object Name -like '*-replace-*').Count) {
        throw 'The follow-up synchronization did not remove the leftover after the permanent rule became active.'
    }
    $script:activeStore = $null
    $script:activateNewRules = $false
    'Once the permanent rule became active, the leftover temporary block was removed from both stores.'

    $script:store = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'dns-Outbound') $group 'Outbound' $null $null 'Dnscache' $dnsBlockRanges),
        (New-FixtureRule 'foreign-rule' 'foreign' 'Outbound' $null $null $null $old)
    )
    $script:nrpt = @(
        [pscustomobject]@{ DisplayName = $marker; Comment = $marker; Name = 'owned' },
        [pscustomobject]@{ DisplayName = $marker; Comment = 'foreign'; Name = 'foreign' }
    )
    Restore-OwnedNetworkPolicy
    if (@(Get-SessionFirewall PersistentStore).Count -or
        @($script:nrpt | Where-Object Name -ne 'foreign').Count -or $script:flushes -ne 1 -or
        @(Get-PersistentFirewall PersistentStore).Count -ne 1) {
        throw 'Restore did not lift only the session DNS state.'
    }
    Remove-OwnedProtection
    $remaining = @(Get-NetFirewallRule PersistentStore)
    if ($remaining.Count -ne 1 -or $remaining[0].Name -ne 'foreign-rule' -or
        @(Get-PersistentFirewall PersistentStore).Count) {
        throw 'Uninstall cleanup did not remove only the owned persistent rules.'
    }
    Remove-OwnedProtection
    if (@(Get-NetFirewallRule PersistentStore).Count -ne 1) { throw 'The second cleanup run changed foreign rules.' }
    'Exit lifted the session state while persistent protection survived, and uninstall removed only owned rules.'

    $script:nrpt = @()
    $script:flushes = 0
    $fullProtection = @(
        (New-FixtureRule ($prefix + 'package-Inbound') $group 'Inbound' $null $sid $null $protectedRanges),
        (New-FixtureRule ($prefix + 'package-Outbound') $group 'Outbound' $null $sid $null $protectedRanges)
    )
    $script:store = $fullProtection
    $snapshot = Get-GuardSnapshot
    if ($snapshot.Armed -or $snapshot.HasRules -or -not $snapshot.Locked) {
        throw 'A complete persistent protection was not reported as locked.'
    }
    $script:store = @($fullProtection | Where-Object Name -ne ($prefix + 'package-Outbound'))
    $snapshot = Get-GuardSnapshot
    if ($snapshot.Locked) { throw 'An inbound-only rule set was reported as locked protection.' }
    $script:firewallEnabled = $false
    $script:store = $fullProtection
    $snapshot = Get-GuardSnapshot
    if ($snapshot.Locked) { throw 'Locked protection was reported while the firewall was disabled.' }
    $script:firewallEnabled = $true
    $script:store = @($fullProtection + (New-FixtureRule ($prefix + 'dns-Outbound') $group 'Outbound' $null $null 'Dnscache' $dnsBlockRanges))
    $snapshot = Get-GuardSnapshot
    if (-not $snapshot.HasRules -or -not $snapshot.Locked -or $snapshot.Armed) {
        throw 'The snapshot did not separate the session state from the persistent protection.'
    }
    $script:store = @()
    $snapshot = Get-GuardSnapshot
    if ($snapshot.HasRules -or $snapshot.Locked) { throw 'An idle machine was reported as protected.' }
    'The snapshot confirms Locked only on a firewall with the full outbound block set.'

    $deferDir = Join-Path $env:TEMP ('meenthropic-deferred-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($deferDir)
    $reinstalledId = [guid]::NewGuid().ToString('N')
    $ownInstanceId = [guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText((Join-Path $deferDir 'instance.id'), $ownInstanceId)
    [IO.File]::WriteAllText((Join-Path $deferDir 'meenthropic-guard.exe'), 'fixture')
    & powershell.exe -NoProfile -Command (New-DeferredCleanup $deferDir $reinstalledId) | Out-Null
    if (-not (Test-Path -LiteralPath $deferDir)) { throw 'Deferred cleanup deleted a directory belonging to a newer installation.' }
    & powershell.exe -NoProfile -Command (New-DeferredCleanup $deferDir $ownInstanceId) | Out-Null
    if (Test-Path -LiteralPath $deferDir) { throw 'Deferred cleanup did not remove its own installation directory.' }
    if (@(Get-ChildItem -LiteralPath $env:TEMP -Filter ([IO.Path]::GetFileName($deferDir) + '.removed-*')).Count) {
        throw 'Deferred cleanup left a quarantined copy of the removed installation behind.'
    }
    'Deferred cleanup touched only the instance it belonged to.'

    $raceDir = Join-Path $env:TEMP ('meenthropic-race-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($raceDir)
    $removedInstanceId = [guid]::NewGuid().ToString('N')
    $reinstalledInstanceId = [guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText((Join-Path $raceDir 'instance.id'), $removedInstanceId)
    $gate = [Threading.Mutex]::new($false, 'Global\meenthropic-setup')
    [void]$gate.WaitOne()
    $child = Start-Process -FilePath (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe') `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', (New-DeferredCleanup $raceDir $removedInstanceId)) `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    Remove-Item -LiteralPath $raceDir -Recurse -Force
    [void][IO.Directory]::CreateDirectory($raceDir)
    [IO.File]::WriteAllText((Join-Path $raceDir 'instance.id'), $reinstalledInstanceId)
    [IO.File]::WriteAllText((Join-Path $raceDir 'meenthropic-guard.exe'), 'reinstalled fixture')
    $gate.ReleaseMutex()
    $gate.Dispose()
    if (-not $child.WaitForExit(30000)) { $child.Kill(); $child.Dispose(); throw 'The deferred cleanup did not finish after the reinstall.' }
    $child.Dispose()
    if (-not (Test-Path -LiteralPath (Join-Path $raceDir 'instance.id')) -or
        (Get-Content -LiteralPath (Join-Path $raceDir 'instance.id') -Raw).Trim() -ne $reinstalledInstanceId) {
        throw 'Deferred cleanup destroyed a copy that a reinstall had already replaced.'
    }
    Remove-Item -LiteralPath $raceDir -Recurse -Force
    'Deferred cleanup stopped at the shared mutex gate when a reinstall replaced the old instance.'

    $uninstallFunction = $guardScript.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-OwnedUninstall'
    }, $true)
    if (-not $uninstallFunction) { throw 'Invoke-OwnedUninstall is missing from Guard.ps1.' }
    $uninstallBody = $uninstallFunction.Extent.Text
    $launchIndex = $uninstallBody.IndexOf('Start-Process')
    $entryIndex = $uninstallBody.IndexOf('Remove-OwnedUninstallEntry')
    if ($launchIndex -lt 0 -or $entryIndex -lt 0 -or $launchIndex -gt $entryIndex) {
        throw 'Uninstall must launch the deferred cleanup before removing the uninstall entry.'
    }
    'Uninstall keeps the Windows uninstall entry until the deferred cleanup has launched.'

    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\meenthropic'
    $entryExisted = Test-Path -LiteralPath $key
    $programs = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)
    $shortcut = Join-Path $programs 'meenthropic.lnk'
    $shortcutExisted = Test-Path -LiteralPath $shortcut -PathType Leaf
    Remove-OwnedUninstallEntry 'C:\__meenthropic_missing__\meenthropic-guard.exe'
    Remove-OwnedShortcut (Join-Path $env:TEMP 'meenthropic-protection-missing')
    if ((Test-Path -LiteralPath $key) -ne $entryExisted -or
        (Test-Path -LiteralPath $shortcut -PathType Leaf) -ne $shortcutExisted) {
        throw 'Cleanup removed an uninstall entry or shortcut that does not belong to this installation.'
    }
    'Uninstall entry and shortcut cleanup stayed scoped to a matching installation.'
} finally {
    [void][IO.Directory]::Delete($package.Directory)
}
'Persistent protection design tests passed.'
