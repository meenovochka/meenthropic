$ErrorActionPreference = 'Stop'
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'Windows.ps1')
$parseTokens = $null
$parseErrors = $null
$guardScript = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $appRoot 'Guard.ps1'), [ref]$parseTokens, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0] }
$workerFunction = $guardScript.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-GuardWorker'
}, $true)
. ([ScriptBlock]::Create($workerFunction.Extent.Text))

$temp = Join-Path ([IO.Path]::GetTempPath()) ('meenthropic-worker-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
$fixture = Join-Path $temp 'fixture script.ps1'
$entered = Join-Path $temp 'entered'
$mutexName = 'Local\' + [IO.Path]::GetFileName($temp)
$mutex = [Threading.Mutex]::new($false, $mutexName)
try {
    @'
param([string]$Action, [string]$Entered)
$ErrorActionPreference = 'Stop'
if ($Action -eq 'Arm') {
    [Console]::WriteLine('{"Armed":true,"HasRules":true,"Version":"test","Error":"","Verified":true}')
    exit 0
}
$dir = Split-Path -Parent $Entered
$mutex = [Threading.Mutex]::OpenExisting('Local\' + [IO.Path]::GetFileName($dir))
[void]$mutex.WaitOne()
[IO.File]::WriteAllText($Entered, [string]$PID)
Start-Sleep -Seconds 120
'@ | Set-Content -LiteralPath $fixture -Encoding ASCII

    function New-WorkerFixture([string]$Action) {
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'))
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.Arguments = "-NoProfile -ExecutionPolicy RemoteSigned -File " + (Quote-MeenthropicArgument $fixture) +
            " -Action $Action -Entered " + (Quote-MeenthropicArgument $entered)
        $info
    }

    $report = Invoke-GuardWorker (New-WorkerFixture 'Arm') 8000
    if (-not $report.Verified -or -not $report.Armed) {
        throw 'The guard supervisor did not read the result from redirected stdout.'
    }

    $timedOut = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try { Invoke-GuardWorker (New-WorkerFixture 'Release') 4000 | Out-Null }
    catch { $timedOut = $true }
    if (-not $timedOut -or $watch.Elapsed.TotalSeconds -gt 10 -or -not (Test-Path -LiteralPath $entered)) {
        throw 'The guard worker did not start and time out within the expected bound.'
    }
    $fixturePid = [int][IO.File]::ReadAllText($entered)
    if (Get-Process -Id $fixturePid -ErrorAction SilentlyContinue) { throw 'The timed-out worker survived.' }
    try { $free = $mutex.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $free = $true }
    if (-not $free) { throw 'The timed-out worker left the mutex locked.' }
    $mutex.ReleaseMutex()
} finally {
    $mutex.Dispose()
    foreach ($file in @($fixture, $entered)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($temp)
}
'Guard worker result, timeout and mutex release passed.'

. (Join-Path $appRoot 'NetworkPolicy.ps1')

$sessionUser = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-111-222-333-1001')
$acl = New-GuardWatchLeaseAcl $sessionUser
$rules = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
$sessionRule = @($rules | Where-Object { $_.IdentityReference -eq $sessionUser })
$readRights = [Security.AccessControl.EventWaitHandleRights]'Synchronize, ReadPermissions'
if ($sessionRule.Count -ne 1 -or $sessionRule[0].EventWaitHandleRights -ne $readRights -or
    $sessionRule[0].AccessControlType -ne 'Allow') {
    throw 'The verified session user may only wait on the lease and read its permissions.'
}
$controllerSids = 'S-1-5-32-544', 'S-1-5-18'
$controllers = @($rules | Where-Object { $_.IdentityReference.Value -in $controllerSids })
if ($rules.Count -ne 3 -or $controllers.Count -ne 2 -or
    @($controllers | Where-Object { $_.EventWaitHandleRights -ne 'FullControl' -or $_.AccessControlType -ne 'Allow' }).Count -ne 0 -or
    $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') {
    throw 'Only Administrators and SYSTEM may control the lease, and Administrators must own it.'
}
'The lease grants the verified user read and wait access and reserves control for Administrators and SYSTEM.'

$guardMutexName = 'Local\' + [IO.Path]::GetFileName($temp) + '-release'
foreach ($name in 'Invoke-Guard') {
    $definition = $guardScript.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$group = 'test-owned'
$prefix = 'meenthropic-native-v1-'
$marker = 'meenthropic-nrpt-loopback-v1'
$script:firewall = @(
    [pscustomobject]@{ Group = $group; Name = $prefix + 'owned' },
    [pscustomobject]@{ Group = 'foreign'; Name = $prefix + 'foreign' },
    [pscustomobject]@{ Group = $group; Name = 'foreign' }
)
$script:dns = @(
    [pscustomobject]@{ DisplayName = $marker; Comment = $marker; Name = 'owned' },
    [pscustomobject]@{ DisplayName = $marker; Comment = 'foreign'; Name = 'foreign' }
)
$script:flushes = 0
$script:fixtureClient = $true
function Get-ClaudePackage { throw 'Package discovery must not be required for recovery.' }
function Remove-NetworkRecoveryTask {}
function Get-RecoveryCoworkService {}
function Get-CimInstance {
    if ($script:fixtureClient) { [pscustomobject]@{ Name='claude-ssh-proxy.exe'; ExecutablePath='C:\Fixture\claude-ssh-proxy.exe' } }
}
function Get-NetFirewallRule($PolicyStore) { $script:firewall }
function Get-NetFirewallApplicationFilter {
    [pscustomobject]@{ Program = 'C:\Fixture\claude-ssh-proxy.exe' }
}
function Get-DnsClientNrptRule { $script:dns }
function Remove-NetFirewallRule($InputObject, [switch]$Confirm) {
    $script:firewall = @($script:firewall | Where-Object Name -ne $InputObject.Name)
}
function Remove-DnsClientNrptRule($Name, [switch]$Force, [switch]$Confirm) {
    if (-not $Force) { throw 'The worker cannot prompt for confirmation.' }
    $script:dns = @($script:dns | Where-Object Name -ne $Name)
}
function Clear-DnsClientCache { $script:flushes++ }
$Action = 'Release'
$Recovery = $true
$blocked = $false
try { Invoke-Guard | Out-Null } catch { $blocked = $true }
if (-not $blocked -or $script:firewall.Count -ne 3 -or $script:dns.Count -ne 2) {
    throw 'Recovery lifted rules with a client still running.'
}
$script:fixtureClient = $false
$released = Invoke-Guard
$again = Invoke-Guard
if ($released.HasRules -or $again.HasRules -or $script:firewall.Count -ne 2 -or $script:dns.Count -ne 1 -or $script:flushes -ne 1) {
    throw 'Recovery did not preserve foreign rules or was not idempotent.'
}
'Guard recovery waited for the clients and removed only its own DNS and firewall rules.'
