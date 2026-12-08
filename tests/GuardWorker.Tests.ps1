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
$result = Join-Path $temp 'result file.json'
$entered = Join-Path $temp 'entered'
$mutexName = 'Local\' + [IO.Path]::GetFileName($temp)
$mutex = [Threading.Mutex]::new($false, $mutexName)
try {
    @'
param([string]$Action, [string]$Result, [switch]$Worker)
$ErrorActionPreference = 'Stop'
if (-not $Worker) { exit 1 }
if ($Action -eq 'Arm') {
    [IO.File]::WriteAllText($Result, '{"Armed":true,"HasRules":true,"Version":"test","Error":"","Verified":true}')
    exit 0
}
$dir = Split-Path -Parent $Result
$mutex = [Threading.Mutex]::OpenExisting('Local\' + [IO.Path]::GetFileName($dir))
[void]$mutex.WaitOne()
[IO.File]::WriteAllText((Join-Path $dir 'entered'), [string]$PID)
Start-Sleep -Seconds 120
'@ | Set-Content -LiteralPath $fixture -Encoding ASCII

    $Action = 'Arm'
    $report = Invoke-GuardWorker $fixture $result 8000
    if (-not $report.Verified -or -not $report.Armed -or (Test-Path -LiteralPath $result)) {
        throw 'The guard supervisor did not return the result and clean up its output file.'
    }

    $Action = 'Release'
    $timedOut = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try { Invoke-GuardWorker $fixture $result 4000 | Out-Null }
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
    foreach ($file in @($fixture, $result, $entered)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($temp)
}
'Guard worker result, timeout and mutex release passed.'
