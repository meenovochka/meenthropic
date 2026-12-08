$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'CleanReset.ps1')

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$temp = Join-Path $tempBase ('meenthropic-clean-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
$homeDir = Join-Path $temp 'profile'
$outside = Join-Path $temp 'unrelated'
$local = Join-Path $homeDir 'local'
$roaming = Join-Path $homeDir 'roaming'
$custom = Join-Path $homeDir 'custom'
$link = Join-Path $roaming 'Claude\Cache\linked'
$replaced = Join-Path $roaming 'Claude\Local Storage'

function New-TestFile([string]$Root, [string]$Relative) {
    $path = Join-Path $Root $Relative
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    [IO.File]::WriteAllText($path, 'synthetic fixture')
    return $path
}

try {
    $removed = @(
        (New-TestFile $homeDir '.claude.json'),
        (New-TestFile $homeDir '.claude\projects\example\session.jsonl'),
        (New-TestFile $custom '.credentials.json'),
        (New-TestFile $custom 'history.jsonl'),
        (New-TestFile $roaming 'Claude\.user-data-ids.test'),
        (New-TestFile $roaming 'Claude\Cache\safe'),
        (New-TestFile $local 'Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\Preferences')
    )
    $vpn = New-TestFile $roaming 'Claude\Cache\profile.conf'
    $workConfig = Join-Path $homeDir 'work\project\old-config'
    $kept = @(
        $vpn,
        (New-TestFile $homeDir 'work\project\.claude\settings.json'),
        (New-TestFile $homeDir 'work\project\go.mod'),
        (New-TestFile $workConfig '.credentials.json'),
        (New-TestFile $homeDir '.claude\worktrees\project\source.go'),
        (New-TestFile $custom 'unrelated.txt'),
        (New-TestFile $local 'meenthropic\native.json'),
        (New-TestFile $roaming 'Claude\Cache\repo\.git\config'),
        (New-TestFile $outside 'keep')
    )
    [void](New-Item -ItemType Junction -Path $link -Target $outside)
    $inputs = @{ HomePath = $homeDir; LocalPath = $local; RoamingPath = $roaming; CustomPaths = @($custom, $outside, $workConfig); Preserve = @($vpn) }
    $plan = Get-CleanResetPlan @inputs
    if (-not $plan.Items.Count -or $plan.Skipped -notcontains $link) { throw 'Preview missed known data or a reparse point.' }
    $result = Invoke-CleanReset $plan
    if ($result.Failed.Count -or $result.Remaining.Count) { throw ('Verified fixture deletion failed: ' + ($result.Failed -join ', ')) }
    foreach ($path in $removed) { if ([IO.File]::Exists($path)) { throw "Known data remains: $path" } }
    foreach ($path in $kept) { if (-not [IO.File]::Exists($path)) { throw "Protected data was touched: $path" } }
    if ((Get-CleanResetPlan @inputs).Items.Count) { throw 'Second scan found data after a complete cleanup.' }

    $leaf = New-TestFile $roaming 'Claude\Local Storage\keep'
    $stale = Get-CleanResetPlan @inputs
    [IO.File]::Delete($leaf)
    [IO.Directory]::Delete($replaced)
    [void](New-Item -ItemType Junction -Path $replaced -Target $outside)
    $result = Invoke-CleanReset $stale
    if (-not $result.Remaining.Count -or -not [IO.File]::Exists((Join-Path $outside 'keep'))) {
        throw 'Substituting a junction after scanning escaped the approved tree.'
    }
    try { [Meenthropic.ResetDelete]::Remove((Join-Path $replaced 'keep'), $false) } catch { }
    if (-not [IO.File]::Exists((Join-Path $outside 'keep'))) { throw 'File-handle validation followed a redirected ancestor.' }
} finally {
    foreach ($junction in @($link, $replaced)) {
        $item = Get-Item -LiteralPath $junction -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [IO.Directory]::Delete($junction) }
    }
    $resolved = (Resolve-Path -LiteralPath $temp).Path
    if ($resolved -ne $temp -or -not $resolved.StartsWith($tempBase + '\meenthropic-clean-test-', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to delete an unexpected fixture path.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
'Clean Reset allowlist, custom scope, protected files, junction substitution and verification passed in a temporary profile.'
