$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$appRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $appRoot 'CleanReset.ps1')
. (Join-Path $appRoot 'Windows.ps1')

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$temp = Join-Path $tempBase ('meenthropic-clean-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
$homeDir = Join-Path $temp 'profile'
$outside = Join-Path $temp 'unrelated'
$local = Join-Path $homeDir 'local'
$roaming = Join-Path $homeDir 'roaming'
$custom = Join-Path $homeDir 'custom'
$tempPath = Join-Path $homeDir 'temp'
$session = 'b1629333-86e7-4af6-94b0-d4568138f6dd'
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
        (New-TestFile $local 'Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\Preferences'),
        (New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\config.json'),
        (New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\claude-code-sessions\metadata.json'),
        (New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\ccd-session-secrets\session'),
        (New-TestFile $local 'Claude-Data\window-state.json'),
        (New-TestFile $tempPath "claude\C--Fixture\$session\scratchpad\draft.txt"),
        (New-TestFile $tempPath "claude\$session\tasks\a36596a.output"),
        (New-TestFile $tempPath 'claude\C--Fixture\tasks\123a.output')
    )
    $vpn = New-TestFile $roaming 'Claude\Cache\profile.conf'
    $workConfig = Join-Path $homeDir 'work\project\old-config'
    $bundled = New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.330\10203040\claude.exe'
    $otherExe = New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\claude-code\not-a-version\claude.exe'
    $bootstrapPrograms = @(Get-ClaudeBundledCodePaths ([pscustomobject]@{ Family = 'Claude_pzs8sxrjxfjjc' }) $local $roaming)
    if ($bootstrapPrograms.Count -ne 1 -or $bootstrapPrograms[0] -ne $bundled) { throw 'Code program discovery did not stay inside the known cache layout.' }
    $kept = @(
        $vpn,
        $bundled,
        $otherExe,
        (New-TestFile $homeDir 'work\project\.claude\settings.json'),
        (New-TestFile $homeDir 'work\project\go.mod'),
        (New-TestFile $workConfig '.credentials.json'),
        (New-TestFile $homeDir '.claude\worktrees\project\source.go'),
        (New-TestFile $custom 'unrelated.txt'),
        (New-TestFile $local 'meenthropic\native.json'),
        (New-TestFile $roaming 'Claude\Cache\repo\.git\config'),
        (New-TestFile $outside 'keep'),
        (New-TestFile $local 'Claude-Data\unrelated\config.json'),
        (New-TestFile $local 'Claude-Data\claude_pzs8sxrjxfjjc\local-agent-mode-sessions\user-output.docx'),
        (New-TestFile $tempPath "claude\$session\tasks\keep.txt"),
        (New-TestFile $tempPath 'claude\unrelated\scratchpad\draft.txt')
    )
    [void](New-Item -ItemType Junction -Path $link -Target $outside)
    $inputs = @{ HomePath = $homeDir; LocalPath = $local; RoamingPath = $roaming; TempPath = $tempPath; CustomPaths = @($custom, $outside, $workConfig); Preserve = @($vpn) }
    $plan = Get-CleanResetPlan @inputs
    if (-not $plan.Items.Count -or $plan.Skipped -notcontains $link) { throw 'Preview missed known data or a reparse point.' }
    if (-not (Test-CleanResetPlanMatches $plan (Get-CleanResetPlan @inputs))) { throw 'An unchanged plan needs a second approval.' }
    $added = New-TestFile $roaming 'Claude\Cache\new-file'
    $changed = Get-CleanResetPlan @inputs
    if ($changed.Targets.Count -ne $plan.Targets.Count -or (Test-CleanResetPlanMatches $plan $changed)) {
        throw 'A file added inside an approved folder needs a second approval.'
    }
    [IO.File]::Delete($added)
    [IO.File]::AppendAllText($removed[0], '-replaced')
    if (Test-CleanResetPlanMatches $plan (Get-CleanResetPlan @inputs)) { throw 'Changed file content must invalidate approval.' }
    $plan = Get-CleanResetPlan @inputs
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
    $original = Get-Item -LiteralPath (Join-Path $outside 'keep')
    try {
        [Meenthropic.ResetDelete]::Remove((Join-Path $replaced 'keep'), $false,
            $original.CreationTimeUtc.ToFileTimeUtc(), $original.LastWriteTimeUtc.ToFileTimeUtc())
    } catch { }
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
'Clean Reset storage, complete approval, protected files and junction tests passed in a temporary profile.'
