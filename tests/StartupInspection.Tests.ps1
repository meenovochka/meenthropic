$ErrorActionPreference = 'Stop'
$appRoot = Split-Path -Parent $PSScriptRoot
$app = [IO.File]::ReadAllText((Join-Path $appRoot 'NativeApp.ps1'))
$app = $app.Replace('$PSScriptRoot', '$appRoot') -replace '(?m)^Start-MeenthropicWindow\r?$', ''
. ([ScriptBlock]::Create($app))
$ui.Transport.SelectedIndex = 0

function New-InspectionFixture([DateTime]$Started) {
    $process = [pscustomobject]@{ HasExited = $false; Killed = $false; Disposed = $false }
    $process | Add-Member ScriptMethod Kill { $this.Killed = $true; $this.HasExited = $true }
    $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $this.HasExited }
    $process | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
    [pscustomobject]@{
        Action = 'Inspect'; Process = $process; Started = $Started
        Reply = $null
    }
}

$pending = New-InspectionFixture ([DateTime]::UtcNow)
$script:policy = $pending
$ui.ProfilePath.Text = ''
if ($ui.Connect.IsEnabled) { throw 'Connection setup is enabled without a WireGuard profile.' }
$ui.ProfilePath.Text = 'C:\fixture\WireGuard.conf'
Update-View
if (-not $ui.Browse.IsEnabled -or -not $ui.Connect.IsEnabled) {
    throw 'A read-only inspection disabled profile selection or connection setup.'
}
if ($ui.Launch.IsEnabled) { throw 'Claude became launchable before protection was verified.' }
if ($ui.Message.Text -notmatch 'Подготовить подключение') { throw 'The ready-to-connect hint was not shown.' }
if (-not $ui.Message.IsReadOnly) { throw 'The connection message is editable.' }
$ui.Message.SelectAll()
if ($ui.Message.SelectedText -ne $ui.Message.Text -or -not [Windows.Input.ApplicationCommands]::Copy.CanExecute($null, $ui.Message)) {
    throw 'The connection message cannot be selected and copied.'
}

$pending.Started = [DateTime]::UtcNow.AddSeconds(-7)
Read-Policy
if ($script:policy -or -not $pending.Process.Killed -or -not $pending.Process.Disposed) {
    throw 'An expired inspection was not stopped and cleared.'
}
if (-not $ui.Connect.IsEnabled) { throw 'The timed-out inspection left the window disabled.' }

$inspection = New-InspectionFixture ([DateTime]::UtcNow)
$inspection.Process.HasExited = $true
$inspection.Process | Add-Member NoteProperty ExitCode 0
$response = [Threading.Tasks.Task]::FromResult('{"Verified":true,"Armed":true,"HasRules":true,"Version":"1.0.0.0","Error":""}')
$inspection | Add-Member NoteProperty Output $response
$script:policy = $inspection
Read-Policy
if (-not $script:guard.HasRules -or $script:guard.Armed -or $ui.Launch.IsEnabled) {
    throw 'The read-only inspection was treated as affirmative authorization to launch Claude.'
}

$script:engine = [pscustomobject]@{}
$script:guard = [pscustomobject]@{ Armed = $false; HasRules = $true }
Update-View
if (-not $ui.Connect.IsEnabled -or $ui.Browse.IsEnabled -or $ui.Launch.IsEnabled) {
    throw 'A failed guard did not allow retrying with the running tunnel while Claude stayed disabled.'
}
$script:engine = $null

function Assert-Banner([string]$Tone, [string]$StartColor) {
    Update-View
    $gradient = $ui.ConnectionBanner.Background
    if ($ui.ConnectionBanner.Tag -ne $Tone -or
        $gradient -isnot [Windows.Media.LinearGradientBrush] -or
        $gradient.GradientStops[0].Color.ToString() -ne $StartColor) {
        throw "The connection banner did not show the expected tone for $Tone."
    }
}

$script:guard = $null
Assert-Banner Idle '#FF20372A'
$script:startingConnection = $true
Assert-Banner Busy '#FF53381E'
if ($ui.Connect.IsEnabled -or $ui.Launch.IsEnabled) { throw 'A primary action is enabled while starting the engine.' }
$script:startingConnection = $false

function Get-ClaudeDesktopState($Package) {
    [pscustomobject]@{ DesktopRunning = $script:mockClaudeRunning; CanStop = $script:mockClaudeRunning; Label = 'Test' }
}
function Test-ClaudeRunning { return $script:mockClaudeRunning }
function Invoke-LocalApi($Registration, $Operation, $Method) {
    if ($Operation -ne 'lock' -or $Method -ne 'POST') { throw 'Unexpected network action from design test.' }
    return [pscustomobject]@{ Unlocked = $false; Logging = $true; Accepted = 2 }
}
$script:mockClaudeRunning = $false
$script:engine = [pscustomobject]@{}
$script:guard = [pscustomobject]@{ Armed = $true; HasRules = $true }
$script:probe = [pscustomobject]@{}
Assert-Banner Busy '#FF53381E'
if ($ui.Launch.Visibility -ne 'Collapsed') { throw 'Launch is visible while the first probe is running.' }
$script:probe = $null
$script:connectionFailed = $true
Assert-Banner Error '#FF532C2B'
if (-not $ui.Connect.IsEnabled -or -not $ui.Probe.IsEnabled) { throw 'The failed probe cannot be retried.' }
function Start-Probe { $script:retriedProbe = $true }
$script:retriedProbe = $false
$ui.Connect.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
if (-not $script:retriedProbe) { throw 'Retry did not call the tunnel probe.' }

$script:connectionFailed = $false
$script:checked = [pscustomobject]@{ DNS = $true; HTTPS = 403 }
Assert-Banner Ready '#FF245437'
if (-not $ui.Launch.IsEnabled -or $ui.Launch.Visibility -ne 'Visible' -or $ui.Connect.Visibility -ne 'Collapsed') {
    throw 'The verified tunnel did not expose launch as its primary action.'
}
$script:mockClaudeRunning = $true
$script:launched = $true
$script:status = [pscustomobject]@{ Unlocked = $true; Logging = $true; Accepted = 2 }
Assert-Banner Ready '#FF245437'
if ($ui.Launch.IsEnabled) { throw 'The running Claude can be launched a second time.' }
$trayLock.PerformClick()
Assert-Banner Error '#FF532C2B'
if (-not $ui.Launch.IsEnabled -or $ui.BannerTitle.Text -notmatch 'заблокирована' -or $tray.Text -notmatch 'заблокирована') {
    throw 'A manual network lock did not show the block and the resume action.'
}
$script:mockClaudeRunning = $false
$script:engine = $null

$script:guard = $null
$ui.Transport.SelectedIndex = 1
if (-not $ui.Connect.IsEnabled -or $ui.Connect.Content -ne 'Запустить Tailscale' -or $ui.WireGuardOptions.Visibility -ne 'Collapsed') {
    throw 'Selecting Tailscale did not show the embedded-node startup action.'
}
$script:engine = [pscustomobject]@{}
$script:tailscaleState = [pscustomobject]@{ State = 'NeedsLogin'; Ready = $false; Nodes = @(); Selected = '' }
Update-View
if ($ui.TailscaleLogin.Visibility -ne 'Visible' -or $ui.Connect.IsEnabled -or $ui.Launch.IsEnabled) {
    throw 'Tailscale enabled the protected session before login and exit selection.'
}
$script:engine = $null
$script:tailscaleState = $null
$ui.Transport.SelectedIndex = 0

$script:claudeUpdatesDisabled = $false
Update-View
if ($ui.ClaudePolicy.Content -ne 'Отключить автообновление Claude' -or -not $ui.ClaudePolicy.IsEnabled) {
    throw 'The auto-update toggle did not offer to disable Claude auto-updates.'
}
$script:claudeUpdatesDisabled = $true
Update-View
if ($ui.ClaudePolicy.Content -ne 'Вернуть автообновление Claude') {
    throw 'The disabled auto-update policy did not offer to restore auto-updates.'
}
$script:updatePolicyJob = [pscustomobject]@{ Process = [pscustomobject]@{ HasExited = $false } }
Update-View
if ($ui.ClaudePolicy.IsEnabled) { throw 'A pending policy change did not block the toggle.' }
$script:updatePolicyJob = $null
$script:claudeUpdatesDisabled = $false

$onClose = New-InspectionFixture ([DateTime]::UtcNow)
$script:policy = $onClose
$script:closed = $false
$window.Add_Closed({ $script:closed = $true })
$window.Show()
$window.WindowState = [Windows.WindowState]::Minimized
if ($window.IsVisible) { throw 'Minimize left the window visible.' }
$trayOpen.PerformClick()
if (-not $window.IsVisible -or $window.WindowState -ne 'Normal') { throw 'Open did not restore the window.' }
$window.Close()
if ($script:closed -or $window.IsVisible -or $onClose.Process.Killed) {
    throw 'The close button did not hide the window while leaving the inspection running.'
}
$trayOpen.PerformClick()
Stop-PolicyInspection
Complete-AppExit
if (-not $script:closed -or -not $onClose.Process.Killed -or -not $onClose.Process.Disposed) {
    throw 'Exit did not close the window and clean up the read-only inspection.'
}
$tray.Dispose()
$trayMenu.Dispose()
$trayIcon.Dispose()
'Read-only inspection, WireGuard and Tailscale controls, tray lock, minimize, restore and exit passed.'
