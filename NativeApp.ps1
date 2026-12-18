param([Threading.EventWaitHandle]$ActivationEvent)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
. (Join-Path $PSScriptRoot 'Windows.ps1')
. (Join-Path $PSScriptRoot 'NetworkPolicy.ps1')
. (Join-Path $PSScriptRoot 'LocalApi.ps1')
. (Join-Path $PSScriptRoot 'CleanReset.ps1')

$reader = [Xml.XmlReader]::Create((Join-Path $PSScriptRoot 'NativeWindow.xaml'))
try { $window = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
$ui = @{}
foreach ($name in @('LockButton', 'Browse', 'ProfilePath', 'Connect', 'Release', 'GuardStatus', 'DnsStatus',
    'HttpsStatus', 'ClaudeStatus', 'ProxyStatus', 'ConnectStatus', 'Message', 'Probe', 'Launch', 'Terminate', 'OpenLog',
    'ConnectionBanner', 'BannerTitle', 'BannerDescription', 'BannerIcon', 'CleanReset', 'Transport', 'BannerLabel',
    'WireGuardOptions', 'TailscaleOptions', 'ExitNode', 'TailscaleLogin', 'TailscaleStatus', 'ClaudePolicy')) {
    $ui[$name] = $window.FindName($name)
}

$configDir = Join-Path $env:LOCALAPPDATA 'meenthropic'
$configPath = Join-Path $configDir 'native.json'
$logDirectory = Join-Path $configDir 'logs'
$connectionLog = Join-Path $logDirectory 'connections.jsonl'
$binary = Join-Path $PSScriptRoot 'bin\meenthropic-network.exe'
$iconFile = Join-Path $PSScriptRoot 'assets\meenthropic.ico'
$window.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([uri]$iconFile)
$window.FindName('BrandLogo').Source = [Windows.Media.Imaging.BitmapImage]::new([uri](Join-Path $PSScriptRoot 'assets\meenthropic.png'))
$trayIcon = [Drawing.Icon]::new($iconFile, [Windows.Forms.SystemInformation]::SmallIconSize)
$tray = [Windows.Forms.NotifyIcon]::new()
$tray.Icon = $trayIcon
$trayMenu = [Windows.Forms.ContextMenuStrip]::new()
$trayOpen = $trayMenu.Items.Add('Открыть')
$trayLock = $trayMenu.Items.Add('Заблокировать сеть Claude')
$trayExit = $trayMenu.Items.Add('Выход')
$tray.ContextMenuStrip = $trayMenu
$script:exiting = $false
$script:closing = $false
$script:engine = $null
$script:policy = $null
$script:probe = $null
$script:guard = $null
$script:status = $null
$script:launched = $false
$script:checked = $null
$script:startingConnection = $false
$script:connectionFailed = $false
$script:manuallyBlocked = $false
$script:lastProbe = [DateTime]::MinValue
$script:stopJob = $null
$script:updatePolicyJob = $null
$script:claudeUpdatesDisabled = $false
$script:versionCheck = [DateTime]::MinValue
$script:versionChanged = $null
$script:claudePackage = $null
$script:claudeJob = $null
$script:claudeWatchName = ''
$script:claudeWatchActive = $null
$script:claudeWatchReady = $null
$script:claudeWatchEngine = $null
$script:recoveringNetwork = $null
$script:tailscaleState = $null
$script:tailscaleArmed = $false
$script:exitOptions = ''
$script:loginPending = $false
try { $script:claudePackage = Get-ClaudePackage } catch { }

if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    try {
        $stored = Get-Content -LiteralPath $configPath -Encoding UTF8 -Raw | ConvertFrom-Json
        if ($stored.PSObject.Properties['Profile']) { $ui.ProfilePath.Text = [string]$stored.Profile }
        if ($stored.PSObject.Properties['Transport'] -and $stored.Transport -eq 'tailscale') { $ui.Transport.SelectedIndex = 1 }
    } catch { $ui.Message.Text = 'Выберите профиль WireGuard заново.' }
}

function Update-View {
    $changingPolicy = $script:policy -and $script:policy.Action -ne 'Inspect'
    $busy = $script:exiting -or $script:startingConnection -or $script:recoveringNetwork -or $changingPolicy -or
        $null -ne $script:stopJob -or $null -ne $script:updatePolicyJob
    $running = $null -ne $script:engine
    $usingTailscale = $ui.Transport.SelectedIndex -eq 1
    $tail = $script:tailscaleState
    $armed = $script:guard -and $script:guard.Armed -and (-not $usingTailscale -or $script:tailscaleArmed)
    $active = $script:status -and $script:status.Unlocked
    $claudeState = Get-ClaudeDesktopState $script:claudePackage
    $claude = $claudeState.DesktopRunning
    $tailReady = $tail -and $tail.Ready
    $protected = $armed -and $running -and $script:checked -and (-not $usingTailscale -or $tailReady)
    $ready = $protected -and -not $busy
    $selectedExit = [string]$ui.ExitNode.SelectedValue
    $canSelectExit = $tail -and @($tail.Nodes | Where-Object { $_ -and $_.ID -eq $selectedExit -and $_.Online }).Count -gt 0
    $hasProfile = if ($usingTailscale) { -not $running -or $canSelectExit } else { -not [string]::IsNullOrWhiteSpace($ui.ProfilePath.Text) }
    $hasRules = $script:guard -and $script:guard.HasRules
    $blocked = $script:manuallyBlocked -and -not $active
    $checking = $script:startingConnection -or $changingPolicy -or ($script:probe -and -not $protected)
    $canProbe = $armed -and $running -and -not $busy -and -not $script:probe -and (-not $usingTailscale -or $tailReady)
    $retryProbe = $armed -and $running -and -not $protected
    $ui.ProfilePath.IsEnabled = -not $running -and -not $busy
    $ui.Browse.IsEnabled = $ui.ProfilePath.IsEnabled
    $ui.Transport.IsEnabled = -not $running -and -not $busy
    $ui.BannerLabel.Text = if ($usingTailscale) { 'Tailscale' } else { 'WireGuard' }
    $ui.WireGuardOptions.Visibility = if ($usingTailscale) { 'Collapsed' } else { 'Visible' }
    $ui.TailscaleOptions.Visibility = if ($usingTailscale) { 'Visible' } else { 'Collapsed' }
    $ui.ExitNode.IsEnabled = $running -and -not $busy -and -not $armed -and $tail -and @($tail.Nodes | Where-Object { $_ }).Count -gt 0
    $needLogin = $tail -and $tail.State -in @('NeedsLogin', 'Stopped')
    $ui.TailscaleLogin.Visibility = if ($needLogin) { 'Visible' } else { 'Collapsed' }
    $ui.TailscaleLogin.IsEnabled = -not $busy -and -not $armed
    $ui.TailscaleStatus.Text = if (-not $running) { 'Запустите встроенный узел, чтобы войти и выбрать Exit Node.' }
        elseif (-not $tail -or $tail.State -in @('NoState', 'Starting')) { 'Запускаем встроенный узел…' }
        elseif ($needLogin -and $armed) { 'Завершите защиту перед повторным входом.' }
        elseif ($needLogin) { 'Войдите в аккаунт, которому открыт доступ к Exit Node.' }
        elseif ($tail.State -eq 'NeedsMachineAuth') { 'Узел ожидает одобрения в Tailscale.' }
        elseif ($tail.State -ne 'Running') { 'Встроенный узел недоступен.' }
        elseif ($tailReady) { 'Exit Node выбран.' }
        elseif ($tail.Selected) { 'Выбранный Exit Node недоступен или подключается.' }
        elseif (-not @($tail.Nodes | Where-Object { $_ }).Count) { 'Доступных Exit Node нет.' }
        else { 'Выберите Exit Node.' }
    $ui.Connect.IsEnabled = if ($retryProbe) { $canProbe } else { -not $protected -and -not $busy -and $hasProfile }
    $ui.Connect.Content = if ($checking -and -not $protected) { 'Подключение…' }
        elseif ($retryProbe) { 'Повторить проверку' }
        elseif ($usingTailscale -and -not $running) { 'Запустить Tailscale' } else { 'Подготовить подключение' }
    $ui.Connect.Visibility = if ($protected) { 'Collapsed' } else { 'Visible' }
    $ui.Launch.Visibility = if ($protected) { 'Visible' } else { 'Collapsed' }
    $ui.Release.IsEnabled = -not $busy -and -not $claude
    $ui.LockButton.IsEnabled = $running -and -not $script:exiting
    $trayLock.Enabled = $ui.LockButton.IsEnabled
    $trayExit.Enabled = -not $script:exiting
    $ui.Probe.IsEnabled = $canProbe
    $ui.Launch.IsEnabled = $ready -and -not $script:probe -and (-not $claude -or ($script:launched -and -not $active))
    $ui.Launch.Content = if ($claude -and $script:launched) {
        if ($active) { 'Claude запущен' } else { 'Возобновить Claude' }
    } else { 'Запустить Claude' }
    $ui.Terminate.IsEnabled = -not $busy -and $claudeState.CanStop
    $ui.CleanReset.IsEnabled = -not $busy
    $ui.ClaudePolicy.IsEnabled = -not $busy
    $ui.ClaudePolicy.Content = if ($script:claudeUpdatesDisabled) { 'Вернуть автообновление Claude' } else { 'Отключить автообновление Claude' }
    $ui.ClaudePolicy.ToolTip = if ($script:claudeUpdatesDisabled) {
        'Политика Windows отключает автообновление Claude Desktop для всех пользователей этого ПК. Нажмите, чтобы вернуть автообновление.'
    } else {
        'Политика Windows отключит автообновление Claude Desktop для всех пользователей этого ПК. Потребуется подтверждение UAC.'
    }

    $tone, $title, $description = if ($script:exiting) {
        'Busy', 'Завершаем работу', 'Закрываем Claude и восстанавливаем настройки сети.'
    } elseif ($script:recoveringNetwork -or ($changingPolicy -and $script:policy.Action -eq 'Release')) {
        'Busy', 'Завершаем защиту', 'Windows восстанавливает обычный системный DNS.'
    } elseif ($checking -and -not $blocked) {
        'Busy', 'Проверяем подключение', 'Запуск Claude станет доступен после проверки DNS и HTTPS.'
    } elseif ($blocked) {
        'Error', 'Сеть Claude заблокирована', 'Активные соединения Claude закрыты.'
    } elseif ($script:connectionFailed) {
        'Error', 'Подключение требует внимания', 'Причина ошибки указана внизу окна.'
    } elseif ($hasRules -and -not $armed) {
        'Error', 'Защиту нужно восстановить', 'Найдены правила прошлого сеанса. Подготовьте подключение или завершите защиту.'
    } elseif ($protected) {
        $readyTitle = if ($claude -and $script:launched -and $active) { 'Claude работает через туннель' }
            elseif ($claude -and -not $script:launched) { 'Туннель проверен' }
            else { 'Готово к запуску Claude' }
        $readyHint = if ($claude -and -not $script:launched) { 'Закройте Claude, открытый вне meenthropic, перед запуском.' }
            else { 'DNS и HTTPS через ' + $ui.BannerLabel.Text + ' проверены.' }
        'Ready', $readyTitle, $readyHint
    } elseif ($usingTailscale -and $armed -and -not $tailReady) {
        'Error', 'Exit Node недоступен', 'Прокси закрыт. Защита Windows активна.'
    } elseif ($usingTailscale -and -not $tailReady) {
        'Idle', 'Подключение Tailscale', $ui.TailscaleStatus.Text
    } elseif (-not $hasProfile) {
        'Idle', 'Выберите профиль WireGuard', 'Для подключения нужен файл .conf.'
    } else {
        'Idle', 'Подготовьте подключение', 'meenthropic настроит защиту Windows и проверит туннель.'
    }
    $ui.ConnectionBanner.Tag = $tone
    $ui.BannerTitle.Text = $title
    $ui.BannerDescription.Text = $description
    $tooltip = 'meenthropic · ' + $title
    $tray.Text = $tooltip.Substring(0, [Math]::Min(63, $tooltip.Length))
    $bannerIcon = if ($blocked) { 'BanIcon' } elseif ($tone -eq 'Error') { 'AlertIcon' }
        elseif ($tone -eq 'Busy') { 'NetworkIcon' } else { 'ShieldIcon' }
    $ui.BannerIcon.Content = $window.FindResource($bannerIcon)

    $ui.GuardStatus.Text = if ($changingPolicy) { 'Применяем правила…' } elseif ($armed) { 'Прямой доступ закрыт' }
        elseif ($hasRules) { 'Требуется проверка' }
        elseif ($script:policy -and $script:policy.Action -eq 'Inspect') { 'Проверяю правила…' }
        elseif (-not $script:guard) { 'Не проверена' }
        else { 'Не применяется' }
    $ui.GuardStatus.Tag = if ($changingPolicy) { 'Busy' } elseif ($armed) { 'Ready' } elseif ($hasRules) { 'Error' } else { 'Idle' }
    $ui.DnsStatus.Text = if ($script:checked) { 'Подтверждён в туннеле' } elseif ($script:probe) { 'Проверяю…' } else { 'Не подтверждён' }
    $ui.HttpsStatus.Text = if ($script:checked) { 'Подтверждён' } elseif ($script:probe) { 'Проверяю…' } else { 'Не проверен' }
    $ui.HttpsStatus.ToolTip = if ($script:checked) { 'Ответ HTTP ' + $script:checked.HTTPS } else { $null }
    $ui.DnsStatus.Tag = if ($script:checked) { 'Ready' } elseif ($script:probe) { 'Busy' } else { 'Idle' }
    $ui.HttpsStatus.Tag = $ui.DnsStatus.Tag
    $ui.ClaudeStatus.Text = if ($script:stopJob) { 'Завершаю Claude…' } else { $claudeState.Label }
    $ui.ProxyStatus.Text = if ($blocked) { 'Заблокирован' } elseif ($active) { 'Открыт для Claude' } else { 'Закрыт' }
    $ui.ProxyStatus.Tag = if ($blocked) { 'Error' } elseif ($active) { 'Ready' } else { 'Idle' }
    $ui.ConnectStatus.Text = if ($script:status -and -not $script:status.Logging) { 'Ошибка записи журнала' }
        elseif ($script:status) { 'CONNECT: ' + $script:status.Accepted } else { 'CONNECT: 0' }
}

function Start-Engine([string]$Profile, [string]$Transport = 'wireguard') {
    $key = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $binary
    $transportOptions = if ($Transport -eq 'tailscale') {
        '--transport tailscale --tailscale-state ' + (Quote-MeenthropicArgument (Join-Path $configDir 'tailscale'))
    } else { '--profile ' + (Quote-MeenthropicArgument $Profile) }
    $info.Arguments = $transportOptions + ' --connection-log ' + (Quote-MeenthropicArgument $connectionLog)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables['MEENTHROPIC_CONTROL_KEY'] = $key
    $process = [Diagnostics.Process]::Start($info)
    try {
        $errorsRead = $process.StandardError.ReadToEndAsync()
        $line = $process.StandardOutput.ReadLineAsync()
        if (-not $line.Wait(7000)) { throw 'Сетевое ядро не запустилось вовремя.' }
        if (-not $line.Result) {
            if ($errorsRead.Wait(500) -and $errorsRead.Result) { throw $errorsRead.Result.Trim() }
            throw 'Сетевое ядро не запустилось.'
        }
        $registration = $line.Result | ConvertFrom-Json
        if ($registration.control -notmatch '^http://127\.0\.0\.1:\d+$' -or $registration.proxy -notmatch '^127\.0\.0\.2:\d+$') {
            throw 'Не удалось получить подтверждение локальных слушателей.'
        }
        [pscustomobject]@{ Process = $process; Key = $key; Url = $registration.control; Proxy = $registration.proxy }
    } catch {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
        throw
    }
}

function Stop-Engine {
    if ($script:engine) {
        if ($script:claudeWatchReady -and $script:claudeWatchReady.WaitOne(0)) {
            $script:recoveringNetwork = [DateTime]::UtcNow
        }
        $process = $script:engine.Process
        try {
            if (-not $process.HasExited) {
                $process.StandardInput.Close()
                if (-not $process.WaitForExit(450)) { $process.Kill(); $process.WaitForExit() }
            }
        } finally { $process.Dispose(); $script:engine = $null }
    }
    $script:status = $null
    $script:checked = $null
    $script:tailscaleState = $null
    $script:tailscaleArmed = $false
    $script:exitOptions = ''
    $script:loginPending = $false
    $ui.ExitNode.ItemsSource = $null
    $script:launched = $false
    $script:manuallyBlocked = $false
}

function Read-TailscaleState {
    $script:tailscaleState = Invoke-LocalApi $script:engine tailscale
    $tail = $script:tailscaleState
    $nodes = @(foreach ($node in $tail.Nodes) {
        if ($node) {
            $label = if ($node.Online) { $node.Name } else { $node.Name + ' (недоступен)' }
            [pscustomobject]@{ ID = $node.ID; Label = $label }
        }
    })
    $options = ConvertTo-Json -InputObject $nodes -Compress
    if ($options -ne $script:exitOptions) {
        $selected = [string]$ui.ExitNode.SelectedValue
        if (-not $selected) { $selected = $tail.Selected }
        $script:exitOptions = $options
        $ui.ExitNode.ItemsSource = $nodes
        if ($selected) { $ui.ExitNode.SelectedValue = $selected }
    }
    if ($script:tailscaleArmed -and -not $tail.Ready) { $script:checked = $null }
    if ($script:loginPending -and $tail.AuthURL -and -not $script:tailscaleArmed) {
        $script:loginPending = $false
        if ($tail.AuthURL -match '^https://login\.tailscale\.com/') { Start-Process -FilePath $tail.AuthURL }
    } elseif ($tail.State -in @('Running', 'NeedsMachineAuth')) {
        $script:loginPending = $false
    }
}

function Lock-Client {
    if (-not $script:engine) { return }
    $script:launched = $script:launched -and (Test-ClaudeRunning)
    try { $script:status = Invoke-LocalApi $script:engine lock POST }
    catch { Stop-Engine; throw 'Шлюз остановлен. Защиту Windows можно завершить после закрытия Claude.' }
}

function Stop-PolicyInspection {
    if (-not $script:policy -or $script:policy.Action -ne 'Inspect') { return }
    $job = $script:policy
    $script:policy = $null
    try {
        if (-not $job.Process.HasExited) { $job.Process.Kill(); [void]$job.Process.WaitForExit(250) }
    } catch { }
    finally { $job.Process.Dispose() }
}

function Get-InstalledGuard {
    try { [Meenthropic.InstalledGuard]::Verify() }
    catch [IO.FileNotFoundException] { throw $_.Exception.GetBaseException().Message }
}

function Start-GuardRequest([string[]]$Options) {
    $helper = Get-InstalledGuard
    $reply = [Meenthropic.GuardReply]::new()
    try {
        $process = Start-Process -FilePath $helper -WorkingDirectory ([Environment]::SystemDirectory) -Verb RunAs -PassThru `
            -ArgumentList (@('--reply', $reply.Name, $PID) + $Options)
        return [pscustomobject]@{ Process = $process; Reply = $reply; Action = $Options[0] }
    } catch {
        $reply.Dispose()
        throw
    }
}

function Read-GuardReply($Request) {
    switch ($Request.Process.ExitCode) {
        0 { break }
        2 { throw 'Административный компонент отклонил запрос. Переустановите meenthropic через Setup.exe.' }
        3 { throw 'Windows отказала административному компоненту в доступе к каналу ответа.' }
        4 { throw 'Административный компонент не дождался канала ответа Windows.' }
        5 { throw 'Не удалось передать ответ административного компонента в окно meenthropic.' }
        default { throw "Административный компонент завершился без ответа. Код $($Request.Process.ExitCode)." }
    }
    $Request.Reply.Read($Request.Process.Id) | ConvertFrom-Json
}

function Invoke-Policy([string]$Action) {
    if ($Action -ne 'Inspect') { Stop-PolicyInspection }
    if ($script:policy) { throw 'Изменение сетевых правил уже выполняется.' }
    $options = @($Action)
    if ($Action -eq 'Arm') {
        if ($script:claudeWatchEngine -ne $script:engine) {
            if ($script:claudeWatchActive) { $script:claudeWatchActive.Dispose(); $script:claudeWatchReady.Dispose() }
            $script:claudeWatchName = 'Local\meenthropic-claude-' + [guid]::NewGuid().ToString('N')
            $script:claudeWatchActive = [Threading.EventWaitHandle]::new($false, 'ManualReset', $script:claudeWatchName)
            $script:claudeWatchReady = [Threading.EventWaitHandle]::new($false, 'ManualReset', $script:claudeWatchName + '-ready')
            $script:claudeWatchEngine = $script:engine
        }
        $options += @($PID, [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks,
            $script:engine.Process.Id, $script:engine.Process.StartTime.ToUniversalTime().Ticks, $script:claudeWatchName)
    } elseif ($Action -eq 'Release' -and $script:claudeWatchName) {
        $options += $script:claudeWatchName
    }
    if ($Action -eq 'Inspect') {
        $process = Start-BackgroundPowerShell @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
            (Quote-MeenthropicArgument (Join-Path $PSScriptRoot 'Guard.ps1')), '-Action', 'Inspect') -CaptureOutput
        $script:policy = [pscustomobject]@{ Action = $Action; Process = $process; Reply = $null
            Output = $process.StandardOutput.ReadToEndAsync(); Started = [DateTime]::UtcNow }
    } else {
        $script:policy = Start-GuardRequest $options
    }
    Update-View
}

function Start-Probe {
    if (-not $script:engine -or $script:probe) { return }
    $script:lastProbe = [DateTime]::UtcNow
    $worker = [Management.Automation.PowerShell]::Create()
    [void]$worker.AddScript({
        param($Instructions, $Registration)
        $ErrorActionPreference = 'Stop'
        . $Instructions
        Invoke-ProtectedProbe $Registration
    }.ToString()).AddArgument((Join-Path $PSScriptRoot 'LocalApi.ps1')).AddArgument($script:engine)
    $script:probe = [pscustomobject]@{ Worker = $worker; Handle = $worker.BeginInvoke(); Engine = $script:engine }
    Update-View
}

function Read-Policy {
    if (-not $script:policy) { return }
    if (-not $script:policy.Process.HasExited) {
        if ($script:policy.Action -eq 'Inspect' -and ([DateTime]::UtcNow - $script:policy.Started).TotalSeconds -ge 6) {
            Stop-PolicyInspection
            $ui.Message.Text = 'Windows не ответила на стартовую проверку. Можно подготовить подключение или завершить защиту.'
            Update-View
        }
        return
    }
    $job = $script:policy
    $script:policy = $null
    try {
        $result = if ($job.Action -eq 'Inspect') {
            if ($job.Process.ExitCode -ne 0 -or -not $job.Output.Wait(250)) { throw 'Стартовая проверка Windows не завершилась.' }
            $job.Output.Result | ConvertFrom-Json
        } else { Read-GuardReply $job }
        if ($result.Verified -isnot [bool] -or $result.Armed -isnot [bool] -or $result.HasRules -isnot [bool]) {
            throw 'Windows вернула некорректное состояние сетевых правил.'
        }
        if (-not $result.Verified) { throw $result.Error }
        if ($job.Action -eq 'Inspect') {
            # Inspection runs without elevation and only reports whether previous rules need attention.
            $result.Armed = $false
        }
        $script:guard = $result
        if ($job.Action -eq 'Arm') {
            if (-not $result.Armed -or -not $result.HasRules -or $result.Version -notmatch '^\d+(\.\d+){3}$') {
                throw 'Защита Windows не подтверждена.'
            }
            $script:tailscaleArmed = $ui.Transport.SelectedIndex -eq 1
            $ui.Message.Text = 'Правила установлены. Проверяю DNS Windows и HTTPS через выбранный туннель.'
            Start-Probe
        } elseif ($job.Action -eq 'Release') {
            if ($result.Armed -or $result.HasRules) { throw 'Остались правила meenthropic. Восстановление не подтверждено.' }
            if ($script:claudeWatchActive) { [void]$script:claudeWatchActive.Reset() }
            Stop-Engine
            $script:connectionFailed = $false
            $ui.Message.Text = 'Защита завершена, системная политика DNS восстановлена.'
            if ($script:exiting) { Complete-AppExit }
        } elseif ($script:guard.HasRules) {
            $ui.Message.Text = if ($script:versionChanged) {
                'Claude обновился до версии ' + $script:versionChanged + '. Правила защиты указывали на старую версию. Подготовьте подключение заново или завершите защиту.'
            } else {
                'Найдены правила предыдущего сеанса. Подготовьте подключение или завершите защиту.'
            }
        } elseif ($script:guard.Locked) {
            $ui.Message.Text = 'Постоянная защита Claude активна. Подготовьте подключение для защищённого сеанса.'
        } elseif ($script:connectionFailed -and -not $script:engine) {
            $ui.Message.Text = 'Сетевое ядро остановлено. DNS и правила Windows восстановлены.'
        }
    } catch {
        if ($job.Action -eq 'Arm' -or $job.Action -eq 'Release') {
            $script:checked = $null
            $script:guard = [pscustomobject]@{ Armed = $false; HasRules = $true; Locked = $false }
            if ($job.Action -eq 'Arm') { try { Lock-Client } catch { } }
        }
        if ($job.Action -ne 'Inspect') { $script:connectionFailed = $true }
        if ($script:exiting) { Cancel-AppExit $_.Exception.Message } else { $ui.Message.Text = $_.Exception.Message }
    } finally {
        if ($job.Action -eq 'Inspect') { $script:versionChanged = $null }
        if ($job.Reply) { $job.Reply.Dispose() }
        $job.Process.Dispose()
        Update-View
    }
}

function Read-Probe {
    if (-not $script:probe -or -not $script:probe.Handle.IsCompleted) { return }
    $job = $script:probe
    $script:probe = $null
    try {
        $output = @($job.Worker.EndInvoke($job.Handle))
        if ($script:engine -ne $job.Engine) { return }
        if ($job.Worker.Streams.Error.Count -gt 0) { throw $job.Worker.Streams.Error[0] }
        if ($output.Count -ne 1 -or -not $output[0].DNS -or -not $output[0].HTTPS) { throw 'Сетевой маршрут не подтверждён.' }
        $script:checked = $output[0]
        $script:connectionFailed = $false
        $ui.Message.Text = 'DNS и HTTPS проверены через {0} в {1:HH:mm:ss}.' -f $ui.BannerLabel.Text, (Get-Date)
    } catch {
        if ($script:engine -eq $job.Engine) {
            $script:checked = $null
            $script:connectionFailed = $true
            $message = $_.Exception.Message
            try { Lock-Client } catch { $message = $_.Exception.Message }
            $ui.Message.Text = $message
        }
    } finally { $job.Worker.Dispose(); Update-View }
}

function Invoke-ClaudeTermination {
    $script:stopJob = Start-GuardRequest @('StopClaude')
}

function Read-ClaudeTermination {
    if (-not $script:stopJob -or -not $script:stopJob.Process.HasExited) { return }
    $job = $script:stopJob
    $script:stopJob = $null
    try {
        $stopped = Read-GuardReply $job
        if ($stopped.Stopped -isnot [bool]) { throw 'Windows вернула некорректный статус Claude.' }
        if (-not $stopped.Stopped) { throw $stopped.Error }
        $script:launched = $false
        $ui.Message.Text = 'Claude Desktop и служба Cowork остановлены.'
        if ($script:exiting) { Complete-AppExitNetwork }
    } catch {
        if ($script:exiting) { Cancel-AppExit $_.Exception.Message } else { $ui.Message.Text = $_.Exception.Message }
    }
    finally {
        $job.Reply.Dispose()
        $job.Process.Dispose()
    }
}

function Test-ClaudeUpdatePolicy {
    try {
        $item = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -Name 'disableAutoUpdates' -ErrorAction SilentlyContinue
        if (-not $item) { return $false }
        return [int]$item.disableAutoUpdates -eq 1
    } catch { return $false }
}

function Update-ClaudePolicy([switch]$Remove) {
    if ($script:updatePolicyJob) { throw 'Политика автообновления Claude уже изменяется.' }
    $mode = if ($Remove) { 'Enable' } else { 'Disable' }
    $script:updatePolicyJob = Start-GuardRequest @('UpdatePolicy', $mode)
    $ui.Message.Text = if ($Remove) {
        'Подтвердите в окне UAC возврат автообновления Claude.'
    } else {
        'Подтвердите в окне UAC отключение автообновления Claude.'
    }
}

function Read-ClaudeUpdatePolicy {
    if (-not $script:updatePolicyJob -or -not $script:updatePolicyJob.Process.HasExited) { return }
    $job = $script:updatePolicyJob
    $script:updatePolicyJob = $null
    $intended = -not $script:claudeUpdatesDisabled
    try {
        $result = Read-GuardReply $job
        if ($result.Verified -isnot [bool] -or -not $result.Verified) {
            if ($result.Error) { throw $result.Error }
            throw 'Windows не подтвердила изменение политики автообновления Claude.'
        }
        if ($result.Updated -isnot [bool] -or -not $result.Updated) {
            throw 'Windows не подтвердила изменение политики автообновления Claude.'
        }
        $script:claudeUpdatesDisabled = Test-ClaudeUpdatePolicy
        if ($script:claudeUpdatesDisabled -ne $intended) {
            throw 'Windows не подтвердила новое состояние политики автообновления Claude.'
        }
        $ui.Message.Text = if ($script:claudeUpdatesDisabled) {
            'Автообновление Claude отключено политикой Windows для всех пользователей этого ПК.'
        } else {
            'Автообновление Claude возвращено. После обновления Claude потребуется повторная подготовка защиты.'
        }
    } catch {
        $ui.Message.Text = $_.Exception.Message
    } finally {
        $job.Reply.Dispose()
        $job.Process.Dispose()
        Update-View
    }
}

function Stop-ClaudeJob {
    if ($script:claudeJob) {
        $script:claudeJob.Dispose()
        $script:claudeJob = $null
    }
}

function Start-ManagedClaude($Package) {
    Import-MeenthropicWindows
    Stop-ClaudeJob
    $script:claudeJob = [Meenthropic.ClaudeJob]::new((Get-GuardObjectName $script:claudeWatchName 'job'))
    $tree = @()
    $root = $null
    $confirmed = $false
    try {
        $rootPid = [Meenthropic.NativeWindows]::Activate($Package.AppId, ('--proxy-server=http://' + $script:engine.Proxy))
        $root = Get-Process -Id $rootPid
        [void]$root.Handle
        if ($root.Path -ne $Package.MainExecutable) { throw 'Не удалось подтвердить процесс запущенного Claude.' }
        $confirmed = $true
        $script:claudeJob.Attach($root)
        $tree = @(Get-ClaudeProcessTree @($root))
        foreach ($child in $tree) {
            if ($child.Id -eq $root.Id -or $child.HasExited) { continue }
            try { $script:claudeJob.Attach($child) }
            catch { if (-not $child.HasExited) { throw } }
        }
    } catch {
        $failure = $_
        try {
            if ($confirmed) { Stop-MeenthropicClaude $Package | Out-Null }
        } finally { Stop-ClaudeJob }
        throw $failure
    } finally {
        foreach ($process in $tree) { if ($process -ne $root) { $process.Dispose() } }
        if ($root) { $root.Dispose() }
    }
}

function Show-AppWindow {
    $window.WindowState = $script:restoredState
    if (-not $window.IsVisible) { $window.Show() }
    [void]$window.Activate()
}

function Complete-AppExit {
    Stop-Engine
    $script:closing = $true
    $window.Close()
}

function Complete-AppExitNetwork {
    if (@(Get-OwnedDns).Count -or @(Get-SessionFirewall PersistentStore).Count) {
        Invoke-Policy Release
    } else {
        Complete-AppExit
    }
}

function Cancel-AppExit([string]$Message) {
    $script:exiting = $false
    $window.Content.IsEnabled = $true
    $ui.Message.Text = $Message
    Update-View
}

function Request-AppExit {
    if ($script:exiting) { return }
    Show-AppWindow
    if ($script:startingConnection -or $script:recoveringNetwork -or $script:stopJob -or $script:updatePolicyJob -or
        ($script:policy -and $script:policy.Action -ne 'Inspect')) {
        $ui.Message.Text = 'Дождитесь завершения текущей операции.'
        return
    }
    if ([Windows.MessageBox]::Show($window, 'Закрыть meenthropic? Активный сеанс Claude завершится, обычные настройки сети Windows будут восстановлены.',
        'Выход из meenthropic', [Windows.MessageBoxButton]::YesNo, [Windows.MessageBoxImage]::Warning,
        [Windows.MessageBoxResult]::No) -ne 'Yes') { return }
    $script:exiting = $true
    $window.Content.IsEnabled = $false
    try {
        Stop-PolicyInspection
        Update-View
        $hasRules = @(Get-OwnedDns).Count -or @(Get-SessionFirewall PersistentStore).Count
        $managedClaude = $script:launched -or $script:claudeJob -or $hasRules
        try { Lock-Client } catch { $ui.Message.Text = $_.Exception.Message }
        Stop-ClaudeJob
        if ($managedClaude) {
            $package = $script:claudePackage
            $state = Get-ClaudeDesktopState $package
            if ($package -and ($state.CanStop -or $state.DesktopRunning)) {
                $after = Stop-MeenthropicClaude $package
                if ($after.CanStop -or $after.DesktopRunning) { Invoke-ClaudeTermination; return }
            }
        }
        Complete-AppExitNetwork
    } catch { Cancel-AppExit $_.Exception.Message }
}

$ui.Browse.Add_Click({
    $dialog = [Microsoft.Win32.OpenFileDialog]::new()
    $dialog.Filter = 'Конфигурация WireGuard (*.conf)|*.conf'
    if ($dialog.ShowDialog($window)) { $ui.ProfilePath.Text = $dialog.FileName }
})
function Update-ProfileHint {
    $script:connectionFailed = $false
    if ($ui.Transport.SelectedIndex -eq 1) {
        $ui.Message.Text = 'Запустите встроенный Tailscale, чтобы войти и выбрать Exit Node.'
    } elseif ([string]::IsNullOrWhiteSpace($ui.ProfilePath.Text)) {
        $ui.Message.Text = 'Выберите конфигурацию WireGuard.'
    } else {
        $ui.Message.Text = 'Профиль выбран. Нажмите «Подготовить подключение».'
    }
    Update-View
}
$ui.ProfilePath.Add_TextChanged({ Update-ProfileHint })
$ui.Transport.Add_SelectionChanged({ Update-ProfileHint })
$ui.ExitNode.Add_SelectionChanged({ Update-View })
$ui.TailscaleLogin.Add_Click({
    try {
        if (-not $script:engine -or $script:tailscaleArmed -or ($script:guard -and $script:guard.HasRules)) {
            throw 'Завершите защиту Windows перед входом в Tailscale.'
        }
        if (-not $script:tailscaleState.AuthURL) { [void](Invoke-LocalApi $script:engine 'tailscale/login' POST 3500) }
        $script:loginPending = $true
        Read-TailscaleState
        $ui.Message.Text = 'Завершите вход в браузере. Список Exit Node появится в meenthropic.'
    } catch { $script:loginPending = $false; $ui.Message.Text = 'Не удалось открыть страницу входа в Tailscale.' }
    Update-View
})
$ui.Connect.Add_Click({
    $usingTailscale = $ui.Transport.SelectedIndex -eq 1
    if ($script:engine -and $script:guard -and $script:guard.Armed -and (-not $usingTailscale -or $script:tailscaleArmed)) {
        Start-Probe
        return
    }
    $script:startingConnection = $true
    $script:connectionFailed = $false
    try {
        $null = Get-InstalledGuard
        $ui.Message.Text = 'Запускаю сетевое ядро и проверяю Windows.'
        Update-View
        $window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Render)
        if ($usingTailscale -and -not $script:engine) {
            if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Соберите сетевое ядро через Build.cmd.' }
            $script:engine = Start-Engine '' 'tailscale'
            [void][IO.Directory]::CreateDirectory($configDir)
            [IO.File]::WriteAllText($configPath, (@{ Profile = $ui.ProfilePath.Text; Transport = 'tailscale' } | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
            Read-TailscaleState
            $ui.Message.Text = 'Встроенный Tailscale запущен. Выберите Exit Node после входа.'
            return
        }
        if (Test-ClaudeRunning) { throw 'Закройте Claude Desktop перед подготовкой защищённого запуска.' }
        if (-not $usingTailscale -and (Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) {
            throw 'На ПК активен системный WireGuard. Остановите его перед запуском выборочного профиля.'
        }
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Соберите сетевое ядро через Build.cmd.' }
        if ($usingTailscale) {
            $id = [string]$ui.ExitNode.SelectedValue
            if (-not $id) { throw 'Выберите Exit Node.' }
            if (-not $script:tailscaleState.Ready -or $script:tailscaleState.Selected -ne $id) {
                try { [void](Invoke-LocalApi $script:engine ('tailscale/exit?id=' + [Uri]::EscapeDataString($id)) POST 4500) }
                catch { $ui.Message.Text = 'Не удалось выбрать Exit Node. Проверьте его доступность и повторите.'; return }
                Read-TailscaleState
                if (-not $script:tailscaleState.Ready) { $ui.Message.Text = 'Exit Node подключается. Повторите подготовку после подключения.'; return }
            }
            try { [void](Invoke-LocalApi $script:engine 'tailscale/preflight' POST 8000) }
            catch { $ui.Message.Text = 'DNS через Exit Node пока не отвечает. Повторите проверку перед включением защиты Windows.'; return }
        } else {
            $profile = (Resolve-Path -LiteralPath $ui.ProfilePath.Text.Trim()).Path
            if (-not $script:engine) {
                $script:engine = Start-Engine $profile
                [void][IO.Directory]::CreateDirectory($configDir)
                [IO.File]::WriteAllText($configPath, (@{ Profile = $profile; Transport = 'wireguard' } | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
            }
        }
        $ui.Message.Text = 'Подтвердите установку правил Windows через UAC.'
        Invoke-Policy Arm
    } catch {
        Stop-Engine
        $script:connectionFailed = $true
        $ui.Message.Text = $_.Exception.Message
    } finally { $script:startingConnection = $false; Update-View }
})
$ui.Probe.Add_Click({ Start-Probe })
function Block-ClaudeNetwork {
    try {
        Lock-Client
        $script:manuallyBlocked = $true
        $ui.Message.Text = 'Активные соединения Claude закрыты.'
    } catch { $script:connectionFailed = $true; $ui.Message.Text = $_.Exception.Message }
    Update-View
}
$ui.LockButton.Add_Click({ Block-ClaudeNetwork })
$trayLock.Add_Click({ Block-ClaudeNetwork })
$trayOpen.Add_Click({ Show-AppWindow })
$trayExit.Add_Click({ Request-AppExit })
$tray.Add_MouseDoubleClick({ param($sender, $eventArgs) if ($eventArgs.Button -eq 'Left') { Show-AppWindow } })
$ui.Terminate.Add_Click({
    if ([Windows.MessageBox]::Show($window, 'Принудительное завершение может прервать текущую работу Claude. Продолжить?',
        'Завершить Claude', [Windows.MessageBoxButton]::YesNo, [Windows.MessageBoxImage]::Warning) -ne 'Yes') { return }
    try {
        $package = Get-ClaudePackage
        $script:claudePackage = $package
        try { Lock-Client } catch { $ui.Message.Text = $_.Exception.Message }
        Stop-ClaudeJob
        $state = Get-ClaudeDesktopState $package
        if ($state.CoworkRunning) {
            Invoke-ClaudeTermination
        } else {
            $after = Stop-MeenthropicClaude $package
            if ($after.CoworkRunning) { Invoke-ClaudeTermination }
            elseif ($after.DesktopRunning -or $after.CanStop) { throw 'Windows всё ещё видит процессы Claude.' }
            else { $script:launched = $false; $ui.Message.Text = 'Claude Desktop завершён.' }
        }
    } catch { $ui.Message.Text = $_.Exception.Message }
    Update-View
})
$ui.OpenLog.Add_Click({
    try {
        [void][IO.Directory]::CreateDirectory($logDirectory)
        Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList (Quote-MeenthropicArgument $logDirectory)
    } catch { $ui.Message.Text = $_.Exception.Message }
})
$ui.CleanReset.Add_Click({
    try {
        $inputs = @{
            HomePath = $env:USERPROFILE; LocalPath = $env:LOCALAPPDATA; RoamingPath = $env:APPDATA
            TempPath = [IO.Path]::GetTempPath()
            CustomPaths = @(foreach ($scope in 'Process', 'User', 'Machine') { [Environment]::GetEnvironmentVariable('CLAUDE_CONFIG_DIR', $scope) })
            Preserve = @($PSScriptRoot, $configDir, $ui.ProfilePath.Text)
        }
        $plan = Get-CleanResetPlan @inputs
        if (-not $plan.Items.Count -and -not $plan.Skipped.Count) {
            $ui.Message.Text = 'Локальные данные Claude для очистки не найдены.'
            return
        }
        if (-not (Confirm-CleanReset $window $plan)) { return }
        if (-not $plan.Items.Count) { return }
        $package = $null
        try { $package = Get-ClaudePackage } catch { }
        if ($script:engine) { Lock-Client }
        Stop-CleanResetClients $package
        Stop-ClaudeJob
        $cowork = Get-OwnedCoworkService $package
        if ($cowork -and $cowork.Status -ne 'Stopped') {
            Invoke-ClaudeTermination
            if (-not $script:stopJob.Process.WaitForExit(20000)) { throw 'Windows ещё завершает службу Claude. Повторите очистку после её остановки.' }
            Read-ClaudeTermination
        }
        Assert-CleanResetClientsStopped $package
        $afterStop = Get-CleanResetPlan @inputs
        if (-not (Test-CleanResetPlanMatches $plan $afterStop)) {
            throw 'После завершения Claude список или состояние файлов изменились. Повторите сканирование и подтверждение.'
        }
        $result = Invoke-CleanReset $plan
        $after = Get-CleanResetPlan @inputs
        $remaining = @($result.Failed + $result.Remaining + $after.Targets.ToArray() | Sort-Object -Unique)
        $ui.Message.Text = if ($remaining.Count) {
            'Очистка неполная. Остались пути: ' + ($remaining -join ', ')
        } else { "Удалено объектов: $($result.Removed). Пропущено путей: $($after.Skipped.Count)." }
    } catch { $ui.Message.Text = $_.Exception.Message }
    finally { Update-View }
})
$ui.ClaudePolicy.Add_Click({
    try {
        if ($script:claudeUpdatesDisabled) { Update-ClaudePolicy -Remove } else { Update-ClaudePolicy }
    } catch { $ui.Message.Text = $_.Exception.Message }
    Update-View
})
$ui.Release.Add_Click({
    try {
        if ($ui.Transport.SelectedIndex -eq 1 -and $script:engine -and -not $script:tailscaleArmed -and
            (-not $script:guard -or -not $script:guard.HasRules)) {
            Stop-Engine
            $script:connectionFailed = $false
            $ui.Message.Text = 'Встроенный Tailscale остановлен.'
            Update-View
            return
        }
        if (Test-ClaudeRunning) { throw 'Полностью завершите Claude, включая значок в трее.' }
        try { Lock-Client } catch { $ui.Message.Text = $_.Exception.Message }
        Stop-ClaudeJob
        Invoke-Policy Release
    } catch { $script:connectionFailed = $true; $ui.Message.Text = $_.Exception.Message; Update-View }
})
$ui.Launch.Add_Click({
    $mutex = [Threading.Mutex]::new($false, $guardMutexName)
    $acquired = $false
    try {
        try { $acquired = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Windows сейчас восстанавливает сеть. Повторите после проверки защиты.' }
        $package = Get-ClaudePackage
        $script:claudePackage = $package
        if ($package.Version -ne $script:guard.Version) { throw 'Claude обновился. Завершите защиту и примените её заново.' }
        $wasRunning = Test-ClaudeRunning
        if ($wasRunning -and -not $script:launched) { throw 'Закройте открытую вне meenthropic копию Claude.' }
        if (-not $script:claudeWatchReady -or -not $script:claudeWatchReady.WaitOne(0) -or
            -not (Test-GuardWatchLease (Get-GuardObjectName $script:claudeWatchName 'lease'))) {
            throw 'Аварийное завершение Claude не подготовлено. Завершите защиту и подготовьте подключение заново.'
        }
        $script:status = Invoke-LocalApi $script:engine unlock POST
        if (-not $wasRunning) {
            [void]$script:claudeWatchActive.Set()
            Start-ManagedClaude $package
        }
        $script:launched = $true
        $script:manuallyBlocked = $false
        $script:connectionFailed = $false
        $ui.Message.Text = 'Прокси открыт. Счётчик CONNECT показывает соединения, которые клиент отправляет через туннель.'
    } catch {
        $script:connectionFailed = $true
        $message = $_.Exception.Message
        try { Lock-Client } catch { $message = $_.Exception.Message }
        $ui.Message.Text = $message
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    Update-View
})

$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.Add_Tick({
    if ($ActivationEvent -and $ActivationEvent.WaitOne(0)) { Show-AppWindow }
    Read-Policy
    if ($script:closing) { return }
    Read-Probe
    Read-ClaudeTermination
    Read-ClaudeUpdatePolicy
    if ($script:closing) { return }
    if ($script:engine) {
        if ($script:engine.Process.HasExited) {
            Stop-ClaudeJob
            Stop-Engine
            $script:connectionFailed = $true
            $ui.Message.Text = if ($script:recoveringNetwork) { 'Сетевое ядро остановлено. Восстанавливаем DNS и правила Windows.' }
                else { 'Сетевое ядро остановлено. Проверьте состояние сетевой защиты.' }
        } else {
            try {
                $script:status = Invoke-LocalApi $script:engine
                if ($ui.Transport.SelectedIndex -eq 1) { Read-TailscaleState }
            }
            catch {
                if ($script:checked) {
                    $script:connectionFailed = $true
                    $ui.Message.Text = 'Сетевое ядро не ответило. Проверка туннеля будет повторена.'
                }
                $script:status = $null
                $script:checked = $null
                $script:tailscaleState = $null
            }
            if (-not $script:exiting -and $script:guard -and $script:guard.Armed -and -not $script:policy -and -not $script:probe -and
                ($ui.Transport.SelectedIndex -eq 0 -or ($script:tailscaleArmed -and $script:tailscaleState -and $script:tailscaleState.Ready)) -and
                ([DateTime]::UtcNow - $script:lastProbe).TotalSeconds -ge 35) { Start-Probe }
        }
    }
    if ($script:guard -and $script:guard.Armed -and $script:engine -and -not $script:policy -and
        ([DateTime]::UtcNow - $script:versionCheck).TotalSeconds -ge 5) {
        $script:versionCheck = [DateTime]::UtcNow
        try {
            $package = Get-ClaudePackage
            if ($package.Version -ne $script:guard.Version) {
                $script:claudePackage = $package
                $script:launched = $false
                $script:manuallyBlocked = $false
                $script:versionChanged = $package.Version
                $ui.Message.Text = 'Claude обновился. Правила защиты указывали на старую версию. Обновляю состояние Windows.'
                try { Lock-Client } catch { }
                Invoke-Policy Inspect
            }
        } catch { }
    }
    if ($script:recoveringNetwork -and (-not $script:claudeWatchReady.WaitOne(0) -or
            [DateTime]::UtcNow - $script:recoveringNetwork -ge [TimeSpan]::FromSeconds(70))) {
        $script:recoveringNetwork = $null
        if (-not $script:policy) {
            try { Invoke-Policy Inspect } catch { $ui.Message.Text = $_.Exception.Message }
        }
    }
    Update-View
})
$script:restoredState = [Windows.WindowState]::Normal
$window.Add_StateChanged({
    if ($window.WindowState -eq 'Minimized') { $window.Hide() }
    else { $script:restoredState = $window.WindowState }
})
$window.Add_Closing({
    param($source, $eventArgs)
    if (-not $script:closing) {
        $eventArgs.Cancel = $true
        $window.Hide()
    }
})
$window.Add_Closed({ $window.Dispatcher.BeginInvokeShutdown([Windows.Threading.DispatcherPriority]::Normal) })
$window.Add_ContentRendered({
    if (-not $script:policy) { try { Invoke-Policy Inspect } catch { $ui.Message.Text = $_.Exception.Message } }
})

function Start-MeenthropicWindow {
    try {
        $tray.Visible = $true
        $window.Show()
        $timer.Start()
        [Windows.Threading.Dispatcher]::Run()
    } finally {
        $timer.Stop()
        if ($script:probe) { [void]$script:probe.Worker.BeginStop($null, $null) }
        $tray.Dispose()
        $trayMenu.Dispose()
        $trayIcon.Dispose()
        Stop-ClaudeJob
        Stop-Engine
    }
}

try { $script:claudeUpdatesDisabled = Test-ClaudeUpdatePolicy } catch { $script:claudeUpdatesDisabled = $false }
Update-ProfileHint
Start-MeenthropicWindow
