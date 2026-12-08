Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
. (Join-Path $PSScriptRoot 'Windows.ps1')
. (Join-Path $PSScriptRoot 'LocalApi.ps1')

$reader = [Xml.XmlReader]::Create((Join-Path $PSScriptRoot 'NativeWindow.xaml'))
try { $window = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
$ui = @{}
foreach ($name in @('LockButton', 'Browse', 'ProfilePath', 'Connect', 'Release', 'GuardStatus', 'DnsStatus',
    'HttpsStatus', 'ClaudeStatus', 'ProxyStatus', 'ConnectStatus', 'Message', 'Probe', 'Launch', 'Terminate', 'OpenLog',
    'ConnectionBanner', 'BannerTitle', 'BannerDescription', 'BannerIcon')) {
    $ui[$name] = $window.FindName($name)
}

$configDir = Join-Path $env:LOCALAPPDATA 'meenthropic'
$configPath = Join-Path $configDir 'native.json'
$logDirectory = Join-Path $configDir 'logs'
$connectionLog = Join-Path $logDirectory 'connections.jsonl'
$binary = Join-Path $PSScriptRoot 'bin\meenthropic-network.exe'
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
$script:claudePackage = $null
$script:claudeJob = $null
$script:claudeWatchName = ''
$script:claudeWatchActive = $null
$script:claudeWatchReady = $null
try { $script:claudePackage = Get-ClaudePackage } catch { }

if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    try {
        $stored = Get-Content -LiteralPath $configPath -Encoding UTF8 -Raw | ConvertFrom-Json
        $ui.ProfilePath.Text = [string]$stored.Profile
    } catch { $ui.Message.Text = 'Выберите профиль WireGuard заново.' }
}

function Update-View {
    $changingPolicy = $script:policy -and $script:policy.Action -ne 'Inspect'
    $busy = $script:startingConnection -or $changingPolicy -or $null -ne $script:stopJob
    $running = $null -ne $script:engine
    $armed = $script:guard -and $script:guard.Armed
    $active = $script:status -and $script:status.Unlocked
    $claudeState = Get-ClaudeDesktopState $script:claudePackage
    $claude = $claudeState.DesktopRunning
    $protected = $armed -and $running -and $script:checked
    $ready = $protected -and -not $busy
    $hasProfile = -not [string]::IsNullOrWhiteSpace($ui.ProfilePath.Text)
    $hasRules = $script:guard -and $script:guard.HasRules
    $blocked = $script:manuallyBlocked -and -not $active
    $checking = $script:startingConnection -or $changingPolicy -or ($script:probe -and -not $protected)
    $canProbe = $armed -and $running -and -not $busy -and -not $script:probe
    $retryProbe = $armed -and $running -and -not $protected
    $ui.ProfilePath.IsEnabled = -not $running -and -not $busy
    $ui.Browse.IsEnabled = $ui.ProfilePath.IsEnabled
    $ui.Connect.IsEnabled = if ($retryProbe) { $canProbe } else { -not $protected -and -not $busy -and $hasProfile }
    $ui.Connect.Content = if ($checking -and -not $protected) { 'Подключение…' }
        elseif ($retryProbe) { 'Повторить проверку' } else { 'Подготовить подключение' }
    $ui.Connect.Visibility = if ($protected) { 'Collapsed' } else { 'Visible' }
    $ui.Launch.Visibility = if ($protected) { 'Visible' } else { 'Collapsed' }
    $ui.Release.IsEnabled = -not $busy -and -not $claude
    $ui.LockButton.IsEnabled = $running
    $ui.Probe.IsEnabled = $canProbe
    $ui.Launch.IsEnabled = $ready -and -not $script:probe -and (-not $claude -or ($script:launched -and -not $active))
    $ui.Launch.Content = if ($claude -and $script:launched) {
        if ($active) { 'Claude запущен' } else { 'Возобновить Claude' }
    } else { 'Запустить Claude' }
    $ui.Terminate.IsEnabled = -not $busy -and $claudeState.CanStop

    $tone, $title, $description = if ($changingPolicy -and $script:policy.Action -eq 'Release') {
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
            else { 'DNS и HTTPS через WireGuard проверены.' }
        'Ready', $readyTitle, $readyHint
    } elseif (-not $hasProfile) {
        'Idle', 'Выберите профиль WireGuard', 'Для подключения нужен файл .conf.'
    } else {
        'Idle', 'Подготовьте подключение', 'meenthropic настроит защиту Windows и проверит туннель.'
    }
    $ui.ConnectionBanner.Tag = $tone
    $ui.BannerTitle.Text = $title
    $ui.BannerDescription.Text = $description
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

function Start-Engine([string]$Profile) {
    $key = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $binary
    $info.Arguments = '--profile ' + (Quote-MeenthropicArgument $Profile) + ' --connection-log ' + (Quote-MeenthropicArgument $connectionLog)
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
        if ($registration.control -notmatch '^http://127\.0\.0\.1:\d+$' -or $registration.proxy -notmatch '^127\.0\.0\.1:\d+$') {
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
    $script:launched = $false
    $script:manuallyBlocked = $false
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
    finally {
        Remove-Item -LiteralPath $job.Result -ErrorAction SilentlyContinue
        $job.Process.Dispose()
    }
}

function Invoke-Policy([string]$Action) {
    if ($Action -ne 'Inspect') { Stop-PolicyInspection }
    if ($script:policy) { throw 'Изменение сетевых правил уже выполняется.' }
    [void][IO.Directory]::CreateDirectory($configDir)
    $resultPath = Join-Path $configDir ('guard-' + [guid]::NewGuid().ToString('N') + '.json')
    $options = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
        (Quote-MeenthropicArgument (Join-Path $PSScriptRoot 'Guard.ps1')), '-Action', $Action, '-Result',
        (Quote-MeenthropicArgument $resultPath))
    if ($Action -eq 'Arm') {
        if (-not $script:claudeWatchActive) {
            $script:claudeWatchName = 'Local\meenthropic-claude-' + [guid]::NewGuid().ToString('N')
            $script:claudeWatchActive = [Threading.EventWaitHandle]::new($false, 'ManualReset', $script:claudeWatchName)
            $script:claudeWatchReady = [Threading.EventWaitHandle]::new($false, 'ManualReset', $script:claudeWatchName + '-ready')
        }
        $options += @('-LauncherPid', $PID, '-LauncherStart', [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks,
            '-ClaudeWatchEvent', (Quote-MeenthropicArgument $script:claudeWatchName))
    }
    $shellPath = Join-Path $PSHOME 'powershell.exe'
    $process = if ($Action -eq 'Inspect') {
        Start-Process -FilePath $shellPath -ArgumentList $options -WindowStyle Hidden -PassThru
    } else {
        Start-Process -FilePath $shellPath -ArgumentList $options -Verb RunAs -WindowStyle Hidden -PassThru
    }
    $script:policy = [pscustomobject]@{ Action = $Action; Process = $process; Result = $resultPath; Started = [DateTime]::UtcNow }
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
        if (-not (Test-Path -LiteralPath $job.Result -PathType Leaf)) { throw 'Windows не подтвердила состояние сетевых правил.' }
        $script:guard = Get-Content -LiteralPath $job.Result -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $script:guard.Verified) { throw $script:guard.Error }
        if ($job.Action -eq 'Arm') {
            if (-not $script:guard.Armed) { throw 'Защита Windows не подтверждена.' }
            $ui.Message.Text = 'Правила установлены. Проверяю DNS Windows и HTTPS через WireGuard.'
            Start-Probe
        } elseif ($job.Action -eq 'Release') {
            if ($script:guard.HasRules) { throw 'Остались правила meenthropic. Восстановление не подтверждено.' }
            Stop-Engine
            if ($script:claudeWatchActive) { [void]$script:claudeWatchActive.Reset() }
            $script:connectionFailed = $false
            $ui.Message.Text = 'Защита завершена, системная политика DNS восстановлена.'
        } elseif ($script:guard.HasRules) {
            $ui.Message.Text = 'Найдены правила предыдущего сеанса. Подготовьте подключение или завершите защиту.'
        }
    } catch {
        if ($job.Action -eq 'Arm' -and (-not $script:guard -or -not $script:guard.HasRules)) { Stop-Engine }
        if ($job.Action -ne 'Inspect') { $script:connectionFailed = $true }
        $ui.Message.Text = $_.Exception.Message
    } finally {
        if (Test-Path -LiteralPath $job.Result -PathType Leaf) { [IO.File]::Delete($job.Result) }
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
        $ui.Message.Text = 'DNS и HTTPS проверены через WireGuard в {0:HH:mm:ss}.' -f (Get-Date)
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
    [void][IO.Directory]::CreateDirectory($configDir)
    $resultPath = Join-Path $configDir ('stop-' + [guid]::NewGuid().ToString('N') + '.json')
    $options = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
        (Quote-MeenthropicArgument (Join-Path $PSScriptRoot 'StopClaude.ps1')), '-Result', (Quote-MeenthropicArgument $resultPath))
    $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $options -Verb RunAs -WindowStyle Hidden -PassThru
    $script:stopJob = [pscustomobject]@{ Process = $process; Result = $resultPath }
}

function Read-ClaudeTermination {
    if (-not $script:stopJob -or -not $script:stopJob.Process.HasExited) { return }
    $job = $script:stopJob
    $script:stopJob = $null
    try {
        if (-not (Test-Path -LiteralPath $job.Result -PathType Leaf)) { throw 'Windows не подтвердила завершение Claude.' }
        $stopped = Get-Content -LiteralPath $job.Result -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $stopped.Stopped) { throw $stopped.Error }
        $script:launched = $false
        $ui.Message.Text = 'Claude Desktop и служба Cowork остановлены.'
    } catch { $ui.Message.Text = $_.Exception.Message }
    finally {
        if (Test-Path -LiteralPath $job.Result -PathType Leaf) { [IO.File]::Delete($job.Result) }
        $job.Process.Dispose()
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
    $script:claudeJob = [Meenthropic.ClaudeJob]::new()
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

$ui.Browse.Add_Click({
    $dialog = [Microsoft.Win32.OpenFileDialog]::new()
    $dialog.Filter = 'Конфигурация WireGuard (*.conf)|*.conf'
    if ($dialog.ShowDialog($window)) { $ui.ProfilePath.Text = $dialog.FileName }
})
function Update-ProfileHint {
    $script:connectionFailed = $false
    if ([string]::IsNullOrWhiteSpace($ui.ProfilePath.Text)) {
        $ui.Message.Text = 'Выберите конфигурацию WireGuard.'
    } else {
        $ui.Message.Text = 'Профиль выбран. Нажмите «Подготовить подключение».'
    }
    Update-View
}
$ui.ProfilePath.Add_TextChanged({ Update-ProfileHint })
$ui.Connect.Add_Click({
    if ($script:engine -and $script:guard -and $script:guard.Armed) {
        Start-Probe
        return
    }
    $script:startingConnection = $true
    $script:connectionFailed = $false
    try {
        $ui.Message.Text = 'Запускаю сетевое ядро и проверяю Windows.'
        Update-View
        $window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Render)
        if (Test-ClaudeRunning) { throw 'Закройте Claude Desktop перед подготовкой защищённого запуска.' }
        if (Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') {
            throw 'На ПК активен системный WireGuard. Остановите его перед запуском выборочного профиля.'
        }
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Соберите сетевое ядро через Build.cmd.' }
        $profile = (Resolve-Path -LiteralPath $ui.ProfilePath.Text.Trim()).Path
        if (-not $script:engine) {
            $script:engine = Start-Engine $profile
            [void][IO.Directory]::CreateDirectory($configDir)
            [IO.File]::WriteAllText($configPath, (@{ Profile = $profile } | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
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
$ui.LockButton.Add_Click({
    try {
        Lock-Client
        $script:manuallyBlocked = $true
        $ui.Message.Text = 'Активные соединения Claude закрыты.'
    } catch { $script:connectionFailed = $true; $ui.Message.Text = $_.Exception.Message }
    Update-View
})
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
$ui.Release.Add_Click({
    try {
        if (Test-ClaudeRunning) { throw 'Полностью завершите Claude, включая значок в трее.' }
        try { Lock-Client } catch { $ui.Message.Text = $_.Exception.Message }
        Invoke-Policy Release
    } catch { $script:connectionFailed = $true; $ui.Message.Text = $_.Exception.Message; Update-View }
})
$ui.Launch.Add_Click({
    try {
        $package = Get-ClaudePackage
        $script:claudePackage = $package
        if ($package.Version -ne $script:guard.Version) { throw 'Claude обновился. Завершите защиту и примените её заново.' }
        $wasRunning = Test-ClaudeRunning
        if ($wasRunning -and -not $script:launched) { throw 'Закройте открытую вне meenthropic копию Claude.' }
        if (-not $script:claudeWatchReady -or -not $script:claudeWatchReady.WaitOne(0)) {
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
    }
    Update-View
})

$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.Add_Tick({
    Read-Policy
    Read-Probe
    Read-ClaudeTermination
    if ($script:engine) {
        if ($script:engine.Process.HasExited) {
            Stop-Engine
            $script:connectionFailed = $true
            $ui.Message.Text = 'Сетевое ядро остановлено. Закройте Claude и завершите защиту, чтобы вернуть обычный DNS.'
        } else {
            try { $script:status = Invoke-LocalApi $script:engine }
            catch {
                if ($script:checked) {
                    $script:connectionFailed = $true
                    $ui.Message.Text = 'Сетевое ядро не ответило. Проверка туннеля будет повторена.'
                }
                $script:status = $null
                $script:checked = $null
            }
            if ($script:guard -and $script:guard.Armed -and -not $script:policy -and -not $script:probe -and
                ([DateTime]::UtcNow - $script:lastProbe).TotalSeconds -ge 35) { Start-Probe }
        }
    }
    Update-View
})
$window.Add_Closing({
    param($source, $eventArgs)
    if ($script:stopJob) {
        $eventArgs.Cancel = $true
        $ui.Message.Text = 'Дождитесь результата завершения Claude.'
        return
    }
    Stop-PolicyInspection
    if ($script:startingConnection -or $script:policy) {
        $eventArgs.Cancel = $true
        $ui.Message.Text = 'Дождитесь завершения изменения сетевых правил Windows.'
        return
    }
    if ($script:engine -and $script:guard -and $script:guard.HasRules) {
        $eventArgs.Cancel = $true
        $ui.Message.Text = 'Закройте Claude и нажмите «Завершить защиту», чтобы восстановить обычный DNS Windows.'
        return
    }
    $timer.Stop()
    if ($script:probe) { [void]$script:probe.Worker.BeginStop($null, $null) }
    Stop-Engine
})
$window.Add_ContentRendered({
    try { Invoke-Policy Inspect } catch { $ui.Message.Text = $_.Exception.Message }
})
Update-ProfileHint
$timer.Start()
[void]$window.ShowDialog()
