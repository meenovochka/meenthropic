Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
$reader = [Xml.XmlReader]::Create((Join-Path $PSScriptRoot 'Window.xaml'))
try { $window = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
$ui = @{}
foreach ($name in @('QemuPath', 'QemuBrowse', 'DiskPath', 'DiskBrowse', 'IsoPath', 'IsoBrowse', 'OfflinePath', 'OfflineBrowse', 'PeerAddress', 'PeerPort',
    'Whpx', 'CreateDisk', 'SaveButton', 'OpenButton', 'LockButton', 'StartButton', 'ProbeButton', 'LaunchButton',
    'ProtectionStatus', 'TunnelStatus', 'DnsStatus', 'VmStatus', 'HttpsStatus', 'ClaudeStatus', 'Message')) {
    $ui[$name] = $window.FindName($name)
}
$profilePath = Join-Path $env:LOCALAPPDATA 'meenthropic\profile.json'
$gatePath = Join-Path $PSScriptRoot 'bin\meenthropic-gate.exe'
$guestFiles = Join-Path $PSScriptRoot 'guest'
$profileFields = @('QemuPath', 'DiskPath', 'IsoPath', 'OfflinePath', 'PeerAddress', 'PeerPort')
$script:processes = $null
$script:status = $null

if (Test-Path -LiteralPath $profilePath -PathType Leaf) {
    try {
        $stored = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($field in $profileFields) { $ui[$field].Text = [string]$stored.$field }
        $ui.Whpx.IsChecked = [bool]$stored.Whpx
    } catch { $ui.Message.Text = 'Сохранённый профиль не удалось прочитать. Заполните его заново.' }
}

function Set-View {
    $running = $null -ne $script:processes
    $connected = $null -ne $script:status -and $script:status.connected
    $open = $connected -and $script:status.open
    $guestState = if ($connected) { $script:status.guest } else { $null }
    foreach ($name in ($profileFields + @('QemuBrowse', 'DiskBrowse', 'IsoBrowse', 'OfflineBrowse', 'Whpx', 'CreateDisk', 'StartButton'))) {
        $ui[$name].IsEnabled = -not $running
    }
    $ui.OpenButton.IsEnabled = $connected -and -not $open
    $ui.LockButton.IsEnabled = $running -and $null -ne $script:processes.Gate
    $ui.ProbeButton.IsEnabled = $open -and $null -ne $guestState
    $ui.LaunchButton.IsEnabled = $open -and $null -ne $guestState -and $guestState.ready
    $ui.ProtectionStatus.Text = if ($running -and -not $script:processes.Gate) { 'Шлюз остановлен, сеть закрыта' }
        elseif ($null -eq $script:status -and $running) { 'Состояние не подтверждено' }
        elseif ($open) { 'Разрешён только WireGuard' }
        elseif ($connected) { 'Внешняя сеть ВМ заблокирована' }
        else { 'Нет подключённой ВМ' }
    $ui.VmStatus.Text = if ($connected) { 'Изолированный адаптер подключён' } elseif ($running) { 'Открыта' } else { 'Закрыта' }
    $ui.TunnelStatus.Text = if (-not $open) { 'Выход закрыт' }
        elseif ($guestState -and $guestState.ready) { $guestState.tunnel }
        elseif ($script:status.peerSeen) { 'Получены пакеты от сервера' }
        else { 'Ожидает WireGuard в ВМ' }
    $ui.DnsStatus.Text = if ($open -and $guestState -and $guestState.dns) { $guestState.dns } else { 'Не проверен' }
    $ui.HttpsStatus.Text = if ($open -and $guestState -and $guestState.https) { $guestState.https } else { 'Не проверена' }
    $ui.ClaudeStatus.Text = if ($guestState) { $guestState.claude } else { 'Ожидает Guest.cmd' }
}

function Quote-Argument([string]$Value) {
    '"' + (($Value -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
}

function Start-Child([string]$Path, [string[]]$Arguments, [string]$ControlKey = '') {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Path
    $info.Arguments = ($Arguments | ForEach-Object { Quote-Argument $_ }) -join ' '
    $info.WorkingDirectory = Split-Path -Parent $Path
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardError = $true
    if ($ControlKey) {
        $info.EnvironmentVariables['MEENTHROPIC_CONTROL_KEY'] = $ControlKey
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
    }
    $child = [Diagnostics.Process]::Start($info)
    [pscustomobject]@{ Handle = $child; Errors = $child.StandardError.ReadToEndAsync() }
}

function Read-Local($State, [string]$Method = 'GET', [string]$Operation = 'state') {
    if (-not $State -or -not $State.Gate -or $State.Gate.Handle.HasExited) { throw 'Сетевой шлюз остановлен.' }
    $request = [Net.HttpWebRequest]::Create($State.Url + '/' + $Operation)
    $request.Proxy = $null
    $request.Method = $Method
    $request.Timeout = 900
    $request.ReadWriteTimeout = 900
    $request.AllowAutoRedirect = $false
    $request.Headers['Authorization'] = 'Bearer ' + $State.Key
    if ($Method -eq 'POST') { $request.ContentLength = 0 }
    $response = $null
    try {
        $response = $request.GetResponse()
        $body = [IO.StreamReader]::new($response.GetResponseStream())
        try { return $body.ReadToEnd() | ConvertFrom-Json } finally { $body.Dispose() }
    } catch [Net.WebException] {
        if ($_.Exception.Response) { $_.Exception.Response.Dispose() }
        throw
    } finally { if ($response) { $response.Dispose() } }
}

function Stop-Gate($Gate) {
    if (-not $Gate) { return }
    try {
        if (-not $Gate.Handle.HasExited) {
            $Gate.Handle.StandardInput.Close()
            if (-not $Gate.Handle.WaitForExit(300)) { $Gate.Handle.Kill(); $Gate.Handle.WaitForExit() }
        }
    } finally { $Gate.Handle.Dispose() }
}

function Show-FileDialog([string]$Field, [string]$Filter, [bool]$Save = $false) {
    $dialog = if ($Save) { [Microsoft.Win32.SaveFileDialog]::new() } else { [Microsoft.Win32.OpenFileDialog]::new() }
    $dialog.Filter = $Filter
    if ($Save) { $dialog.DefaultExt = '.qcow2' }
    if ($dialog.ShowDialog($window)) { $ui[$Field].Text = $dialog.FileName; return $dialog.FileName }
}

function Start-Machine {
    $gate = $null
    try {
        foreach ($field in @('QemuPath', 'DiskPath')) {
            if (-not (Test-Path -LiteralPath $ui[$field].Text.Trim() -PathType Leaf)) { throw 'Выберите QEMU и существующий диск QCOW2.' }
        }
        if (-not (Test-Path -LiteralPath $gatePath -PathType Leaf)) { throw 'Соберите локальный шлюз через Build.cmd.' }
        $iso = $ui.IsoPath.Text.Trim()
        if ($iso -and -not (Test-Path -LiteralPath $iso -PathType Leaf)) { throw 'Образ ISO не найден.' }
        $offlinePath = $ui.OfflinePath.Text.Trim()
        if ($offlinePath -and -not (Test-Path -LiteralPath $offlinePath -PathType Container)) { throw 'Папка с файлами для ВМ не найдена.' }
        $qemu = (Resolve-Path -LiteralPath $ui.QemuPath.Text.Trim()).Path
        if ([IO.Path]::GetFileNameWithoutExtension($qemu) -notin ('qemu-system-x86_64', 'qemu-system-x86_64w')) { throw 'Выберите qemu-system-x86_64.exe.' }
        $disk = (Resolve-Path -LiteralPath $ui.DiskPath.Text.Trim()).Path
        if ([IO.Path]::GetExtension($disk) -ne '.qcow2') { throw 'Первая версия использует диск QCOW2.' }

        $key = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
        $endpoint = '{0}:{1}' -f $ui.PeerAddress.Text.Trim(), $ui.PeerPort.Text.Trim()
        $gate = Start-Child $gatePath @('--peer', $endpoint) $key
        $announcement = $gate.Handle.StandardOutput.ReadLineAsync()
        if (-not $announcement.Wait(3000)) { throw 'Локальный шлюз не запустился вовремя.' }
        if (-not $announcement.Result) { throw 'Укажите IPv4 и UDP-порт Endpoint из профиля WireGuard.' }
        $listeners = $announcement.Result | ConvertFrom-Json
        if ($listeners.control -notmatch '^http://127\.0\.0\.1:\d+$' -or $listeners.nic -notmatch '^127\.0\.0\.1:\d+$') { throw 'Шлюз вернул неверные локальные адреса.' }
        $accel = if ($ui.Whpx.IsChecked) { 'whpx' } else { 'tcg,thread=multi' }
        $boot = if ($iso) { 'order=dc,menu=on' } else { 'order=c,menu=on' }
        $qemuArguments = @(
            '-name', 'meenthropic', '-machine', 'pc', '-accel', $accel, '-smp', '4', '-m', '4096',
            '-nodefaults', '-monitor', 'none', '-serial', 'none', '-parallel', 'none', '-device', 'VGA', '-usb', '-device', 'usb-tablet',
            '-boot', $boot, '-drive', ('file={0},format=qcow2,if=ide,index=0' -f $disk.Replace(',', ',,')),
            '-drive', ('file=fat:{0},format=raw,if=ide,index=1,readonly=on' -f $guestFiles.Replace(',', ',,')),
            '-netdev', ('socket,id=guard,connect={0}' -f $listeners.nic), '-device', 'e1000e,netdev=guard,mac=52:54:00:4d:45:02'
        )
        if ($iso) { $qemuArguments += @('-cdrom', (Resolve-Path -LiteralPath $iso).Path) }
        if ($offlinePath) {
            $offline = (Resolve-Path -LiteralPath $offlinePath).Path
            $qemuArguments += @('-drive', ('file=fat:{0},format=raw,if=ide,index=3,readonly=on' -f $offline.Replace(',', ',,')))
        }
        $vm = Start-Child $qemu $qemuArguments
        $script:processes = [pscustomobject]@{ Gate = $gate; Vm = $vm; Url = $listeners.control; Key = $key }
        $gate = $null
        $ui.Message.Text = 'ВМ запускается с закрытой сетью. Подготовьте гостевую Windows, затем разрешите туннель.'
    } catch {
        if ($gate) { Stop-Gate $gate }
        $ui.Message.Text = $_.Exception.Message
    }
    Set-View
}

function Refresh-Status {
    if (-not $script:processes) { return }
    $vm = $script:processes.Vm
    if ($vm.Handle.HasExited) {
        $failure = if ($vm.Errors.IsCompleted) { $vm.Errors.Result.Trim() } else { '' }
        $script:status = $null
        Stop-Gate $script:processes.Gate
        $vm.Handle.Dispose()
        $script:processes = $null
        $ui.Message.Text = if ($failure) { $failure.Substring(0, [Math]::Min(500, $failure.Length)) } else { 'ВМ закрыта. Сетевой шлюз остановлен.' }
        Set-View
        return
    }
    if (-not $script:processes.Gate) { return }
    try { $script:status = Read-Local $script:processes }
    catch {
        $script:status = $null
        $ui.Message.Text = 'Шлюз не ответил. Нажмите блокировку; при сбое связи она остановит шлюз.'
    }
    Set-View
}

function Send-Control([string]$Operation, [string]$Message) {
    try {
        $script:status = Read-Local $script:processes POST $Operation
        $ui.Message.Text = $Message
    } catch {
        if ($Operation -eq 'lock' -and $script:processes) {
            Stop-Gate $script:processes.Gate
            $script:processes.Gate = $null
            $ui.Message.Text = 'Шлюз остановлен. Для возобновления выключите ВМ и снова запустите её из meenthropic.'
        } else { $ui.Message.Text = 'Команда не принята. Проверьте запуск ВМ и Guest.cmd.' }
        $script:status = $null
    }
    Set-View
}

$ui.QemuBrowse.Add_Click({ [void](Show-FileDialog QemuPath 'QEMU (*.exe)|*.exe') })
$ui.DiskBrowse.Add_Click({ [void](Show-FileDialog DiskPath 'Диск QEMU (*.qcow2)|*.qcow2') })
$ui.IsoBrowse.Add_Click({ [void](Show-FileDialog IsoPath 'Образ диска (*.iso)|*.iso') })
$ui.OfflineBrowse.Add_Click({
    $dialog = [Windows.Forms.FolderBrowserDialog]::new()
    try { if ($dialog.ShowDialog() -eq 'OK') { $ui.OfflinePath.Text = $dialog.SelectedPath } }
    finally { $dialog.Dispose() }
})
$ui.CreateDisk.Add_Click({
    try {
        $qemu = (Resolve-Path -LiteralPath $ui.QemuPath.Text.Trim()).Path
        $img = Join-Path (Split-Path -Parent $qemu) 'qemu-img.exe'
        if (-not (Test-Path -LiteralPath $img -PathType Leaf)) { throw 'Выберите установку QEMU с qemu-img.exe.' }
        $path = Show-FileDialog DiskPath 'Диск QEMU (*.qcow2)|*.qcow2' $true
        if (-not $path) { return }
        # Reserve a new path exclusively: qemu-img must never truncate an existing VM disk.
        $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $file.Dispose()
        $builder = Start-Child $img @('create', '-q', '-f', 'qcow2', $path, '48G')
        try {
            $builder.Handle.WaitForExit()
            if ($builder.Handle.ExitCode -ne 0) { throw 'Не удалось создать пустой диск QCOW2.' }
        } finally { $builder.Handle.Dispose() }
        $ui.Message.Text = 'Пустой диск создан. Выберите установочный ISO гостевой Windows.'
    } catch { $ui.Message.Text = $_.Exception.Message }
})
$ui.SaveButton.Add_Click({
    try {
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $profilePath))
        $stored = [ordered]@{}
        foreach ($field in $profileFields) { $stored[$field] = $ui[$field].Text.Trim() }
        $stored.Whpx = [bool]$ui.Whpx.IsChecked
        $tempPath = $profilePath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        try {
            [IO.File]::WriteAllText($tempPath, ($stored | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
            if ([IO.File]::Exists($profilePath)) { [IO.File]::Replace($tempPath, $profilePath, $null) }
            else { [IO.File]::Move($tempPath, $profilePath) }
        } finally { if ([IO.File]::Exists($tempPath)) { [IO.File]::Delete($tempPath) } }
        $ui.Message.Text = 'Профиль сохранён для следующего запуска.'
    } catch { $ui.Message.Text = $_.Exception.Message }
})
$ui.StartButton.Add_Click({ Start-Machine })
$ui.OpenButton.Add_Click({ Send-Control 'open' 'Разрешён UDP к выбранному Endpoint. Активируйте WireGuard внутри ВМ.' })
$ui.LockButton.Add_Click({ Send-Control 'lock' 'Выход ВМ закрыт. Чтобы возобновить связь, разрешите туннель вручную.' })
$ui.ProbeButton.Add_Click({ Send-Control 'probe' 'Запрос проверки отправлен в гостевую Windows.' })
$ui.LaunchButton.Add_Click({ Send-Control 'launch' 'Запрос запуска Claude отправлен в гостевую Windows.' })
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.Add_Tick({ Refresh-Status })
$window.Add_Closing({
    $timer.Stop()
    if ($script:processes) {
        Stop-Gate $script:processes.Gate
        $script:processes.Vm.Handle.Dispose()
    }
})
Set-View
$timer.Start()
[void]$window.ShowDialog()
