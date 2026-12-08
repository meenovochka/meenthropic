param([string]$Tunnel = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Tunnel) { $Tunnel = (Read-Host 'Имя импортированного туннеля WireGuard').Trim() }
if ($Tunnel -notmatch '^[\p{L}\p{Nd}_. -]{1,32}$' -or $Tunnel.Trim() -ne $Tunnel) { throw 'Нужно точное имя туннеля из WireGuard.' }

function Reset-Probe {
    $script:state.tunnel = 'Ожидает WireGuard в ВМ'
    $script:state.dns = 'Не проверен'
    $script:state.https = 'Не проверена'
    $script:state.ready = $false
}

function Test-Network {
    Reset-Probe
    $adapter = Get-NetAdapter -Name $Tunnel -ErrorAction SilentlyContinue
    if (-not $adapter -or $adapter.Status -ne 'Up' -or $adapter.InterfaceDescription -notmatch 'WireGuard|Wintun') { return }
    $script:state.tunnel = 'Адаптер WireGuard активен'
    $script:state.dns = 'DNS через WireGuard недоступен'
    $servers = @(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue |
        ForEach-Object ServerAddresses | Where-Object { $_ } | Select-Object -Unique -First 2)
    foreach ($server in $servers) {
        try {
            $routes = @(Find-NetRoute -RemoteIPAddress $server -ErrorAction Stop |
                Where-Object { $_.PSObject.Properties['DestinationPrefix'] })
            if ($routes.Count -ne 1 -or $routes[0].InterfaceIndex -ne $adapter.ifIndex) { continue }
            $answers = @(Resolve-DnsName -Name 'claude.ai' -Type A -Server $server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
            if (@($answers | Where-Object Type -eq 'A').Count -gt 0) { $script:state.dns = 'Ответ через WireGuard'; break }
        } catch { continue }
    }
    if ($script:state.dns -ne 'Ответ через WireGuard') { return }
    $response = $null
    try {
        $request = [Net.HttpWebRequest]::Create('https://claude.ai/')
        $request.Method = 'HEAD'; $request.Proxy = $null; $request.AllowAutoRedirect = $false
        $request.Timeout = 5000; $request.ReadWriteTimeout = 5000
        $response = $request.GetResponse()
    } catch [Net.WebException] { $response = $_.Exception.Response }
    finally {
        if ($response -is [Net.HttpWebResponse]) {
            $script:state.https = ('Ответ HTTP {0}' -f [int]$response.StatusCode)
            $script:state.ready = $true
            $response.Dispose()
        } else { $script:state.https = 'TLS/HTTPS недоступен' }
    }
}

function Start-Claude {
    if (-not $script:state.ready) { return 'Запуск ожидает исправной сети' }
    if (Get-Process -Name Claude -ErrorAction SilentlyContinue) { return 'Запущен в ВМ' }
    $app = Get-StartApps | Where-Object Name -in @('Claude', 'Claude Desktop') | Select-Object -First 1
    if (-not $app -or $app.AppID -notmatch '^[^"\r\n]+$' -or $app.AppID.EndsWith('\')) { return 'Установите Claude Desktop в ВМ' }
    Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList ('"shell:AppsFolder\' + $app.AppID + '"')
    return 'Команда запуска передана'
}

$script:state = [ordered]@{ tunnel = ''; dns = ''; https = ''; claude = 'Закрыт'; ready = $false }
Reset-Probe
$nextProbe = [DateTime]::UtcNow
$client = [Net.Sockets.UdpClient]::new()
$client.Connect([Net.IPAddress]::Parse('10.192.90.1'), 38421)
$client.Client.ReceiveTimeout = 800
$remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
Write-Host 'Связь с meenthropic запущена. Оставьте это окно открытым.'
try {
    while ($true) {
        if (Get-Process -Name Claude -ErrorAction SilentlyContinue) { $script:state.claude = 'Запущен в ВМ' }
        elseif ($script:state.claude -eq 'Запущен в ВМ') { $script:state.claude = 'Закрыт' }
        try {
            $status = [Text.Encoding]::UTF8.GetBytes(($script:state | ConvertTo-Json -Compress))
            [void]$client.Send($status, $status.Length)
            $action = [Text.Encoding]::UTF8.GetString($client.Receive([ref]$remote))
            if ($action -eq 'locked') { Reset-Probe }
            elseif ($action -in ('probe', 'launch') -or ($action -eq 'status' -and [DateTime]::UtcNow -ge $nextProbe)) {
                Test-Network
                $nextProbe = [DateTime]::UtcNow.AddSeconds(35)
                if ($action -eq 'launch') { $script:state.claude = Start-Claude }
            }
        } catch [Net.Sockets.SocketException] { Reset-Probe }
        Start-Sleep -Seconds 3
    }
} finally { $client.Dispose() }
