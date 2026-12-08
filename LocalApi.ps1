function Invoke-LocalApi($Registration, [string]$Operation = 'state', [string]$Method = 'GET', [int]$Timeout = 900) {
    $request = [Net.HttpWebRequest]::Create($Registration.Url + '/' + $Operation)
    $request.Proxy = $null
    $request.Method = $Method
    $request.Timeout = $Timeout
    $request.ReadWriteTimeout = $Timeout
    $request.AllowAutoRedirect = $false
    $request.Headers['Authorization'] = 'Bearer ' + $Registration.Key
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

function Invoke-ProtectedProbe($Registration) {
    $challenge = Invoke-LocalApi $Registration prepare POST
    if ($challenge.Probe -notmatch '^[0-9a-f]{24}\.example\.com\.$') { throw 'Некорректное имя для проверки DNS.' }
    # An NXDOMAIN reply is expected. Only the tunnel engine can confirm it saw and forwarded this nonce.
    Resolve-DnsName -Name $challenge.Probe -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue | Out-Null
    $status = Invoke-LocalApi $Registration
    if (-not $status.DNS) { throw 'Системный DNS не подтвердил маршрут через meenthropic.' }
    try { Invoke-LocalApi $Registration verify POST 15000 }
    catch { throw 'Через WireGuard доступен DNS, но HTTPS-проверка Claude не прошла.' }
}
