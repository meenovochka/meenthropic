Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'В гостевой ВМ запустите Setup.cmd от имени администратора.'
}
$adapters = @(Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-4D-45-02')
if ($adapters.Count -ne 1) { throw 'Не найден единственный виртуальный адаптер meenthropic.' }
$index = $adapters[0].ifIndex
Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
$address = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$address | Where-Object { $_.IPAddress -ne '10.192.90.2' -or $_.PrefixLength -ne 24 } |
    Remove-NetIPAddress -Confirm:$false
if (-not ($address | Where-Object { $_.IPAddress -eq '10.192.90.2' -and $_.PrefixLength -eq 24 })) {
    [void](New-NetIPAddress -InterfaceIndex $index -IPAddress '10.192.90.2' -PrefixLength 24)
}
$routes = @(Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
$routes | Where-Object NextHop -ne '10.192.90.1' | Remove-NetRoute -Confirm:$false
if (-not ($routes | Where-Object NextHop -eq '10.192.90.1')) {
    [void](New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop '10.192.90.1')
}
Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses
Write-Host 'Адаптер meenthropic настроен. DNS будет взят из профиля WireGuard.'
