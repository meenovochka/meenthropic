# meenthropic для Windows x64

1. Проверьте SHA-256 ZIP, распакуйте архив и установите административный компонент по инструкции ниже. Откройте `meenthropic.exe` с обычными правами. Понадобятся Windows PowerShell 5.1 и .NET Framework 4.8.
2. Установите официальный Claude Desktop, если его ещё нет. Перед первым подключением полностью закройте Claude, включая его значок в трее.
3. Выберите транспорт. Для WireGuard остановите системный туннель WireGuard и укажите профиль `.conf`. Для Tailscale нажмите **Запустить Tailscale**, войдите через браузер, если потребуется, и выберите Exit Node.
4. Нажмите **Подготовить подключение** и подтвердите UAC. Когда DNS и HTTPS будут проверены, нажмите **Запустить Claude**.

Сворачивание и крестик прячут окно в область уведомлений. Двойной щелчок по значку открывает его снова. Чтобы завершить работу, выберите **Выход** в меню значка и подтвердите остановку Claude и восстановление сети. Если Windows запросит разрешение на восстановление правил, подтвердите UAC.

После аварийного завершения настройки восстанавливаются наблюдателем или задачей Windows. Если защита осталась включённой, закройте Claude, вновь запустите meenthropic и нажмите **Завершить защиту**. Журналы находятся в `%LOCALAPPDATA%\meenthropic\logs`.

## Проверка и установка

Скрипт `Release.ps1` создаёт ZIP и отдельный файл контрольной суммы `.zip.sha256`. Получите ожидаемый SHA-256 по доверенному каналу перед установкой административного компонента.

Получите блок команд из доверенной копии инструкции. В **Windows PowerShell 5.1** с обычными правами укажите путь к ZIP, ожидаемый SHA-256 архива и новую папку для распаковки. Затем повторите блок в повышенном PowerShell под той же учётной записью с `$installGuard = $true`. При обновлении сначала завершите защиту и выйдите из meenthropic.

```powershell
$archive = 'C:\Downloads\meenthropic-v0.1.0-beta.2-windows-x64.zip'
$expectedHash = '<64 шестнадцатеричных символа SHA-256 архива>'
$unpackTo = 'C:\Downloads\meenthropic-verified'
$installGuard = $false
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
if ($expectedHash -notmatch '^[0-9a-f]{64}$') { throw 'Укажите ожидаемый SHA-256 архива.' }
$bytes = [IO.File]::ReadAllBytes($archive)
$hash = [Security.Cryptography.SHA256]::Create()
try { $actual = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '') }
finally { $hash.Dispose() }
if ($actual -ne $expectedHash) { throw 'Контрольная сумма архива не совпала.' }
if (-not $installGuard) {
    $stream = [IO.MemoryStream]::new($bytes, $false)
    $zip = [IO.Compression.ZipArchive]::new($stream, 'Read')
    try {
        if (Test-Path -LiteralPath $unpackTo) { throw 'Укажите новую папку для распаковки.' }
        [IO.Compression.ZipFileExtensions]::ExtractToDirectory($zip, $unpackTo)
    } finally { $zip.Dispose() }
    return
}

if ((Get-Process -Name 'meenthropic', 'meenthropic-guard' -ErrorAction SilentlyContinue) -or
    (Get-ScheduledTask -TaskName 'meenthropic-native-network-recovery' -ErrorAction SilentlyContinue)) {
    throw 'Сначала завершите активный сеанс meenthropic и дождитесь восстановления сети.'
}
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$trusted = @($admin.Value, 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$change = [int]([Security.AccessControl.FileSystemRights]('Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')) -bor 0x50000000
function Assert-ProtectedLocation([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Обнаружена точка перенаправления: $Path" }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw "Недоверенный владелец: $Path" }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
            (([int]$rule.FileSystemRights) -band $change) -ne 0 -and $rule.IdentityReference.Value -notin $trusted) {
            throw "Каталог или файл доступен для записи обычным пользователям: $Path"
        }
    }
}
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
Assert-ProtectedLocation $programFiles
$install = Join-Path $programFiles 'meenthropic'
if (-not [IO.Directory]::Exists($install)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($admin)
    foreach ($rule in @(@('S-1-5-32-544','FullControl'), @('S-1-5-18','FullControl'), @('S-1-5-32-545','ReadAndExecute'))) {
        $sid = [Security.Principal.SecurityIdentifier]::new($rule[0])
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $rule[1],
            'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    $null = [IO.Directory]::CreateDirectory($install, $acl)
}
Assert-ProtectedLocation $install
$target = Join-Path $install 'meenthropic-guard.exe'
$stage = Join-Path $install ([guid]::NewGuid().ToString('N') + '.tmp')
$stream = [IO.MemoryStream]::new($bytes, $false)
$zip = [IO.Compression.ZipArchive]::new($stream, 'Read')
try {
    $entry = @($zip.Entries | Where-Object FullName -match '^meenthropic-v\d+\.\d+\.\d+-beta\.\d+-windows-x64/bin/meenthropic-guard\.exe$')
    if ($entry.Count -ne 1) { throw 'В архиве отсутствует административный компонент.' }
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0], $stage, $false)
    $fileAcl = Get-Acl -LiteralPath $stage
    $fileAcl.SetOwner($admin)
    Set-Acl -LiteralPath $stage -AclObject $fileAcl
    if (Test-Path -LiteralPath $target) {
        Assert-ProtectedLocation $target
        [IO.File]::Replace($stage, $target, [NullString]::Value)
    } else { [IO.File]::Move($stage, $target) }
} finally {
    $zip.Dispose()
    [IO.File]::Delete($stage)
}
```

Запускайте GUI из папки, куда проверка распаковала архив. Для каждой новой сборки получите её контрольную сумму перед установкой.

Подробности о DNS, совместимости и границах защиты есть в [README.md](./README.md). Лицензии сторонних компонентов входят в portable-архив в папке `licenses`.
