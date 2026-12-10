Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
Push-Location -LiteralPath $PSScriptRoot
$previousTarget = @($env:GOOS, $env:GOARCH, $env:CGO_ENABLED)
try {
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    & .\Build.cmd
    if ($LASTEXITCODE -ne 0) { throw 'Windows x64 build failed.' }

    $dest = Join-Path $PSScriptRoot 'dist'
    [void][IO.Directory]::CreateDirectory($dest)
    $output = Join-Path $dest 'Setup.exe'
    $temporary = $output + '.' + [guid]::NewGuid().ToString('N')
    $payload = $temporary + '.zip'
    $setup = $temporary + '.exe'

    $files = @{}
    foreach ($path in @('meenthropic.exe', 'bin/meenthropic-network.exe', 'NativeApp.ps1', 'NativeWindow.xaml',
        'Windows.ps1', 'NetworkPolicy.ps1', 'Guard.ps1',
        'LocalApi.ps1', 'CleanReset.ps1', 'CleanReset.stores.json', 'assets/meenthropic.png', 'assets/meenthropic.ico',
        'README.md', 'START.md', 'docs/assets/gui.jpg', 'docs/assets/gui-protected.jpg', 'docs/assets/badges.svg')) {
        $files[$path] = Join-Path $PSScriptRoot $path
    }
    $files['meenthropic-guard.exe'] = Join-Path $PSScriptRoot 'bin/meenthropic-guard.exe'
    $directories = @{}
    $modules = @{}
    $goRoot = (& go env GOROOT).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot find the Go installation used for the build.' }
    $directories[$goRoot] = 'licenses/Go'
    $rows = & go list -deps -tags ts_omit_logtail -f '{{with .Module}}{{.Path}}|{{.Version}}|{{.Dir}}{{else}}||{{end}}|{{.Dir}}' ./cmd/native
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate the build dependencies.' }
    foreach ($row in $rows) {
        $module, $revision, $root, $directory = $row -split '\|', 4
        if ($revision) {
            $modules[$root] = $module + '@' + $revision
            while ($directory -and $directory.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
                $relative = $directory.Substring($root.Length).Replace('\', '/')
                $directories[$directory] = 'licenses/' + $modules[$root] + $relative
                if ($directory -eq $root) { break }
                $directory = Split-Path -Parent $directory
            }
        }
    }
    foreach ($directory in $directories.Keys) {
        $licenses = @(Get-ChildItem -LiteralPath $directory -File | Where-Object {
            $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|COPYRIGHT)([._-]|$)' -and $_.Extension -ne '.go'
        })
        if (-not $licenses -and ($modules.ContainsKey($directory) -or $directory -eq $goRoot)) {
            throw "Missing license for $($directories[$directory])."
        }
        foreach ($license in $licenses) { $files[$directories[$directory] + '/' + $license.Name] = $license.FullName }
    }

    try {
        $zip = [IO.Compression.ZipFile]::Open($payload, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($path in ($files.Keys | Sort-Object)) {
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $files[$path], $path, 'Optimal')
            }
        } finally { $zip.Dispose() }
        $framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
        $manifest = Join-Path $PSScriptRoot 'launcher/Setup.manifest'
        $icon = Join-Path $PSScriptRoot 'assets/meenthropic.ico'
        $compression = Join-Path $framework 'System.IO.Compression.dll'
        & (Join-Path $framework 'csc.exe') /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 `
            "/win32manifest:$manifest" "/win32icon:$icon" "/reference:$compression" `
            "/resource:$payload,meenthropic-payload" "/out:$setup" .\launcher\Setup.cs .\launcher\InstalledGuard.cs
        if ($LASTEXITCODE -ne 0) { throw 'Setup.exe build failed.' }
        if ([IO.File]::Exists($output)) { [IO.File]::Replace($setup, $output, [NullString]::Value) }
        else { [IO.File]::Move($setup, $output) }
    } finally {
        [IO.File]::Delete($payload)
        [IO.File]::Delete($setup)
    }
    $checksum = Get-FileHash -LiteralPath $output -Algorithm SHA256
    [IO.File]::WriteAllText($output + '.sha256', "$($checksum.Hash)  Setup.exe`n", [Text.Encoding]::ASCII)
    $checksum
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $previousTarget
    Pop-Location
}
