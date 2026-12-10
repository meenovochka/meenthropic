Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$automation = [System.Management.Automation.PowerShell].Assembly.Location
$icon = Join-Path $root 'assets\meenthropic.ico'
$output = Join-Path $root 'meenthropic.exe'
$shared = @((Join-Path $PSScriptRoot 'InstalledGuard.cs'), (Join-Path $PSScriptRoot 'GuardReply.cs'))
$flags = @('/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/codepage:65001', "/reference:$automation", "/win32icon:$icon")
& $compiler @flags "/out:$output" (Join-Path $PSScriptRoot 'Program.cs') @shared
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$binaryDir = Join-Path $root 'bin'
$stagedSource = Join-Path $binaryDir ('guard-build-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stagedSource)
$identity = Join-Path $stagedSource 'identity.txt'
try {
    $engine = Join-Path $binaryDir 'meenthropic-network.exe'
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $hashes = foreach ($binary in $output, $engine) {
            $stream = [IO.File]::OpenRead($binary)
            try { [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '') }
            finally { $stream.Dispose() }
        }
    } finally { $sha256.Dispose() }
    [IO.File]::WriteAllLines($identity, $hashes)
    $windowsScript = [IO.File]::ReadAllText((Join-Path $root 'Windows.ps1'))
    $definitions = @([regex]::Matches($windowsScript, "(?ms)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@"))
    if ($definitions.Count -ne 2) { throw 'Windows.ps1 must define both native interop types.' }
    $nativeSources = foreach ($definition in $definitions) {
        $native = Join-Path $stagedSource ('native-' + $definition.Index + '.cs')
        [IO.File]::WriteAllText($native, $definition.Groups[1].Value)
        $native
    }
    $resources = foreach ($script in 'Windows.ps1', 'NetworkPolicy.ps1', 'NetworkRecovery.ps1', 'Guard.ps1', 'WatchClaude.ps1', 'StopClaude.ps1') {
        "/resource:$(Join-Path $root $script),$script"
    }
    & $compiler @flags /reference:System.Web.Extensions.dll /reference:System.Windows.Forms.dll "/win32manifest:$(Join-Path $PSScriptRoot 'Guard.manifest')" "/out:$(Join-Path $binaryDir 'meenthropic-guard.exe')" "/resource:$identity,build-identity" @resources @nativeSources (Join-Path $PSScriptRoot 'GuardHost.cs') @shared
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    foreach ($file in Get-ChildItem -LiteralPath $stagedSource -File) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($stagedSource)
}
