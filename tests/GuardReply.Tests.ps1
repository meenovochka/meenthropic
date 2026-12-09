$ErrorActionPreference = 'Stop'
$appRoot = Split-Path -Parent $PSScriptRoot
Add-Type -Path (Join-Path $appRoot 'launcher\GuardReply.cs')

$channel = [Meenthropic.GuardReply]::new()
try {
    $expected = '{"Verified":true,"Armed":true,"HasRules":true,"Version":"1.0.0.0","Error":""}'
    [Meenthropic.GuardReply]::Send($channel.Name, $PID, $expected)
    if ($channel.Read($PID) -cne $expected) { throw 'The verified pipe reply did not round-trip.' }
} finally { $channel.Dispose() }

$channel = [Meenthropic.GuardReply]::new()
try {
    [Meenthropic.GuardReply]::Send($channel.Name, $PID, $expected)
    try { $null = $channel.Read($PID + 1); throw 'The wrong client PID was accepted.' }
    catch [UnauthorizedAccessException] {}
} finally { $channel.Dispose() }

$channel = [Meenthropic.GuardReply]::new()
try {
    try {
        [Meenthropic.GuardReply]::Send($channel.Name, $PID + 1, $expected)
        throw 'The wrong server PID was accepted.'
    } catch [UnauthorizedAccessException] {}
} finally { $channel.Dispose() }

'The verified pipe accepted its peer and rejected mismatched client and server identities.'
