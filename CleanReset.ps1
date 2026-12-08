$script:cleanResetStoreFile = Join-Path $PSScriptRoot 'CleanReset.stores.json'

function Get-ResetPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:[\\/][^:]*$') { throw 'Путь очистки должен быть абсолютным локальным путём.' }
    return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}

function Test-ResetWithin([string]$Path, [string]$Root) {
    return $Path -eq $Root -or $Path.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Get-ResetItem([string]$Path) {
    # Check each component before opening the next one.
    $volume = [IO.Path]::GetPathRoot($Path)
    if ($Path.Length -le $volume.Length) { throw 'Корень диска исключён из очистки.' }
    $current = $volume
    foreach ($part in $Path.Substring($volume.Length).Split('\')) {
        $current = Join-Path $current $part
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Ссылка или точка перенаправления: $current" }
    }
    return $item
}

function Find-ResetItem([string]$Path) {
    try { Get-ResetItem $Path }
    catch [Management.Automation.ItemNotFoundException] { return $null }
}

function Import-ResetDelete {
    if ('Meenthropic.ResetDelete' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Meenthropic {
    public static class ResetDelete {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicInfo {
            public long Created, Accessed, Written, Changed;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint size, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out BasicInfo info, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte delete, uint size);

        // Check and unlink the same handle. A redirected ancestor cannot redirect the delete.
        public static void Remove(string path, bool directory, long created, long written) {
            const uint deleteAndReadAttributes = 0x10080, shareReadWrite = 3, openExisting = 3;
            const uint openReparseAndDirectory = 0x02200000;
            using (var file = CreateFile(@"\\?\" + path, deleteAndReadAttributes, shareReadWrite,
                    IntPtr.Zero, openExisting, openReparseAndDirectory, IntPtr.Zero)) {
                if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var name = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandle(file, name, (uint)name.Capacity, 0);
                BasicInfo info;
                if (length == 0 || !GetFileInformationByHandleEx(file, 0, out info, (uint)Marshal.SizeOf(typeof(BasicInfo))))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!String.Equals(name.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase) ||
                    (info.Attributes & 0x400) != 0 || ((info.Attributes & 0x10) != 0) != directory ||
                    info.Created != created || (!directory && info.Written != written))
                    throw new InvalidOperationException("The selected file changed or is redirected.");
                byte disposition = 1;
                if (!SetFileInformationByHandle(file, 4, ref disposition, 1))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
    }
}
'@ -ErrorAction Stop | Out-Null
}

function Test-ResetProject([string]$Directory, [switch]$Workspace) {
    $markers = @('.git', '.hg', '.svn')
    if ($Workspace) { $markers += @('go.mod', 'package.json', 'pyproject.toml', 'Cargo.toml', 'pom.xml', 'CMakeLists.txt') }
    foreach ($marker in $markers) {
        if (Test-Path -LiteralPath (Join-Path $Directory $marker)) { return $true }
    }
    return $false
}

function Add-ResetTree([string]$Path, $State) {
    if (@($State.Preserve | Where-Object { Test-ResetWithin $Path $_ }).Count) {
        $State.Skipped.Add($Path)
        return $false
    }
    $leaf = [IO.Path]::GetFileName($Path)
    if ($State.Rules.preserveNames -contains $leaf -or $State.Rules.preserveExtensions -contains [IO.Path]::GetExtension($Path)) {
        $State.Skipped.Add($Path)
        return $false
    }
    try { $item = Get-ResetItem $Path }
    catch { $State.Skipped.Add($Path); return $false }
    if (-not $item.PSIsContainer) {
        $State.Items.Add([pscustomobject]@{
            Path = $Path; Directory = $false; Created = $item.CreationTimeUtc.ToFileTimeUtc()
            Written = $item.LastWriteTimeUtc.ToFileTimeUtc(); Length = $item.Length
        })
        return $true
    }
    if (Test-ResetProject $Path) { $State.Skipped.Add($Path); return $false }
    $all = $true
    foreach ($child in (Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)) {
        if (-not (Add-ResetTree $child.FullName $State)) { $all = $false }
    }
    if ($all) {
        $State.Items.Add([pscustomobject]@{ Path = $Path; Directory = $true; Created = $item.CreationTimeUtc.ToFileTimeUtc(); Written = 0L; Length = 0L })
    }
    return $all
}

function Get-CodeTempTargets([string]$Path, $State) {
    try { $root = Find-ResetItem $Path }
    catch { $State.Skipped.Add($Path); return }
    if (-not $root) { return }
    if (-not $root.PSIsContainer -or (Test-ResetProject $Path -Workspace)) { $State.Skipped.Add($Path); return }
    $sessionName = '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
    $containers = @(foreach ($item in (Get-ChildItem -LiteralPath $Path -Force)) {
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Test-ResetProject $item.FullName -Workspace)) { $State.Skipped.Add($item.FullName); continue }
        if ($item.Name -match $sessionName) { $item; continue }
        if ($item.Name -notmatch '^[a-z]--[\p{L}\p{N}_.-]+$') { $State.Skipped.Add($item.FullName); continue }
        $item
        foreach ($session in (Get-ChildItem -LiteralPath $item.FullName -Force)) {
            if ($session.Name -notmatch $sessionName) { continue }
            if ($session.PSIsContainer -and -not ($session.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                -not (Test-ResetProject $session.FullName -Workspace)) { $session }
            else { $State.Skipped.Add($session.FullName) }
        }
    })
    foreach ($container in $containers) {
        foreach ($name in 'scratchpad', 'tasks') {
            $candidate = Join-Path $container.FullName $name
            try { $directory = Find-ResetItem $candidate } catch { $State.Skipped.Add($candidate); continue }
            if (-not $directory) { continue }
            if (-not $directory.PSIsContainer -or (Test-ResetProject $candidate -Workspace)) { $State.Skipped.Add($candidate); continue }
            if ($name -eq 'scratchpad') { $candidate; continue }
            foreach ($output in (Get-ChildItem -LiteralPath $candidate -Force)) {
                if (-not $output.PSIsContainer -and $output.Name -match $State.Rules.tempOutputPattern) { $output.FullName }
                else { $State.Skipped.Add($output.FullName) }
            }
        }
    }
}

function Get-CleanResetPlan {
    param([string]$HomePath, [string]$LocalPath, [string]$RoamingPath, [string]$TempPath, [string[]]$CustomPaths, [string[]]$Preserve)

    $rules = Get-Content -LiteralPath $script:cleanResetStoreFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $state = [pscustomobject]@{
        Rules = $rules; Items = [Collections.Generic.List[object]]::new()
        Targets = [Collections.Generic.List[string]]::new(); Skipped = [Collections.Generic.List[string]]::new()
        Preserve = @($Preserve | Where-Object { $_ -match '^[A-Za-z]:[\\/][^:]*$' } | ForEach-Object { Get-ResetPath $_ })
    }
    $homeDir = Get-ResetPath $HomePath
    $defaultCode = Join-Path $homeDir '.claude'
    $packageDir = Join-Path (Join-Path $LocalPath 'Packages') $rules.packageFamily
    $roots = [ordered]@{}
    foreach ($path in $rules.desktopRoots.Roaming) { $roots[(Join-Path $RoamingPath $path)] = 'Desktop' }
    foreach ($path in $rules.desktopRoots.Local) { $roots[(Join-Path $LocalPath $path)] = 'Desktop' }
    $dataParent = Join-Path $LocalPath $rules.packagedDesktopDataRoot
    $dataRoot = Join-Path $dataParent $rules.packageFamily.ToLowerInvariant()
    $roots[$dataRoot] = 'Desktop'
    foreach ($path in $rules.desktopRoots.Package) { $roots[(Join-Path $packageDir $path)] = 'Desktop' }
    $roots[$defaultCode] = 'Code'
    foreach ($path in $CustomPaths) {
        if (-not $path) { continue }
        try {
            $custom = Get-ResetPath $path
            if ($roots.Contains($custom)) { continue }
            $item = Get-ResetItem $custom
            $systemRoots = @($env:SystemRoot, $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}) |
                Where-Object { $_ -match '^[A-Za-z]:\\' }
            $profilesRoot = Split-Path -Parent $homeDir
            if (-not $item.PSIsContainer -or $custom -eq $homeDir -or
                ((Test-ResetWithin $custom $profilesRoot) -and -not (Test-ResetWithin $custom $homeDir)) -or
                @($systemRoots | Where-Object { Test-ResetWithin $custom $_ }).Count -or
                @($state.Preserve | Where-Object { Test-ResetWithin $custom $_ }).Count) {
                $state.Skipped.Add($path)
                continue
            }
            $ancestor = $custom
            while ($ancestor -and $ancestor -ne $homeDir -and -not (Test-ResetProject $ancestor -Workspace)) {
                $ancestor = Split-Path -Parent $ancestor
            }
            if ($ancestor -and $ancestor -ne $homeDir) { $state.Skipped.Add($path); continue }
            $confirmed = @($rules.customCodeMarkers | Where-Object {
                try { -not (Get-ResetItem (Join-Path $custom $_)).PSIsContainer } catch { $false }
            })
            if ($confirmed.Count) { $roots[$custom] = 'Code' } else { $state.Skipped.Add($path) }
        } catch { $state.Skipped.Add($path) }
    }

    $top = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($TempPath) {
        try {
            $tempRoot = Join-Path (Get-ResetPath $TempPath) $rules.tempRoot
            if (Test-ResetWithin $tempRoot $homeDir) {
                foreach ($path in (Get-CodeTempTargets $tempRoot $state)) { [void]$top.Add($path) }
            } else { $state.Skipped.Add($tempRoot) }
        } catch { $state.Skipped.Add($TempPath) }
    }
    foreach ($name in '.claude.json', '.claude.json.backup') {
        $path = Join-Path $homeDir $name
        try {
            $item = Find-ResetItem $path
            if ($item -and -not $item.PSIsContainer) { [void]$top.Add($path) }
            elseif ($item) { $state.Skipped.Add($path) }
        } catch { $state.Skipped.Add($path) }
    }
    if (Find-ResetItem $homeDir) {
        foreach ($file in (Get-ChildItem -LiteralPath $homeDir -Filter '.claude.json.*' -Force -ErrorAction Stop)) {
            if (-not $file.PSIsContainer -and $file.Name -match $rules.codePattern) { [void]$top.Add($file.FullName) }
        }
    }
    foreach ($rel in $rules.packageSettings) {
        $path = Join-Path $packageDir $rel
        try {
            $item = Find-ResetItem $path
            if ($item -and -not $item.PSIsContainer) { [void]$top.Add($path) }
            elseif ($item) { $state.Skipped.Add($path) }
        } catch { $state.Skipped.Add($path) }
    }
    foreach ($root in $roots.Keys) {
        try {
            $directory = Find-ResetItem $root
            if (-not $directory) { continue }
            if (-not $directory.PSIsContainer -or (Test-ResetProject $root)) { $state.Skipped.Add($root); continue }
            $code = $roots[$root] -eq 'Code'
            $names = if ($code) { $rules.codeEntries } else { $rules.desktopEntries }
            $pattern = if ($code) { $rules.codePattern } else { $rules.desktopPattern }
            foreach ($child in (Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)) {
                if ($child.FullName -eq $dataRoot) { continue }
                if ($names -contains $child.Name -or (-not $child.PSIsContainer -and $child.Name -match $pattern)) {
                    [void]$top.Add($child.FullName)
                } else { $state.Skipped.Add($child.FullName) }
            }
        } catch { $state.Skipped.Add($root) }
    }
    foreach ($path in ($top | Sort-Object)) {
        $before = $state.Items.Count
        [void](Add-ResetTree $path $state)
        if ($state.Items.Count -gt $before) { $state.Targets.Add($path) }
    }
    return $state
}

function Test-CleanResetPlanMatches($Approved, $Current) {
    if ($Approved.Items.Count -ne $Current.Items.Count) { return $false }
    $approvedPaths = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Approved.Items) { $approvedPaths[$entry.Path] = $entry }
    foreach ($entry in $Current.Items) {
        $previous = $null
        if (-not $approvedPaths.TryGetValue($entry.Path, [ref]$previous) -or $previous.Directory -ne $entry.Directory -or
            $previous.Created -ne $entry.Created -or $previous.Written -ne $entry.Written -or $previous.Length -ne $entry.Length) { return $false }
    }
    return $true
}

function Invoke-CleanReset($Plan) {
    Import-ResetDelete
    $failed = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Plan.Items) {
        try {
            $item = Get-ResetItem $entry.Path
            if ($item.PSIsContainer -ne $entry.Directory) { throw 'Объект изменился после сканирования.' }
            [Meenthropic.ResetDelete]::Remove($entry.Path, $entry.Directory, $entry.Created, $entry.Written)
        } catch [Management.Automation.ItemNotFoundException] {
            continue
        } catch { $failed.Add($entry.Path) }
    }
    $remaining = @(foreach ($entry in $Plan.Items) {
        try { if (Find-ResetItem $entry.Path) { $entry.Path } }
        catch { $entry.Path }
    })
    [pscustomobject]@{ Removed = $Plan.Items.Count - $remaining.Count; Failed = @($failed.ToArray()); Remaining = $remaining }
}

function Get-CleanResetClients($Package) {
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    if ($Package) { Get-ClaudeSessionRoots $Package $sessionId }
    $bundled = @(Get-ClaudeBundledCodePaths $Package)
    $nativeBin = Join-Path $env:USERPROFILE '.local\bin'
    $npmRoot = Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai'
    $npmScript = [regex]::Escape((Join-Path $npmRoot 'claude-code\cli.js'))
    $npmArg = '^(?:"[^"]+"|[^"\s]+)\s+(?:"' + $npmScript + '"|' + $npmScript + ')(?=$|\s)'
    $npmNative = Join-Path $npmRoot 'claude-code-win32-*\*claude.exe'
    $npmLinked = Join-Path $npmRoot 'claude-code\bin\claude.exe'
    $wingetRoot = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
    foreach ($record in @(Get-CimInstance Win32_Process -Filter "SessionId = $sessionId AND (Name = 'claude.exe' OR Name = 'node.exe')" -OperationTimeoutSec 4)) {
        $path = [string]$record.ExecutablePath
        if ($Package -and (Test-ResetWithin $path $Package.Directory.TrimEnd('\'))) { continue }
        if ($record.Name -eq 'node.exe' -and [string]$record.CommandLine -notmatch $npmArg) { continue }
        if ($record.Name -eq 'claude.exe' -and $bundled -notcontains $path -and $path -ne (Join-Path $nativeBin 'claude.exe') -and
            $path -ne $npmLinked -and $path -notlike $npmNative -and
            $path -notlike ($wingetRoot + '\Anthropic.ClaudeCode_*\claude.exe')) {
            $signature = if ($path) { Get-AuthenticodeSignature -LiteralPath $path } else { $null }
            if (-not $signature -or $signature.Status -ne 'Valid' -or
                $signature.SignerCertificate.Subject -notmatch '(?:CN|O)\s*=\s*"?Anthropic(?:,|\s|")') {
                throw 'Обнаружен неподтверждённый процесс Claude. Закройте его перед очисткой.'
            }
        }
        $process = Get-Process -Id $record.ProcessId -ErrorAction SilentlyContinue
        if (-not $process) { continue }
        [void]$process.Handle
        if (-not $process.HasExited -and $process.Path -eq $path -and $record.CreationDate -and
            [Math]::Abs(($process.StartTime.ToUniversalTime() - $record.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 1) {
            $process
        } else { $process.Dispose() }
    }
}

function Stop-CleanResetClients($Package) {
    $roots = @(Get-CleanResetClients $Package)
    $tree = @()
    try {
        $tree = @(Get-ClaudeProcessTree $roots)
        $closing = $false
        foreach ($process in $roots) {
            if (-not $process.HasExited -and $process.CloseMainWindow()) { $closing = $true }
        }
        if ($closing) {
            $until = [DateTime]::UtcNow.AddSeconds(3)
            foreach ($process in $roots) {
                [void]$process.WaitForExit([Math]::Max(0, [int]($until - [DateTime]::UtcNow).TotalMilliseconds))
            }
        }
        Stop-ClaudeProcesses $tree
    } finally { foreach ($process in $roots) { $process.Dispose() } }
}

function Assert-CleanResetClientsStopped($Package) {
    $running = @(Get-CleanResetClients $Package)
    try {
        $cowork = Get-OwnedCoworkService $Package
        if ($running.Count -or ($cowork -and $cowork.Status -ne 'Stopped')) {
            throw 'Claude или его служба всё ещё запущены. Очистка остановлена.'
        }
    } finally { foreach ($process in $running) { $process.Dispose() } }
}

function Confirm-CleanReset($Owner, $Plan) {
    [xml]$layout = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="Очистить локальные данные Claude" Width="760" Height="540" MinWidth="480" MinHeight="360"
        WindowStartupLocation="CenterOwner" Background="#111513" Foreground="#E9EEE9" FontFamily="Segoe UI" FontSize="14">
  <DockPanel Margin="20">
    <TextBlock DockPanel.Dock="Top" Margin="0,0,0,12" TextWrapping="Wrap">
      Подтвердите удаление локальной истории, сохранённого входа и настроек Claude. Текущие сеансы Claude будут завершены.
    </TextBlock>
    <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
      <Button Name="Cancel" Content="Отмена" IsCancel="True" IsDefault="True" Padding="16,8" Margin="0,0,8,0"/>
      <Button Name="Remove" Content="Удалить данные" Padding="16,8" Background="#733C3A" Foreground="#FFFFFF"/>
    </StackPanel>
    <TextBox Name="Inventory" IsReadOnly="True" TextWrapping="Wrap" Padding="12" VerticalScrollBarVisibility="Auto"
             Background="#191F1C" Foreground="#E9EEE9" BorderBrush="#39463E" />
  </DockPanel>
</Window>
'@
    $reader = [Xml.XmlNodeReader]::new($layout)
    try { $dialog = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
    $dialog.Owner = $Owner
    $lines = @("К удалению: $($Plan.Items.Count) объектов", '') + $Plan.Targets.ToArray()
    if ($Plan.Skipped.Count) { $lines += @('', 'Пропущенные пути') + $Plan.Skipped.ToArray() }
    $dialog.FindName('Inventory').Text = $lines -join [Environment]::NewLine
    $remove = $dialog.FindName('Remove')
    $remove.IsEnabled = $Plan.Items.Count -gt 0
    $remove.Add_Click({ param($sender, $eventArgs); [Windows.Window]::GetWindow($sender).DialogResult = $true })
    return ($dialog.ShowDialog() -eq $true)
}
