function Get-ClaudePackage {
    $package = @(Get-AppxPackage -Name 'Claude' -ErrorAction Stop |
        Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc')
    if ($package.Count -ne 1) { throw 'Нужен официальный пакет Claude Desktop для текущего пользователя Windows.' }
    $manifest = Get-AppxPackageManifest -Package $package[0] -ErrorAction Stop
    $scripts = @($manifest.Package.Applications.Application | Where-Object Id -eq 'Claude')
    if ($scripts.Count -ne 1 -or -not $scripts[0].Executable) { throw 'Windows не вернула точку запуска Claude Desktop.' }
    $directory = [IO.Path]::GetFullPath([string]$package[0].InstallLocation).TrimEnd('\') + '\'
    $paths = @($manifest.Package.Applications.Application | Where-Object Executable |
        ForEach-Object { [IO.Path]::GetFullPath((Join-Path $directory ([string]$_.Executable))) } | Sort-Object -Unique)
    foreach ($path in $paths) {
        if (-not $path.StartsWith($directory, [StringComparison]::OrdinalIgnoreCase)) { throw 'Неожиданный путь исполняемого файла Claude.' }
    }
    [pscustomobject]@{
        Family = [string]$package[0].PackageFamilyName; Version = [string]$package[0].Version
        AppId = $package[0].PackageFamilyName + '!' + $scripts[0].Id; Executables = $paths; Directory = $directory
        MainExecutable = [IO.Path]::GetFullPath((Join-Path $directory ([string]$scripts[0].Executable)))
    }
}

function Import-MeenthropicWindows {
    if ('Meenthropic.NativeWindows' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Meenthropic {
    public sealed class ClaudeJob : IDisposable {
        private const uint KillOnClose = 0x2000;
        private const int JobObjectExtendedLimitInformation = 9;
        private readonly SafeFileHandle job;

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits {
            public long PerProcessUserTime, PerJobUserTime;
            public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits {
            public BasicLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref ExtendedLimits limits, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, SafeFileHandle job, out bool member);

        public ClaudeJob() : this(null) {}

        public ClaudeJob(string name) {
            job = CreateJobObject(IntPtr.Zero, name);
            if (job.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var limits = new ExtendedLimits();
            limits.Basic.Flags = KillOnClose;
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits)))) {
                int error = Marshal.GetLastWin32Error();
                job.Dispose();
                throw new Win32Exception(error);
            }
        }

        public void Attach(Process process) {
            var handle = process.Handle;
            bool member;
            if (!IsProcessInJob(handle, job, out member)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!member && !AssignProcessToJobObject(job, handle)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public void Dispose() { job.Dispose(); }

    }

    public static class NativeWindows {
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
        [DllImport("advapi32.dll")]
        private static extern IntPtr FreeSid(IntPtr sid);

        [ComImport, Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IApplicationActivationManager {
            [PreserveSig]
            int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string appId,
                [MarshalAs(UnmanagedType.LPWStr)] string arguments, uint options, out uint pid);
        }

        public static string PackageSid(string packageFamily) {
            IntPtr sid;
            Marshal.ThrowExceptionForHR(DeriveAppContainerSidFromAppContainerName(packageFamily, out sid));
            try { return new SecurityIdentifier(sid).Value; }
            finally { FreeSid(sid); }
        }

        public static uint Activate(string appId, string arguments) {
            var managerType = Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C"));
            var manager = (IApplicationActivationManager)Activator.CreateInstance(managerType);
            try {
                uint pid;
                Marshal.ThrowExceptionForHR(manager.ActivateApplication(appId, arguments, 0, out pid));
                return pid;
            } finally { Marshal.ReleaseComObject(manager); }
        }
    }
}
'@ -ErrorAction Stop | Out-Null
}

function Test-ClaudeRunning {
    return $null -ne (Get-Process -Name 'Claude' -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Stop-NamedClaudeJob([string]$Name) {
    if (-not ('Meenthropic.JobShutdown' -as [type])) {
        Add-Type -TypeDefinition @'
using System.ComponentModel;
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Meenthropic {
    public static class JobShutdown {
        [StructLayout(LayoutKind.Sequential)]
        private struct Accounting {
            public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
            public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle OpenJobObject(uint access, bool inherit, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(SafeFileHandle job, int kind, out Accounting info, uint length, IntPtr returned);

        public static void Terminate(string name) {
            const uint queryAndTerminate = 0x000C;
            using (var handle = OpenJobObject(queryAndTerminate, false, name)) {
                if (handle.IsInvalid) {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 2) return;
                    throw new Win32Exception(error);
                }
                if (!TerminateJobObject(handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
                var elapsed = Stopwatch.StartNew();
                while (elapsed.ElapsedMilliseconds < 5000) {
                    Accounting info;
                    if (!QueryInformationJobObject(handle, 1, out info, (uint)Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (info.ActiveProcesses == 0) return;
                    Thread.Sleep(25);
                }
                throw new TimeoutException("The Claude job still contains active processes.");
            }
        }
    }
}
'@ -ErrorAction Stop | Out-Null
    }
    [Meenthropic.JobShutdown]::Terminate($Name)
}

function Get-ClaudeDesktopProcesses($Package) {
    if (-not $Package) { return }
    $names = @($Package.Executables | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) } | Sort-Object -Unique)
    foreach ($process in @(Get-Process -Name $names -ErrorAction SilentlyContinue)) {
        try {
            if ($process.Path -and $Package.Executables -contains $process.Path) { $process }
        } catch { continue }
    }
}

function Get-ClaudeBundledCodePaths($Package, [string]$LocalPath = $env:LOCALAPPDATA, [string]$RoamingPath = $env:APPDATA) {
    if (-not $Package -or $Package.Family -ne 'Claude_pzs8sxrjxfjjc') { return }
    $roots = @(
        (Join-Path $LocalPath ('Claude-Data\' + $Package.Family.ToLowerInvariant() + '\claude-code')),
        (Join-Path $LocalPath ('Packages\' + $Package.Family + '\LocalCache\Roaming\Claude\claude-code')),
        (Join-Path $RoamingPath 'Claude\claude-code')
    )
    foreach ($root in $roots) {
        $store = Get-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue
        if (-not $store -or -not $store.PSIsContainer -or ($store.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        foreach ($version in (Get-ChildItem -LiteralPath $root -Directory -Force)) {
            if ($version.Name -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
                ($version.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            $locations = @($version) + @(Get-ChildItem -LiteralPath $version.FullName -Directory -Force | Where-Object {
                $_.Name -match '^[a-f0-9]{8,128}$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
            })
            foreach ($directory in $locations) {
                $exe = Get-Item -LiteralPath (Join-Path $directory.FullName 'claude.exe') -Force -ErrorAction SilentlyContinue
                if ($exe -and -not $exe.PSIsContainer -and -not ($exe.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $exe.FullName }
            }
        }
    }
}

function Get-ClaudeProcessTree([Diagnostics.Process[]]$Roots) {
    if (-not $Roots) { return }
    $children = Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate -OperationTimeoutSec 4 |
        Group-Object ParentProcessId -AsHashTable -AsString
    $pending = [Collections.Generic.Queue[Diagnostics.Process]]::new()
    $seen = [Collections.Generic.HashSet[int]]::new()
    foreach ($root in $Roots) { $pending.Enqueue($root) }
    while ($pending.Count -gt 0) {
        $parent = $pending.Dequeue()
        if (-not $seen.Add($parent.Id)) { continue }
        $parent
        try { $born = $parent.StartTime.ToUniversalTime() }
        catch { if ($parent.HasExited) { continue }; throw }
        $records = $children[[string]$parent.Id]
        if (-not $records) { continue }
        foreach ($record in $records) {
            if (-not $record.CreationDate -or $record.CreationDate.ToUniversalTime() -lt $born.AddMilliseconds(-1)) { continue }
            $child = Get-Process -Id $record.ProcessId -ErrorAction SilentlyContinue
            if (-not $child) { continue }
            try {
                [void]$child.Handle
                if (-not $child.HasExited -and [Math]::Abs(($child.StartTime.ToUniversalTime() - $record.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 1) {
                    $pending.Enqueue($child)
                } else { $child.Dispose() }
            } catch { $child.Dispose() }
        }
    }
}

function Get-ClaudeSessionRoots($Package, [int]$SessionId) {
    foreach ($record in @(Get-CimInstance Win32_Process -Filter "SessionId = $SessionId" -Property ProcessId, ExecutablePath -OperationTimeoutSec 4)) {
        if (-not $record.ExecutablePath -or -not $record.ExecutablePath.StartsWith($Package.Directory, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $process = Get-Process -Id $record.ProcessId -ErrorAction SilentlyContinue
        if (-not $process) { continue }
        try {
            [void]$process.Handle
            if (-not $process.HasExited -and $process.Path -and $process.Path.StartsWith($Package.Directory, [StringComparison]::OrdinalIgnoreCase)) {
                $process
            } else { $process.Dispose() }
        } catch { $process.Dispose() }
    }
}

function Get-OwnedCoworkService($Package) {
    if (-not $Package) { return }
    $serviceName = 'CoworkVMService'
    $registered = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $serviceName) -Name ImagePath -ErrorAction SilentlyContinue
    if (-not $registered) { return }
    $image = [Environment]::ExpandEnvironmentVariables([string]$registered.ImagePath)
    if ($image -match '^\s*"([^"]+)"(?:\s|$)' -or $image -match '^\s*(.+?\.exe)(?:\s|$)') { $path = $Matches[1] }
    else { return }
    if ($path -ne (Join-Path $Package.Directory 'app\resources\cowork-svc.exe')) { return }
    Get-Service -Name $serviceName -ErrorAction SilentlyContinue
}

function Get-ClaudeDesktopState($Package) {
    $processes = @(Get-ClaudeDesktopProcesses $Package)
    $desktop = @($processes | Where-Object ProcessName -eq 'Claude')
    $cowork = Get-OwnedCoworkService $Package
    $background = $null -ne $cowork -and $cowork.Status -ne 'Stopped'
    $seen = $desktop.Count -gt 0 -or (Test-ClaudeRunning)
    $label = if (@($desktop | Where-Object MainWindowHandle -ne ([IntPtr]::Zero)).Count -gt 0) { 'Окно открыто' }
        elseif ($desktop.Count -gt 0) { 'Работает в фоне' }
        elseif ($seen) { 'Процесс обнаружен, путь не подтверждён' }
        elseif ($background) { 'Окно закрыто · служба Cowork работает' }
        elseif ($processes.Count -gt 0) { 'Работают компоненты Claude' }
        else { 'Закрыт' }
    [pscustomobject]@{
        Label = $label; DesktopRunning = $seen; CoworkRunning = $background
        CanStop = $processes.Count -gt 0 -or $background
    }
}

function Stop-ClaudeProcesses([Diagnostics.Process[]]$Processes) {
    try {
        foreach ($process in $Processes) {
            try { if (-not $process.HasExited) { $process.Kill() } }
            catch { if (-not $process.HasExited) { throw } }
        }
        $until = [DateTime]::UtcNow.AddSeconds(5)
        foreach ($process in $Processes) {
            $remaining = [Math]::Max(0, [int]($until - [DateTime]::UtcNow).TotalMilliseconds)
            if (-not $process.WaitForExit($remaining)) { throw 'Процесс Claude не завершился вовремя.' }
        }
    } finally {
        foreach ($process in $Processes) { $process.Dispose() }
    }
}

function Stop-OwnedCoworkService($Package) {
    $cowork = Get-OwnedCoworkService $Package
    if (-not $cowork -or $cowork.Status -eq 'Stopped') { return }
    $children = @()
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name = 'CoworkVMService'" -Property ProcessId -OperationTimeoutSec 4
        if ($service -and $service.ProcessId -gt 0) {
            $root = Get-Process -Id $service.ProcessId -ErrorAction SilentlyContinue
            if ($root) {
                try {
                    [void]$root.Handle
                    if (-not $root.HasExited -and $root.Path -eq (Join-Path $Package.Directory 'app\resources\cowork-svc.exe')) {
                        $children = @(Get-ClaudeProcessTree @($root) | Where-Object Id -ne $root.Id)
                    }
                } finally { $root.Dispose() }
            }
        }
    } finally {
        try {
            $cowork.Refresh()
            if ($cowork.Status -ne 'Stopped' -and $cowork.Status -ne 'StopPending') { $cowork.Stop() }
            $cowork.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(10))
        } finally { Stop-ClaudeProcesses $children }
    }
}

function Stop-MeenthropicClaude($Package, [switch]$IncludeCowork, [int]$SessionId = (Get-Process -Id $PID).SessionId) {
    if (-not $Package) { throw 'Не удалось подтвердить официальный пакет Claude Desktop.' }
    $roots = @()
    try {
        $roots = @(Get-ClaudeSessionRoots $Package $SessionId)
        Stop-ClaudeProcesses @(Get-ClaudeProcessTree $roots)
    } finally {
        foreach ($root in $roots) { $root.Dispose() }
        if ($IncludeCowork) { Stop-OwnedCoworkService $Package }
    }
    Get-ClaudeDesktopState $Package
}

function Quote-MeenthropicArgument([string]$Value) {
    '"' + (($Value -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
}

function Start-BackgroundPowerShell([string[]]$Options, [switch]$CaptureOutput) {
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.Arguments = $Options -join ' '
    if ($CaptureOutput) {
        $info.RedirectStandardOutput = $true
        $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    }
    [Diagnostics.Process]::Start($info)
}
