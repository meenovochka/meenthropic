using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Meenthropic;

[assembly: AssemblyTitle("Установка meenthropic")]
[assembly: AssemblyProduct("meenthropic")]

internal static class Setup {
    private const string InstallationList = ".installed-files";
    private const string InstanceMarker = "instance.id";
    private static readonly SecurityIdentifier Admin = new SecurityIdentifier(InstalledGuard.Administrators);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr window, string text, string caption, uint flags);

    [STAThread]
    private static int Main() {
        string protection = null;
        try {
            if (!InstalledGuard.IsAdministrator()) throw new UnauthorizedAccessException("Подтвердите установку через UAC.");
            Environment.CurrentDirectory = Environment.SystemDirectory;
            using (var setup = new Mutex(false, @"Global\meenthropic-setup")) {
                bool acquired;
                try { acquired = setup.WaitOne(0); }
                catch (AbandonedMutexException) { acquired = true; }
                if (!acquired) throw new InvalidOperationException("Установка meenthropic уже выполняется.");
                try { protection = Install(); }
                finally { setup.ReleaseMutex(); }
            }
            if (protection == null) {
                MessageBox(IntPtr.Zero, "Установка завершена. Откройте meenthropic из меню «Пуск».", "meenthropic", 0x40);
                return 0;
            }
            MessageBox(IntPtr.Zero, "Установка завершена, но постоянная защита не применена.\n\n" + protection +
                "\n\nЧтобы повторить установку, запустите этот Setup.exe ещё раз.", "meenthropic", 0x10);
            return 2;
        } catch (Exception error) {
            MessageBox(IntPtr.Zero, "Не удалось установить meenthropic.\n\n" + error.Message, "meenthropic", 0x10);
            return 1;
        }
    }

    private static string Install() {
        string install = InstalledGuard.InstallDirectory;
        string previous = install + ".setup-previous";
        string stage = install + ".setup-" + Guid.NewGuid().ToString("N");
        string programs = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        if (String.IsNullOrEmpty(programs)) throw new InvalidOperationException("Папка меню «Пуск» недоступна.");
        InstalledGuard.VerifyDirectory(Path.GetDirectoryName(install));
        InstalledGuard.VerifyDirectory(Path.GetDirectoryName(programs));
        InstalledGuard.VerifyDirectory(programs, allowDelete: true);
        AssertIdle();

        if (Directory.Exists(previous)) {
            VerifyPreviousInstallation(previous);
            if (!Directory.Exists(install)) Directory.Move(previous, install);
            else {
                VerifyPreviousInstallation(install);
                Directory.Delete(previous, true);
            }
        }
        if (Directory.Exists(install)) VerifyPreviousInstallation(install);
        Directory.CreateDirectory(stage, DirectoryAcl());
        try {
            using (var payload = typeof(Setup).Assembly.GetManifestResourceStream("meenthropic-payload"))
                ExtractPayload(payload, stage);
            AssertIdle();

            if (Directory.Exists(install)) Directory.Move(install, previous);
            bool activated = false;
            try {
                Directory.Move(stage, install);
                activated = true;
                InstalledGuard.Verify();
                File.WriteAllText(Path.Combine(install, InstanceMarker), Guid.NewGuid().ToString("N"));
                WriteShortcut(install, programs);
            } catch {
                if (activated) Directory.Move(install, stage);
                if (Directory.Exists(previous)) Directory.Move(previous, install);
                throw;
            }
            TryDeleteDirectory(previous);
        } finally { TryDeleteDirectory(stage); }
        string protection = null;
        try {
            RunGuard("--release");
            RunGuard("--protect");
        } catch (Exception error) { protection = error.GetBaseException().Message; }
        try { WriteUninstallEntry(install); }
        catch (Exception error) {
            protection = (protection ?? String.Empty) + (protection == null ? String.Empty : "\n") +
                "Не удалось создать запись удаления: " + error.GetBaseException().Message;
        }
        return protection;
    }

    private static void RunGuard(string arguments) {
        var info = new ProcessStartInfo(InstalledGuard.Path, arguments) {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory
        };
        using (var process = Process.Start(info)) {
            if (!process.WaitForExit(120000)) {
                try { process.Kill(); } catch { }
                throw new TimeoutException("Административный компонент не ответил за две минуты.");
            }
            if (process.ExitCode != 0) throw new InvalidOperationException("Административный компонент вернул код " + process.ExitCode + ".");
        }
    }

    private static void WriteUninstallEntry(string install) {
        string guard = Path.Combine(install, "meenthropic-guard.exe");
        string launcher = Path.Combine(install, "meenthropic.exe");
        string version = String.Empty;
        try { version = System.Diagnostics.FileVersionInfo.GetVersionInfo(launcher).ProductVersion ?? String.Empty; }
        catch { }
        string command = "\"" + guard + "\" --uninstall";
        using (var key = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\meenthropic",
            Microsoft.Win32.RegistryKeyPermissionCheck.ReadWriteSubTree)) {
            key.SetValue("DisplayName", "meenthropic");
            key.SetValue("DisplayVersion", version);
            key.SetValue("DisplayIcon", launcher + ",0");
            key.SetValue("Publisher", "meenthropic");
            key.SetValue("UninstallString", command);
            key.SetValue("QuietUninstallString", command);
        }
    }

    private static void AssertIdle() {
        foreach (string name in new[] { "meenthropic", "meenthropic-guard", "meenthropic-network" }) {
            Process[] processes = Process.GetProcessesByName(name);
            try {
                if (processes.Any(process => !process.HasExited))
                    throw new InvalidOperationException("Выберите «Выход» в трее meenthropic и повторите установку.");
            } finally { foreach (Process process in processes) process.Dispose(); }
        }

    }

    private static void ConfigureAcl(FileSystemSecurity acl, InheritanceFlags inheritance) {
        acl.SetOwner(Admin);
        acl.SetAccessRuleProtection(true, false);
        foreach (string sid in new[] { InstalledGuard.Administrators, InstalledGuard.SystemAccount, "S-1-5-32-545" }) {
            var rights = sid == "S-1-5-32-545" ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl;
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), rights, inheritance,
                PropagationFlags.None, AccessControlType.Allow));
        }
    }

    private static DirectorySecurity DirectoryAcl() {
        var acl = new DirectorySecurity();
        ConfigureAcl(acl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        return acl;
    }

    private static FileStream CreateProtectedFile(string path) {
        var acl = new FileSecurity();
        ConfigureAcl(acl, InheritanceFlags.None);
        return new FileStream(path, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 81920, FileOptions.None, acl);
    }

    private static string RelativePath(string name) {
        string[] parts = name.Split('/');
        if (parts.Any(part => String.IsNullOrEmpty(part) || part.EndsWith(".", StringComparison.Ordinal) ||
            part.EndsWith(" ", StringComparison.Ordinal) || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
            throw new InvalidDataException("Недопустимый путь в составе установки.");
        return String.Join("/", parts);
    }

    private static void EnsureDirectory(string directory) {
        if (Directory.Exists(directory)) return;
        EnsureDirectory(Path.GetDirectoryName(directory));
        Directory.CreateDirectory(directory, DirectoryAcl());
    }

    private static void ExtractPayload(Stream payload, string stage) {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var zip = new ZipArchive(payload, ZipArchiveMode.Read)) {
            foreach (ZipArchiveEntry entry in zip.Entries) {
                string relative = RelativePath(entry.FullName);
                if (!files.Add(relative) || String.Equals(relative, InstallationList, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Одинаковые пути в составе установки.");
                string path = Path.Combine(stage, relative.Replace('/', Path.DirectorySeparatorChar));
                EnsureDirectory(Path.GetDirectoryName(path));
                using (var output = CreateProtectedFile(path))
                using (var input = entry.Open()) input.CopyTo(output);
            }
        }
        if (!new[] { "meenthropic.exe", "meenthropic-guard.exe", "bin/meenthropic-network.exe",
            "NativeApp.ps1", "NativeWindow.xaml" }.All(files.Contains))
            throw new InvalidDataException("В установщике отсутствуют обязательные файлы.");
        using (var output = new StreamWriter(CreateProtectedFile(Path.Combine(stage, InstallationList)), new UTF8Encoding(false)))
            foreach (string file in files) output.WriteLine(file);
    }

    private static void VerifyPreviousInstallation(string directory) {
        InstalledGuard.VerifyDirectory(directory);
        string list = Path.Combine(directory, InstallationList);
        var owned = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "meenthropic-guard.exe", InstanceMarker };
        if (File.Exists(list)) {
            InstalledGuard.VerifyFile(list);
            owned.Add(InstallationList);
            foreach (string entry in File.ReadLines(list)) owned.Add(RelativePath(entry));
        }
        VerifyTree(directory, "", owned);
    }

    private static void VerifyTree(string directory, string relative, HashSet<string> owned) {
        foreach (string file in Directory.EnumerateFiles(directory)) {
            if (!owned.Contains(relative + Path.GetFileName(file)))
                throw new IOException("В папке установки найден посторонний файл. " + file);
            InstalledGuard.VerifyFile(file);
        }
        foreach (string child in Directory.EnumerateDirectories(directory)) {
            string prefix = relative + Path.GetFileName(child) + "/";
            if (!owned.Any(path => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                throw new IOException("В папке установки найдена посторонняя папка. " + child);
            InstalledGuard.VerifyDirectory(child);
            VerifyTree(child, prefix, owned);
        }
    }

    private static void TryDeleteDirectory(string directory) {
        try { if (Directory.Exists(directory)) Directory.Delete(directory, true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLink {
        void GetPath(IntPtr path, int length, IntPtr findData, uint flags);
        void GetIDList(out IntPtr idList);
        void SetIDList(IntPtr idList);
        void GetDescription(IntPtr description, int length);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string description);
        void GetWorkingDirectory(IntPtr directory, int length);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string directory);
        void GetArguments(IntPtr arguments, int length);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotkey(out short hotkey);
        void SetHotkey(short hotkey);
        void GetShowCmd(out int showCommand);
        void SetShowCmd(int showCommand);
        void GetIconLocation(IntPtr file, int length, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string file, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string path);
    }

    private static void SaveShortcut(string file, string target) {
        object shortcut = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("00021401-0000-0000-C000-000000000046")));
        try {
            var link = (IShellLink)shortcut;
            link.SetPath(target);
            link.SetWorkingDirectory(Path.GetDirectoryName(target));
            link.SetDescription("meenthropic");
            ((IPersistFile)shortcut).Save(file, false);
        } finally { Marshal.ReleaseComObject(shortcut); }
    }

    private static void WriteShortcut(string install, string programs) {
        string destination = Path.Combine(programs, "meenthropic.lnk");
        string temporary = Path.Combine(programs, ".meenthropic-" + Guid.NewGuid().ToString("N") + ".lnk");
        try {
            SaveShortcut(temporary, Path.Combine(install, "meenthropic.exe"));
            var acl = File.GetAccessControl(temporary, AccessControlSections.Owner);
            acl.SetOwner(Admin);
            File.SetAccessControl(temporary, acl);
            InstalledGuard.VerifyFile(temporary, allowDelete: true);
            // A common Start Menu folder may let an account delete shortcuts. It must not be writable.
            if (File.Exists(destination)) {
                InstalledGuard.VerifyFile(destination, allowDelete: true);
                File.Replace(temporary, destination, null);
            } else File.Move(temporary, destination);
        } finally { File.Delete(temporary); }
    }
}
