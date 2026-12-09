using System;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

[assembly: AssemblyTitle("meenthropic")]
[assembly: AssemblyProduct("meenthropic")]
[assembly: AssemblyVersion("0.1.0.0")]
[assembly: AssemblyInformationalVersion("v0.1.0-beta.1")]

internal static class Program
{
    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr window, string text, string caption, uint flags);

    [STAThread]
    private static int Main(string[] args)
    {
        bool helper = args.Length > 0;
        try
        {
            if (helper) return RunHelper(args);

            string name = @"Local\meenthropic-" + WindowsIdentity.GetCurrent().User.Value;
            using (var activation = new EventWaitHandle(false, EventResetMode.AutoReset, name + "-activate"))
            using (var instance = new Mutex(false, name + "-instance"))
            {
                bool acquired;
                try { acquired = instance.WaitOne(0); }
                catch (AbandonedMutexException) { acquired = true; }
                if (!acquired)
                {
                    AllowSetForegroundWindow(-1);
                    activation.Set();
                    return 0;
                }

                try { RunWindow(activation); }
                finally { instance.ReleaseMutex(); }
            }
            return 0;
        }
        catch (Exception error)
        {
            WriteError(error);
            if (!helper)
                MessageBox(IntPtr.Zero, "Не удалось запустить meenthropic.\n\n" + error.Message +
                    "\n\nЖурнал: %LOCALAPPDATA%\\meenthropic\\logs\\launcher.log", "meenthropic", 0x10);
            return 1;
        }
    }

    private static void RunWindow(EventWaitHandle activation)
    {
        var state = InitialSessionState.CreateDefault2();
        state.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.RemoteSigned;
        using (var runspace = RunspaceFactory.CreateRunspace(state))
        using (var shell = PowerShell.Create())
        {
            runspace.ApartmentState = ApartmentState.STA;
            runspace.ThreadOptions = PSThreadOptions.UseCurrentThread;
            runspace.Open();
            shell.Runspace = runspace;
            shell.AddCommand(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "NativeApp.ps1"))
                .AddParameter("ActivationEvent", activation);
            shell.Invoke();
            if (shell.Streams.Error.Count > 0) throw new InvalidOperationException(shell.Streams.Error[0].ToString());
        }
    }

    private static int RunHelper(string[] args)
    {
        if (args[0] != "--guard" && args[0] != "--stop-claude") return 2;
        string script = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
            args[0] == "--guard" ? "Guard.ps1" : "StopClaude.ps1");
        string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var arguments = new StringBuilder("-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File ");
        arguments.Append(Quote(script));
        for (int i = 1; i < args.Length; i++) arguments.Append(' ').Append(Quote(args[i]));

        using (Process child = Process.Start(new ProcessStartInfo(powershell, arguments.ToString()) {
            UseShellExecute = false, CreateNoWindow = true
        }))
        {
            child.WaitForExit();
            return child.ExitCode;
        }
    }

    private static string Quote(string value)
    {
        var result = new StringBuilder("\"");
        int slashes = 0;
        foreach (char character in value)
        {
            if (character == '\\') { slashes++; continue; }
            result.Append('\\', character == '"' ? 2 * slashes + 1 : slashes).Append(character);
            slashes = 0;
        }
        return result.Append('\\', 2 * slashes).Append('"').ToString();
    }

    private static void WriteError(Exception error)
    {
        try
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "meenthropic", "logs");
            Directory.CreateDirectory(directory);
            File.AppendAllText(Path.Combine(directory, "launcher.log"), DateTimeOffset.UtcNow.ToString("o") +
                " " + error.GetType().Name + ": " + error.Message + Environment.NewLine);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
