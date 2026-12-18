using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Meenthropic {
    public static class GuardHost {
        private static readonly string[] ScriptNames = {
            "Windows.ps1", "NetworkPolicy.ps1", "NetworkRecovery.ps1", "Guard.ps1", "WatchClaude.ps1", "StopClaude.ps1"
        };
        private static readonly Regex WatchName = new Regex(@"\ALocal\\meenthropic-claude-[a-f0-9]{32}\z", RegexOptions.CultureInvariant);
        private static readonly Regex PipeName = new Regex(@"\Ameenthropic-guard-[a-f0-9]{32}\z", RegexOptions.CultureInvariant);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);

        public static string ReadScript(string name) {
            if (!ScriptNames.Contains(name, StringComparer.Ordinal)) throw new ArgumentException("Unknown guard script.");
            return ReadResource(name);
        }

        private static string ReadResource(string name) {
            using (var stream = typeof(GuardHost).Assembly.GetManifestResourceStream(name))
            using (var reader = new StreamReader(stream, Encoding.UTF8)) return reader.ReadToEnd();
        }

        private static SecurityIdentifier ProcessUser(Process process) {
            SafeFileHandle token;
            if (!OpenProcessToken(process.Handle, 0x0008, out token))
                throw new UnauthorizedAccessException("Cannot verify the session owner.");
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                return identity.User;
        }

        public static string HashExecutable(string path) {
            if (new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed)
                throw new UnauthorizedAccessException("The launcher and engine must run from a local drive.");
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha256 = SHA256.Create()) {
                if (stream.Length > 128 * 1024 * 1024) throw new IOException("Unexpected executable size.");
                return BitConverter.ToString(sha256.ComputeHash(stream)).Replace("-", "");
            }
        }

        public static string VerifySession(Process launcher, Process engine) {
            using (var current = WindowsIdentity.GetCurrent())
            using (var helper = Process.GetCurrentProcess()) {
                if (launcher.SessionId != helper.SessionId || engine.SessionId != helper.SessionId ||
                    !current.User.Equals(ProcessUser(launcher)) || !current.User.Equals(ProcessUser(engine)))
                    throw new UnauthorizedAccessException("Подтвердите UAC под той же учётной записью, где запущен meenthropic.");
            }
            string launcherPath = launcher.MainModule.FileName;
            string enginePath = engine.MainModule.FileName;
            string expectedPath = Path.Combine(Path.GetDirectoryName(launcherPath), @"bin\meenthropic-network.exe");
            string[] hashes = ReadResource("build-identity").Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            if (!String.Equals(Path.GetFileName(launcherPath), "meenthropic.exe", StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(enginePath, expectedPath, StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(HashExecutable(launcherPath), hashes[0], StringComparison.Ordinal) ||
                !String.Equals(HashExecutable(enginePath), hashes[1], StringComparison.Ordinal))
                throw new UnauthorizedAccessException("Лаунчер и ядро должны соответствовать установленному компоненту защиты.");
            return enginePath;
        }

        private static int PositiveInt(string value) {
            int parsed;
            if (!Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed <= 0)
                throw new ArgumentException("Invalid process identifier.");
            return parsed;
        }

        private static long PositiveTicks(string value) {
            long parsed;
            if (!Int64.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed <= 0)
                throw new ArgumentException("Invalid start time.");
            return parsed;
        }

        private static void ReadSession(string[] args, int offset, Hashtable options, string eventParameter) {
            options["LauncherPid"] = PositiveInt(args[offset]);
            options["LauncherStart"] = PositiveTicks(args[offset + 1]);
            options["EnginePid"] = PositiveInt(args[offset + 2]);
            options["EngineStart"] = PositiveTicks(args[offset + 3]);
            if (!WatchName.IsMatch(args[offset + 4])) throw new ArgumentException("Invalid watch event.");
            options[eventParameter] = args[offset + 4];
        }

        private static void ReadRecover(string[] args, int offset,Hashtable options) {
            ReadSession(args, offset, options, "ClaudeWatchEvent");
            string path = args[offset + 5];
            if (path.Length == 0 || path.Length > 512 || path.IndexOf('"') >= 0 || path.Any(char.IsControl) ||
                !Path.IsPathRooted(path))
                throw new ArgumentException("Invalid engine path.");
            options["EnginePath"] = path;
        }

        private static string Invoke(string script, Hashtable options) {
            string modules = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules");
            using (var runspace = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2()))
            using (var shell = PowerShell.Create()) {
                runspace.Open();
                Environment.SetEnvironmentVariable("PSModulePath", modules);
                shell.Runspace = runspace;
                shell.AddScript(ReadScript(script)).AddParameters(options);
                var result = shell.Invoke();
                if (shell.Streams.Error.Count != 0) throw new InvalidOperationException(shell.Streams.Error[0].ToString());
                if (script == "WatchClaude.ps1") return "";
                if (result.Count != 1 || !(result[0].BaseObject is string))
                    throw new InvalidOperationException("The guard returned an invalid response.");
                return (string)result[0].BaseObject;
            }
        }

        [STAThread]
        private static int Main(string[] args) {
            if (args.Length != 0 && args[0] == "--reply") return RunReply(args);
            if (args.Length != 0 && args[0] == "--worker") return RunWorker(args);
            try {
                ConfigureHost();
                var options = new Hashtable();
                if (args.Length == 7 && args[0] == "--recover") {
                    ReadRecover(args, 1, options);
                    options["Action"] = "Recover";
                    options["Worker"] = new SwitchParameter(true);
                    string result = Invoke("Guard.ps1", options);
                    return result.Contains("\"Verified\":true") ? 0 : 1;
                }
                if (args.Length == 6 && args[0] == "--watch") {
                    ReadSession(args, 1, options, "WatchEvent");
                    Invoke("WatchClaude.ps1", options);
                    return 0;
                }
                if (args.Length == 1 && args[0] == "--release") {
                    options["Action"] = "Release";
                    string result = Invoke("Guard.ps1", options);
                    return result.Contains("\"Verified\":true") ? 0 : 1;
                }
                if (args.Length == 1 && args[0] == "--protect") {
                    options["Action"] = "Protect";
                    options["Worker"] = new SwitchParameter(true);
                    string result = Invoke("Guard.ps1", options);
                    return result.Contains("\"Verified\":true") ? 0 : 1;
                }
                if (args.Length == 1 && args[0] == "--uninstall") return RunUninstall();
                return 2;
            }
            catch { return 1; }
        }

        private static int RunUninstall() {
            bool ok = false;
            string message;
            try {
                ConfigureHost();
                var options = new Hashtable();
                options["Action"] = "Uninstall";
                options["Worker"] = new SwitchParameter(true);
                string result = Invoke("Guard.ps1", options);
                var data = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(result);
                ok = data != null && data.ContainsKey("Verified") && Convert.ToBoolean(data["Verified"]);
                string error = data != null && data.ContainsKey("Error") ? Convert.ToString(data["Error"]) : "";
                message = ok
                    ? "meenthropic удалён: правила блокировки, задача восстановления, ярлык и установленные компоненты удалены, обычный DNS восстановлен. Профили и данные Claude сохранены."
                    : (error.Length != 0 ? "Удаление не завершено: " + error : "Удаление не завершено. Повторите удаление из «Параметры Windows».");
            } catch (Exception error) {
                message = "Удаление не завершено: " + error.GetBaseException().Message;
            }
            System.Windows.Forms.MessageBox.Show(message, "meenthropic");
            return ok ? 0 : 1;
        }

        private static void ConfigureHost() {
            if (!InstalledGuard.IsAdministrator())
                throw new UnauthorizedAccessException("Подтвердите запрос UAC для meenthropic.");
            string path = InstalledGuard.Verify();
            if (!String.Equals(path, Assembly.GetExecutingAssembly().Location, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Запустите meenthropic из меню «Пуск».");
            // Use the OS modules only. UAC and same-token children can inherit a user's PSModulePath.
            Environment.SetEnvironmentVariable("PSModulePath", Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules"));
            Environment.CurrentDirectory = Environment.SystemDirectory;
        }

        private static string Failure(string message) {
            if (message.Length > 384) message = message.Substring(0, 384) + "…";
            return new JavaScriptSerializer().Serialize(new {
                Armed = false, HasRules = true, Version = "", Verified = false, Stopped = false, Error = message
            });
        }

        private static int RunReply(string[] args) {
            if (args.Length < 4 || !PipeName.IsMatch(args[1])) return 2;
            int requester;
            try { requester = PositiveInt(args[2]); }
            catch (ArgumentException) { return 2; }
            try {
                using (var channel = GuardReply.Connect(args[1], requester)) {
                    string result;
                    try {
                        ConfigureHost();
                        var options = new Hashtable();
                        if (args.Length == 4 && args[3] == "StopClaude") {
                            result = Invoke("StopClaude.ps1", options);
                        } else {
                            ReadGuard(args, 3, options);
                            if (options.ContainsKey("LauncherPid") && (int)options["LauncherPid"] != requester)
                                throw new UnauthorizedAccessException("Запрос защиты получен от другого процесса.");
                            result = Invoke("Guard.ps1", options);
                        }
                        if (Encoding.UTF8.GetByteCount(result) > GuardReply.MaxReplyBytes)
                            result = Failure("Ответ административного компонента превышает допустимый размер.");
                    } catch (Exception error) {
                        result = Failure(error.GetBaseException().Message);
                    }
                    GuardReply.Write(channel, result);
                }
                return 0;
            } catch (UnauthorizedAccessException) { return 3; }
              catch (TimeoutException) { return 4; }
              catch { return 5; }
        }

        private static int RunWorker(string[] args) {
            if (args.Length < 2) return 2;
            string result;
            try {
                ConfigureHost();
                var options = new Hashtable();
                ReadGuard(args, 1, options);
                options["Worker"] = new SwitchParameter(true);
                result = Invoke("Guard.ps1", options);
            } catch (Exception error) {
                result = Failure(error.GetBaseException().Message);
            }
            try {
                var data = Encoding.UTF8.GetBytes(result);
                using (var output = Console.OpenStandardOutput()) output.Write(data, 0, data.Length);
                return 0;
            } catch (IOException) { return 1; }
        }

        private static void ReadGuard(string[] args, int offset, Hashtable options) {
            string action = args[offset];
            options["Action"] = action;
            int remaining = args.Length - offset - 1;
            if (action == "Arm" && remaining == 5) {
                ReadSession(args, offset + 1, options, "ClaudeWatchEvent");
                return;
            }
            if (action == "UpdatePolicy" && remaining == 1) {
                string value = args[offset + 1];
                if (value != "Disable" && value != "Enable") throw new ArgumentException("Unknown guard operation.");
                options["ClaudeUpdates"] = value;
                return;
            }
            if (action == "Release" && remaining <= 1) {
                if (remaining == 0) return;
                string value = args[offset + 1];
                if (value == "Recovery" && args[0] == "--worker") {
                    options["Recovery"] = new SwitchParameter(true);
                    return;
                }
                if (WatchName.IsMatch(value)) {
                    options["ClaudeWatchEvent"] = value;
                    return;
                }
            }
            throw new ArgumentException("Unknown guard operation.");
        }
    }
}
