using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Meenthropic {
    public sealed class GuardReply : IDisposable {
        private const int MaxReplyBytes = 3072;
        private readonly NamedPipeServerStream pipe;
        private readonly IAsyncResult connection;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint id);

        public string Name { get; private set; }

        public GuardReply() {
            Name = "meenthropic-guard-" + Guid.NewGuid().ToString("N");
            var permissions = new PipeSecurity();
            permissions.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            using (var identity = WindowsIdentity.GetCurrent())
                permissions.AddAccessRule(new PipeAccessRule(identity.User, PipeAccessRights.FullControl, AccessControlType.Allow));
            permissions.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.Write, AccessControlType.Allow));
            pipe = new NamedPipeServerStream(Name, PipeDirection.In, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 4096, 0, permissions);
            try { connection = pipe.BeginWaitForConnection(null, null); }
            catch { pipe.Dispose(); throw; }
        }

        // The caller retains the UAC process handle and calls this only after it exits.
        public string Read(int expectedPid) {
            if (!connection.AsyncWaitHandle.WaitOne(250)) throw new IOException("Windows не вернула подтверждение операции.");
            pipe.EndWaitForConnection(connection);
            uint id;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out id) || id != (uint)expectedPid)
                throw new UnauthorizedAccessException("Ответ получен от другого процесса.");

            byte[] data = new byte[MaxReplyBytes + 1];
            int offset = 0;
            while (offset < data.Length) {
                var read = pipe.ReadAsync(data, offset, data.Length - offset);
                if (!read.Wait(250)) throw new IOException("Windows не завершила ответ.");
                if (read.Result == 0) break;
                offset += read.Result;
            }
            if (offset == 0 || offset > MaxReplyBytes) throw new IOException("Некорректный ответ Windows.");
            return new UTF8Encoding(false, true).GetString(data, 0, offset);
        }

        public static void Send(string name, int expectedServerPid, string value) {
            byte[] data = Encoding.UTF8.GetBytes(value);
            if (data.Length > MaxReplyBytes) throw new IOException("The guard reply is too large.");
            using (var client = new NamedPipeClientStream(".", name, PipeDirection.Out, PipeOptions.None,
                TokenImpersonationLevel.Identification)) {
                client.Connect(3000);
                uint id;
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out id) || id != (uint)expectedServerPid)
                    throw new UnauthorizedAccessException("Wrong guard requester.");
                client.Write(data, 0, data.Length);
            }
        }

        public void Dispose() { pipe.Dispose(); }
    }
}
