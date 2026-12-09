using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Meenthropic {
    public static class InstalledGuard {
        private const string Administrators = "S-1-5-32-544";
        private const string SystemAccount = "S-1-5-18";
        private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        public static string Path {
            get {
                string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (String.IsNullOrEmpty(programFiles)) throw new InvalidOperationException("Program Files is unavailable.");
                return System.IO.Path.Combine(programFiles, @"meenthropic\meenthropic-guard.exe");
            }
        }

        public static bool IsAdministrator() {
            using (var identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static bool Trusted(SecurityIdentifier sid) {
            return sid.Value == Administrators || sid.Value == SystemAccount || sid.Value == TrustedInstaller;
        }

        private static void CheckPermissions(FileSystemSecurity security) {
            if (!Trusted((SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException("The guard installation has an untrusted owner.");

            const FileSystemRights modify = FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership;
            const int genericWriteOrAll = 0x50000000;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    ((int)rule.FileSystemRights & ((int)modify | genericWriteOrAll)) != 0 &&
                    !Trusted((SecurityIdentifier)rule.IdentityReference))
                    throw new UnauthorizedAccessException("The guard installation is writable by other users.");
            }
        }

        public static string Verify() {
            string path = Path;
            string directory = System.IO.Path.GetDirectoryName(path);
            if (!File.Exists(path)) throw new FileNotFoundException(
                "Установите проверенный административный компонент meenthropic по инструкции START.md.", path);
            foreach (string entry in new[] { path, directory, System.IO.Path.GetDirectoryName(directory) }) {
                if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                    throw new UnauthorizedAccessException("The guard installation contains a reparse point.");
            }
            const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
            CheckPermissions(Directory.GetAccessControl(System.IO.Path.GetDirectoryName(directory), sections));
            CheckPermissions(Directory.GetAccessControl(directory, sections));
            CheckPermissions(File.GetAccessControl(path, sections));
            return path;
        }
    }
}
