using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Meenthropic {
    public static class InstalledGuard {
        internal const string Administrators = "S-1-5-32-544";
        internal const string SystemAccount = "S-1-5-18";
        private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        internal static string InstallDirectory {
            get {
                string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (String.IsNullOrEmpty(programFiles)) throw new InvalidOperationException("Program Files is unavailable.");
                return System.IO.Path.Combine(programFiles, "meenthropic");
            }
        }

        public static string Path { get { return System.IO.Path.Combine(InstallDirectory, "meenthropic-guard.exe"); } }

        public static bool IsAdministrator() {
            using (var identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static bool Trusted(SecurityIdentifier sid) {
            return sid.Value == Administrators || sid.Value == SystemAccount || sid.Value == TrustedInstaller;
        }

        private static void CheckPermissions(FileSystemSecurity security, bool allowDelete) {
            if (!Trusted((SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException("The guard installation has an untrusted owner.");

            var modify = FileSystemRights.Write | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (!allowDelete) modify |= FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
            const int genericWriteOrAll = 0x50000000;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    ((int)rule.FileSystemRights & ((int)modify | genericWriteOrAll)) != 0 &&
                    !Trusted((SecurityIdentifier)rule.IdentityReference))
                    throw new UnauthorizedAccessException("The guard installation is writable by other users.");
            }
        }

        private const AccessControlSections Sections = AccessControlSections.Owner | AccessControlSections.Access;

        private static void CheckLocation(string path) {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("Обнаружена точка перенаправления. " + path);
        }

        internal static void VerifyDirectory(string path, bool allowDelete = false) {
            CheckLocation(path);
            CheckPermissions(Directory.GetAccessControl(path, Sections), allowDelete);
        }

        internal static void VerifyFile(string path, bool allowDelete = false) {
            CheckLocation(path);
            CheckPermissions(File.GetAccessControl(path, Sections), allowDelete);
        }

        public static string Verify() {
            string path = Path;
            if (!File.Exists(path)) throw new FileNotFoundException("Установите meenthropic через Setup.exe");
            VerifyDirectory(System.IO.Path.GetDirectoryName(InstallDirectory));
            VerifyDirectory(InstallDirectory);
            VerifyFile(path);
            return path;
        }
    }
}
