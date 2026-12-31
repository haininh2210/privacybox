// by_claude
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// The private data: a virtual disk encrypted with BitLocker, whose folder "box" is the sandbox's home. It is attached
/// only while private apps are in use. The disk is tied to a handle of this process, so it also closes if the service dies.
/// The user's password exists nowhere on the computer; a wrong one simply does not open the disk.
/// </summary>
internal sealed class Vault : IDisposable
{
    public static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PrivacyBoxVault");
    public static readonly string DiskFile = Path.Combine(Folder, "vault.vhdx");
    private static readonly string SaltFile = Path.Combine(Folder, "salt.bin");
    private static readonly string Unfinished = Path.Combine(Folder, "unfinished"); // there while a new vault is being made
    private static readonly string Inside = Path.Combine(Folder, "open"); // junction to the disk's root
    public static readonly string KeysFolder = Path.Combine(Inside, "keys");
    private static readonly string AccountKey = Path.Combine(KeysFolder, "account.bin"), CheckFile = Path.Combine(KeysFolder, "check.bin");
    public static readonly string BoxFolder = Path.Combine(Inside, "box");
    private const string MaximumMegabytes = "262144"; // the file only grows as data is added
    private const uint WrongPassphrase = 0x80310027;

    private SafeFileHandle? _disk;
    private string _volume = "";
    private byte[] _newSalt = [];

    public static bool Exists => File.Exists(DiskFile) && !File.Exists(Unfinished);
    public bool IsOpen => _disk is not null;

    /// <summary>
    /// Makes an empty vault, open, and returns its recovery key. It counts only after Commit; until then the next try
    /// starts over. A finished vault is never replaced.
    /// </summary>
    public string Create(char[] password)
    {
        if (Exists) throw new InvalidOperationException("There is already a vault.");
        Close();
        File.Delete(DiskFile);
        File.WriteAllText(Unfinished, "");
        try
        {
            Diskpart($"create vdisk file=\"{DiskFile}\" maximum={MaximumMegabytes} type=expandable", "attach vdisk", "create partition primary",
                "format fs=ntfs quick label=PrivacyBox", "detach vdisk");
            Attach();
            CloseRoot(); // a new disk lets every signed-in user write to it
            _newSalt = RandomNumberGenerator.GetBytes(16);
            BitLocker("ProtectKeyWithPassphrase", ("FriendlyName", ""), ("PassPhrase", Derive(password, _newSalt)));
            var protector = (string)BitLocker("ProtectKeyWithNumericalPassword", ("FriendlyName", "")).GetPropertyValue("VolumeKeyProtectorID");
            var recovery = (string)BitLocker("GetKeyProtectorNumericalPassword", ("VolumeKeyProtectorID", protector)).GetPropertyValue("NumericalPassword");
            const uint aes256 = 7, usedSpaceOnly = 1, fullyEncrypted = 1;
            BitLocker("Encrypt", ("EncryptionMethod", aes256), ("EncryptionFlags", usedSpaceOnly));
            var clock = Stopwatch.StartNew();
            while ((uint)BitLocker("GetConversionStatus").GetPropertyValue("ConversionStatus") != fullyEncrypted)
            {
                if (clock.Elapsed > TimeSpan.FromMinutes(2)) throw new InvalidOperationException("Encrypting the vault did not finish.");
                Thread.Sleep(300);
            }
            // Throws out any program that opened the disk before it was closed to others, and checks that none left something.
            BitLocker("Lock", ("ForceDismount", true));
            BitLocker("UnlockWithPassphrase", ("PassPhrase", Derive(password, _newSalt)));
            Link();
            if (Directory.EnumerateFileSystemEntries(Inside).Any(e => Path.GetFileName(e) is not ("System Volume Information" or "$RECYCLE.BIN")))
                throw new InvalidOperationException("Another program wrote to the new vault. Try again.");
            new DirectoryInfo(KeysFolder).Create(Access(withAccount: false));
            new DirectoryInfo(BoxFolder).Create(Access(withAccount: true));
            var account = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)) + "aA1!";
            File.WriteAllText(AccountKey, account);
            WriteCheck(password);
            Native.SetPassword(AppLauncher.Account, account);
            return recovery;
        }
        catch
        {
            Close();
            throw;
        }
    }

    /// <summary>To be called once the user has the recovery key.</summary>
    public void Commit()
    {
        Save(SaltFile, _newSalt);
        File.Delete(Unfinished);
    }

    /// <summary>False for a wrong password.</summary>
    public bool Open(char[] password)
    {
        if (IsOpen) return Matches(password);
        if (!File.Exists(SaltFile)) throw new InvalidOperationException($"{SaltFile} is missing. Only the recovery key can open the vault now.");
        Attach();
        try
        {
            var result = TryBitLocker("UnlockWithPassphrase", out _, ("PassPhrase", Derive(password, File.ReadAllBytes(SaltFile))));
            if (result == WrongPassphrase)
            {
                Close();
                return false;
            }
            if (result != 0) throw new InvalidOperationException($"BitLocker could not open the vault (code 0x{result:X8}).");
            CloseRoot();
            Link();
            WriteCheck(password); // an interrupted password change may have left the old one
            return true;
        }
        catch
        {
            Close();
            throw;
        }
    }

    public char[] AccountPassword() => (File.ReadAllText(AccountKey) + "\0").ToCharArray();

    public void ChangePassword(char[] next)
    {
        const uint passphrase = 8;
        var ids = (string[])BitLocker("GetKeyProtectors", ("KeyProtectorType", passphrase)).GetPropertyValue("VolumeKeyProtectorID");
        BitLocker("ChangePassphrase", ("VolumeKeyProtectorID", ids.Single()), ("NewPassPhrase", Derive(next, File.ReadAllBytes(SaltFile))));
        WriteCheck(next);
    }

    /// <summary>Locks and detaches the disk. Programs that still hold files lose them, at once or after three seconds of patience.</summary>
    public void Close(bool atOnce = false)
    {
        if (_disk is null) return;
        try
        {
            for (var i = atOnce ? 9 : 0; i < 10 && TryBitLocker("Lock", out _, ("ForceDismount", i == 9)) != 0; i++) Thread.Sleep(300);
        }
        catch (Exception e) when (e is ManagementException or InvalidOperationException or COMException) { } // detaching below closes it in any case
        const int none = 0;
        _ = DetachVirtualDisk(_disk, none, 0);
        _disk.Dispose();
        _disk = null;
    }

    public void Dispose() => Close();

    private static bool Matches(char[] password)
    {
        var saved = File.ReadAllBytes(CheckFile);
        return CryptographicOperations.FixedTimeEquals(saved.AsSpan(16), Encoding.ASCII.GetBytes(Derive(password, saved[..16])));
    }

    private static void WriteCheck(char[] password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        Save(CheckFile, [.. salt, .. Encoding.ASCII.GetBytes(Derive(password, salt))]);
    }

    /// <summary>Written to the disk itself before returning, so a power cut leaves the old file or the new one.</summary>
    private static void Save(string path, byte[] data)
    {
        var next = path + ".new";
        using (var file = new FileStream(next, FileMode.Create, FileAccess.Write))
        {
            file.Write(data);
            file.Flush(flushToDisk: true);
        }
        File.Move(next, path, overwrite: true);
    }

    /// <summary>BitLocker gets this instead of the password itself, so any characters and lengths are fine and guessing is slower.</summary>
    private static string Derive(char[] password, byte[] salt)
    {
        var text = password.AsSpan();
        var end = text.IndexOf('\0');
        return Convert.ToHexString(Rfc2898DeriveBytes.Pbkdf2(end < 0 ? text : text[..end], salt, 600_000, HashAlgorithmName.SHA256, 32));
    }

    /// <summary>The disk's top folder: the private account may pass through it, everyone else is kept out of everything.</summary>
    private void CloseRoot()
    {
        var access = Access(withAccount: false);
        access.AddAccessRule(new FileSystemAccessRule(new NTAccount(Environment.MachineName, AppLauncher.Account), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        new DirectoryInfo(_volume).SetAccessControl(access);
    }

    /// <summary>Points the sandbox's home and the service's own folder at the disk.</summary>
    private void Link()
    {
        Junction(Inside, _volume);
        Junction(Path.Combine(Setup.DataFolder, AppLauncher.Box), _volume + "box");
    }

    private static void Junction(string link, string target)
    {
        var old = new DirectoryInfo(link);
        if (old.Exists || old.Attributes != (FileAttributes)(-1))
        {
            if (!old.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidOperationException($"{link} is an ordinary folder. Run Tools > Update or repair.");
            Directory.Delete(link); // only the link
        }
        Tool("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"");
    }

    /// <summary>For folders in Program Files, where only administrators can have made one before.</summary>
    public static void MakeFolder(string path, bool withAccount)
    {
        new DirectoryInfo(path).Create();
        new DirectoryInfo(path).SetAccessControl(Access(withAccount));
    }

    private static DirectorySecurity Access(bool withAccount)
    {
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        List<IdentityReference> allowed = [new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)];
        if (withAccount) allowed.Add(new NTAccount(Environment.MachineName, AppLauncher.Account));
        foreach (var who in allowed)
            access.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return access;
    }

    private static void Diskpart(params string[] lines)
    {
        var script = Path.Combine(Folder, "diskpart.txt");
        File.WriteAllLines(script, lines, Encoding.ASCII); // diskpart does not read Unicode files
        try { Tool("diskpart.exe", $"/s \"{script}\""); }
        finally { File.Delete(script); }
    }

    private static void Tool(string name, string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, name), arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0) throw new InvalidOperationException($"{name} failed (code {process.ExitCode}): {output.Trim()}");
    }

    private ManagementBaseObject BitLocker(string method, params (string, object)[] arguments)
    {
        var code = TryBitLocker(method, out var result, arguments);
        return code == 0 ? result : throw new InvalidOperationException($"BitLocker step {method} failed (code 0x{code:X8}).");
    }

    private uint TryBitLocker(string method, out ManagementBaseObject result, params (string Name, object Value)[] arguments)
    {
        var id = _volume.Replace(@"\", @"\\");
        using var search = new ManagementObjectSearcher(@"root\cimv2\Security\MicrosoftVolumeEncryption", $"SELECT * FROM Win32_EncryptableVolume WHERE DeviceID = '{id}'");
        using var volume = search.Get().Cast<ManagementObject>().FirstOrDefault() ?? throw new InvalidOperationException("Windows does not list the vault's disk.");
        using var input = arguments.Length == 0 ? null : volume.GetMethodParameters(method);
        foreach (var (name, value) in arguments) input![name] = value;
        result = volume.InvokeMethod(method, input, null)!;
        return (uint)result.GetPropertyValue("ReturnValue");
    }

    // ---- attaching ----

    [StructLayout(LayoutKind.Sequential)] private struct StorageType { public int Device; public Guid Vendor; }
    [StructLayout(LayoutKind.Sequential)] private struct OpenParameters { public int Version, Depth; }
    [StructLayout(LayoutKind.Sequential)] private struct AttachParameters { public int Version, Reserved; }
    [DllImport("virtdisk", CharSet = CharSet.Unicode)] private static extern int OpenVirtualDisk(ref StorageType type, string path, int access, int flags, ref OpenParameters parameters, out SafeFileHandle handle);
    [DllImport("virtdisk")] private static extern int AttachVirtualDisk(SafeFileHandle disk, IntPtr security, int flags, int providerFlags, ref AttachParameters parameters, IntPtr overlapped);
    [DllImport("virtdisk")] private static extern int DetachVirtualDisk(SafeFileHandle disk, int flags, int providerFlags);
    [DllImport("virtdisk", CharSet = CharSet.Unicode)] private static extern int GetVirtualDiskPhysicalPath(SafeFileHandle disk, ref int bytes, StringBuilder path);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr FindFirstVolumeW(StringBuilder name, int length);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool FindNextVolumeW(IntPtr find, StringBuilder name, int length);
    [DllImport("kernel32")] private static extern bool FindVolumeClose(IntPtr find);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateFileW(string name, uint access, int share, IntPtr security, int mode, int flags, IntPtr template);
    [DllImport("kernel32", SetLastError = true)] private static extern bool DeviceIoControl(SafeFileHandle device, uint code, IntPtr input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);

    private void Attach()
    {
        var type = new StorageType { Device = 3 /* VHDX */, Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B") };
        const int attachDetachInfo = 0x000E0000, noDriveLetter = 2;
        var open = new OpenParameters { Version = 1, Depth = 1 };
        Must(OpenVirtualDisk(ref type, DiskFile, attachDetachInfo, 0, ref open, out var disk), "open");
        try
        {
            var attach = new AttachParameters { Version = 1 };
            // On an attached disk Windows checks these rights for every file as well, unlike on an ordinary one. By default
            // they come from the disk file, which only administrators may use, so the private account is named here.
            var account = new NTAccount(Environment.MachineName, AppLauncher.Account).Translate(typeof(SecurityIdentifier)).Value;
            var descriptor = new RawSecurityDescriptor($"D:(A;;FA;;;{account})(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FX;;;RC)");
            var bits = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bits, 0);
            var pinned = GCHandle.Alloc(bits, GCHandleType.Pinned);
            try { Must(AttachVirtualDisk(disk, pinned.AddrOfPinnedObject(), noDriveLetter, 0, ref attach, 0), "attach"); }
            finally { pinned.Free(); }
            var bytes = 520;
            var path = new StringBuilder(260);
            Must(GetVirtualDiskPhysicalPath(disk, ref bytes, path), "find");
            var number = int.Parse(path.ToString().AsSpan(@"\\.\PhysicalDrive".Length));
            var clock = Stopwatch.StartNew();
            string? volume;
            while ((volume = VolumeOn(number)) is null)
            {
                if (clock.Elapsed > TimeSpan.FromSeconds(15)) throw new InvalidOperationException("The vault's disk did not appear.");
                Thread.Sleep(100);
            }
            _volume = volume;
            _disk = disk;
        }
        catch
        {
            disk.Dispose();
            throw;
        }
    }

    private static void Must(int error, string step)
    {
        if (error != 0) throw new InvalidOperationException($"Could not {step} the vault's disk: {new System.ComponentModel.Win32Exception(error).Message}");
    }

    private static string? VolumeOn(int disk)
    {
        const uint getDiskExtents = 0x560000;
        var name = new StringBuilder(260);
        var find = FindFirstVolumeW(name, name.Capacity);
        if (find == -1) return null;
        try
        {
            do
            {
                using var device = CreateFileW(name.ToString().TrimEnd('\\'), 0, 3, 0, 3, 0, 0);
                var extents = new byte[256];
                if (!device.IsInvalid && DeviceIoControl(device, getDiskExtents, 0, 0, extents, extents.Length, out _, 0)
                    && BitConverter.ToInt32(extents, 0) == 1 && BitConverter.ToInt32(extents, 8) == disk) return name.ToString();
            }
            while (FindNextVolumeW(find, name, name.Capacity));
            return null;
        }
        finally { FindVolumeClose(find); }
    }
}
// by_claude
