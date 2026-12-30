// by_claude
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// Notices a program with administrator rights that opens private files or a private app's memory. Audit entries on both
/// make Windows write every such use to its Security log, and this class reads that log as it grows.
/// The entries name only SYSTEM and Administrators: besides the private account nobody else is let in at all, and what
/// that account does all day is then never logged. Boxed programs count as the account, because Sandboxie opens files with its token.
/// </summary>
internal sealed class AccessWatch(Action<GuardEvent> report, SecurityIdentifier account) : IDisposable
{
    public const string DecoyName = "Passwords and recovery codes.txt";

    // Reading, changing and running. A file opened only for running can still be read through memory. Attributes and
    // folder lists are left out: disk and clean-up tools look at those of every folder, and they hold no content.
    private const FileSystemRights FileRights = FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.ExecuteFile;

    // Asking for information is left out: Windows does that to every process. Copying a process and debugging it are other ways to its memory.
    private const int StartThread = 0x2, ChangeMemory = 0x8, ReadMemory = 0x10, WriteMemory = 0x20, CopyHandles = 0x40, CopyProcess = 0x80, SuspendOrDebug = 0x800;
    private const int ProcessRights = StartThread | ChangeMemory | ReadMemory | WriteMemory | CopyHandles | CopyProcess | SuspendOrDebug;

    private volatile ConcurrentDictionary<string, bool> _apps = NoApps(); // a new one for each opening
    private Listener? _listener;

    // ---- what Windows is told to log ----

    internal static readonly Guid FileSystem = new("0cce921d-69ae-11d9-bed3-505054503030"), KernelObject = new("0cce921f-69ae-11d9-bed3-505054503030");
    private const uint Success = 1, Failure = 2, None = 4;

    [StructLayout(LayoutKind.Sequential)] private struct AuditPolicy { public Guid Part; public uint What; public Guid Category; }
    [DllImport("advapi32", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] private static extern bool AuditQuerySystemPolicy(ref Guid part, int count, out IntPtr policy);
    [DllImport("advapi32", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] private static extern bool AuditSetSystemPolicy(ref AuditPolicy policy, int count);
    [DllImport("advapi32")] private static extern void AuditFree(IntPtr buffer);
    [DllImport("ntdll")] private static extern int RtlAdjustPrivilege(int privilege, bool enable, bool thisThreadOnly, out byte before);

    /// <summary>
    /// For the installer. Adds success auditing of files and of kernel objects (processes) to what is already logged. On its
    /// own this logs next to nothing, because Windows only looks at things that also have an audit entry.
    /// </summary>
    public static void EnablePolicy()
    {
        foreach (var part in new[] { FileSystem, KernelObject }) WritePolicy(part, ReadPolicy(part) | Success);
    }

    /// <summary>Needs administrator rights or SYSTEM, like everything here.</summary>
    public static bool PolicyEnabled() => (ReadPolicy(FileSystem) & ReadPolicy(KernelObject) & Success) != 0;

    /// <summary>1 when successes are logged, 2 when failures are, 3 for both, 0 for neither.</summary>
    internal static uint ReadPolicy(Guid part)
    {
        AllowAuditing();
        Native.Check(AuditQuerySystemPolicy(ref part, 1, out var buffer));
        try { return Marshal.PtrToStructure<AuditPolicy>(buffer).What & (Success | Failure); }
        finally { AuditFree(buffer); }
    }

    internal static void WritePolicy(Guid part, uint what)
    {
        AllowAuditing();
        var policy = new AuditPolicy { Part = part, What = what == 0 ? None : what }; // to Windows 0 means: leave as it is
        Native.Check(AuditSetSystemPolicy(ref policy, 1));
    }

    /// <summary>SYSTEM and administrators have this right, but Windows leaves it switched off until it is asked for.</summary>
    private static void AllowAuditing()
    {
        const int manageAuditing = 8;
        if (RtlAdjustPrivilege(manageAuditing, true, false, out _) != 0) throw new UnauthorizedAccessException("Auditing needs administrator rights.");
    }

    // ---- watching ----

    /// <summary>
    /// The first time, Windows writes the audit entry to every file already in the vault, so a full vault takes a while.
    /// Later files get it from their folder.
    /// </summary>
    public void VaultOpened(string boxFolder, string keysFolder)
    {
        VaultClosing();
        AllowAuditing();
        var drives = Drives();
        var apps = _apps = NoApps();
        var watched = new Watched([boxFolder, keysFolder, RealPlace(boxFolder, drives), RealPlace(keysFolder, drives)], apps.ContainsKey, account, Environment.ProcessId, IsPrivate);
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _listener = new Listener("Security", Query(Environment.ProcessId), xml =>
        {
            if (Parse(xml, drives) is not { } access || Alarm(access, watched) is not { } detail || !reported.Add(access.Program)) return;
            // A slow check must not delay the lock.
            var check = Task.Run(() => access.Program.Length == 0 ? null : Signature.Publisher(access.Program));
            var publisher = check.Wait(TimeSpan.FromSeconds(1)) ? check.Result ?? "" : "";
            report(new GuardEvent(GuardKind.DataTouched, access.Time, access.Program, publisher, access.Pid, detail));
        });
        try
        {
            // The decoy is made last, so when it is there, an earlier run has reached every file.
            var decoy = Path.Combine(boxFolder, "user", "current", "Documents", DecoyName);
            var again = !File.Exists(decoy);
            AuditFolder(boxFolder, again);
            AuditFolder(keysFolder, again);
            if (again) MakeDecoy(boxFolder);
        }
        catch
        {
            VaultClosing();
            throw;
        }
    }

    /// <summary>Holds nothing on the disk. It may be called from the report; what was already read is still reported after it.</summary>
    public void VaultClosing() => Interlocked.Exchange(ref _listener, null)?.Dispose();

    public void Dispose() => VaultClosing();

    private static ConcurrentDictionary<string, bool> NoApps() => new(StringComparer.OrdinalIgnoreCase);

    /// <summary>To be called while the vault is open, as soon as a private app has started: a program that opened it earlier is not seen.</summary>
    public void ProtectProcess(SafeProcessHandle process)
    {
        const int deviceName = 1, changeAuditing = 0x01000000, changeLabel = 0x00080000, auditEntries = 8, label = 16;
        AllowAuditing();
        try
        {
            var name = new StringBuilder(32768);
            var length = name.Capacity;
            Native.Check(QueryFullProcessImageNameW(process, deviceName, name, ref length));
            _apps[WithLetter(name.ToString(), Drives())] = true;
            using var open = OpenProcess(changeAuditing | changeLabel, false, GetProcessId(process)); // the caller's handle does not have this right
            Native.Check(!open.IsInvalid);
            var entries = new RawSecurityDescriptor($"S:(AU;SA;0x{ProcessRights:x};;;SY)(AU;SA;0x{ProcessRights:x};;;BA)");
            // Audit entries and the integrity label share one list, and writing the first alone would drop the second.
            var present = new byte[1024];
            Native.Check(GetKernelObjectSecurity(process, label, present, present.Length, out _));
            var labels = new RawSecurityDescriptor(present, 0).SystemAcl;
            for (var i = 0; i < (labels?.Count ?? 0); i++) entries.SystemAcl!.InsertAce(i, labels![i]);
            var bytes = new byte[entries.BinaryLength];
            entries.GetBinaryForm(bytes, 0);
            Native.Check(SetKernelObjectSecurity(open, auditEntries | label, bytes));
        }
        catch (Win32Exception) when (Native.WaitForSingleObject(process, 0) == 0) { } // it has just closed
    }

    private bool IsPrivate(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return Native.IsOpenTo(process.SafeHandle, account);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { return false; }
    }

    private static void AuditFolder(string path, bool again)
    {
        var folder = new DirectoryInfo(path);
        var security = folder.GetAccessControl(AccessControlSections.Audit);
        var before = security.GetSecurityDescriptorSddlForm(AccessControlSections.Audit);
        AddEntries(security);
        if (again || security.GetSecurityDescriptorSddlForm(AccessControlSections.Audit) != before) folder.SetAccessControl(security);
    }

    /// <summary>For the files at any depth; the folders themselves only pass the entries on.</summary>
    internal static void AddEntries(DirectorySecurity security)
    {
        foreach (var who in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.SetAuditRule(new FileSystemAuditRule(new SecurityIdentifier(who, null), FileRights, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AuditFlags.Success));
    }

    /// <summary>In the private Documents, where a thief looks first. The owner sees it too, so its text says what it is.</summary>
    internal static void MakeDecoy(string boxFolder)
    {
        try
        {
            var folder = new DirectoryInfo(boxFolder);
            foreach (var name in new[] { "user", "current", "Documents" })
            {
                folder = new DirectoryInfo(Path.Combine(folder.FullName, name));
                folder.Create();
                if (folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) return; // an app in the box may have made it a link to somewhere else
            }
            using var file = new StreamWriter(new FileStream(Path.Combine(folder.FullName, DecoyName), FileMode.CreateNew, FileAccess.Write));
            file.WriteLine("PrivacyBox made this file. It holds nothing private.");
            file.WriteLine("Its name attracts programs that steal data. When one opens it from outside PrivacyBox, PrivacyBox notices. You can leave it here.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // a full disk, or the name is taken; everything else is watched as well
    }

    // ---- which events are an alarm ----

    internal sealed record Access(DateTime Time, string Subject, string Type, string Name, int Rights, int Pid, string Program);
    internal sealed record Watched(string[] Folders, Func<string, bool> IsApp, SecurityIdentifier Account, int Service, Func<int, bool> IsPrivate);

    /// <summary>Event 4663, "a right was used". Not 4656, "a handle was asked for": tools ask for far more than they use.</summary>
    internal static string Query(int service) =>
        $"*[System[EventID=4663] and EventData[(Data[@Name='ObjectType']='File' or Data[@Name='ObjectType']='Process') and Data[@Name='ProcessId']!='0x{service:x}']]";

    internal static Access? Parse(string xml, (string Device, string Letter)[] drives)
    {
        try
        {
            var root = XElement.Parse(xml);
            var space = root.Name.Namespace;
            var system = root.Element(space + "System")!;
            if ((int)system.Element(space + "EventID")! != 4663) return null;
            var data = root.Element(space + "EventData")!.Elements().ToDictionary(e => (string)e.Attribute("Name")!, e => e.Value);
            int Number(string name) => unchecked((int)ulong.Parse(data[name].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
            var program = WithLetter(data["ProcessName"], drives);
            return new Access(((DateTime)system.Element(space + "TimeCreated")!.Attribute("SystemTime")!).ToLocalTime(), data["SubjectUserSid"], data["ObjectType"],
                WithLetter(data["ObjectName"], drives), Number("AccessMask"), Number("ProcessId"), Path.IsPathFullyQualified(program) ? program : "");
        }
        catch (Exception e) when (e is XmlException or NullReferenceException or KeyNotFoundException or FormatException or OverflowException or ArgumentException) { return null; }
    }

    /// <summary>What to tell the user, or null when the event is no alarm.</summary>
    internal static string? Alarm(Access access, Watched watched)
    {
        if (access.Type == "Process")
        {
            var used = access.Rights & ProcessRights;
            if (used == 0 || !watched.IsApp(access.Name) || IsExpected(access, watched) || IsExpectedInMemory(access, used)) return null;
            return (used & ReadMemory) != 0 ? "Read the memory of a private app"
                : (used & CopyProcess) != 0 ? "Made a copy of a private app, with its memory"
                : (used & StartThread) != 0 ? "Ran its own code inside a private app"
                : (used & (WriteMemory | ChangeMemory)) != 0 ? "Changed the memory of a private app"
                : (used & CopyHandles) != 0 ? "Took over files or connections of a private app"
                : "Stopped or debugged a private app";
        }
        if (access.Type != "File" || (access.Rights & (int)FileRights) == 0 || !watched.Folders.Any(f => IsBelow(access.Name, f))) return null;
        if (IsExpected(access, watched) || IsProgramInventory(access)) return null;
        if (access.Pid == SystemProcess) return "Opened private files through Windows file sharing";
        return access.Name.EndsWith('\\' + DecoyName, StringComparison.OrdinalIgnoreCase) ? "Opened the decoy among the private files" : "Opened private files";
    }

    private const int SystemProcess = 4;

    /// <summary>
    /// Every program here lies where only administrators can write. An administrator can still hide behind one, by putting
    /// code into it or a file in its place, so the list is no longer than it must be and names files, not folders:
    /// Sandboxie's folder, for one, has a tool that copies the memory of any process.
    /// </summary>
    private static bool IsExpected(Access access, Watched watched)
    {
        if (access.Pid == watched.Service || access.Subject == watched.Account.Value) return true;
        // Sandboxie runs its programs as ANONYMOUS LOGON between system calls. Any program can take that name for a moment, so the process is checked too.
        if (access.Subject == Anonymous && watched.IsPrivate(access.Pid)) return true;
        // The System process also opens files for others: a program that goes through \\localhost\C$ shows up as System, but with the user's id.
        if (access.Pid == SystemProcess || Is(access, Setup.ProgramFolder, "PrivacyBox.exe")) return access.Subject == LocalSystem;
        return Is(access, Sandbox.Folder, "SbieSvc.exe", "Start.exe") || IsDefender(access.Program);
    }

    /// <summary>
    /// Services in svchost and WMI read the start command of processes, and so do Task Manager and Sandboxie's window. csrss and lsass serve every
    /// process; csrss is closed even to administrators, and lsass where Windows protects it. WerFault is not here: it writes the memory it reads to a file outside the vault.
    /// </summary>
    private static bool IsExpectedInMemory(Access access, int used) =>
        Is(access, Environment.SystemDirectory, "csrss.exe", "lsass.exe")
        || Is(access, Environment.SystemDirectory, "svchost.exe") && access.Subject == LocalSystem
        || used == ReadMemory && (Is(access, Environment.SystemDirectory, "Taskmgr.exe", @"wbem\WmiPrvSE.exe") || Is(access, Sandbox.Folder, "SandMan.exe"));

    /// <summary>Windows keeps a list of programs that have run, with a checksum. Of other files it has no need, and its download service could be used to copy them.</summary>
    private static bool IsProgramInventory(Access access) =>
        access.Subject == LocalSystem && Path.GetExtension(access.Name).ToLowerInvariant() is ".exe" or ".dll" && Is(access, Environment.SystemDirectory, "svchost.exe", "CompatTelRunner.exe");

    private const string LocalSystem = "S-1-5-18", Anonymous = "S-1-5-7";

    private static bool Is(Access access, string folder, params string[] names) => names.Any(n => access.Program.Equals(Path.Combine(folder, n), StringComparison.OrdinalIgnoreCase));

    /// <summary>Defender updates itself into a new folder with the version as its name.</summary>
    private static bool IsDefender(string program)
    {
        if (!Path.GetFileName(program).Equals("MsMpEng.exe", StringComparison.OrdinalIgnoreCase)) return false;
        var folder = Path.GetDirectoryName(program);
        return Same(folder, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender"))
            || Same(Path.GetDirectoryName(folder), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender", "Platform"));
        static bool Same(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The vault's disk has no drive letter, and its name is not the same in every event. Another volume without a letter
    /// counts too: it is the same disk under another name, or a shadow copy of it, whose files keep their audit entries.
    /// </summary>
    private static bool IsBelow(string name, string folder)
    {
        var (volume, place) = Split(name);
        var (ours, start) = Split(folder);
        return place.StartsWith(start + '\\', StringComparison.OrdinalIgnoreCase)
            && (volume.Equals(ours, StringComparison.OrdinalIgnoreCase) || volume is not [_, ':']);
    }

    /// <summary>C:\a, \Device\HarddiskVolume7\a and \\?\Volume{...}\a are each a volume and a place on it.</summary>
    private static (string Volume, string Place) Split(string path)
    {
        var start = path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ? 8 : path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\??\", StringComparison.Ordinal) ? 4 : 0;
        var end = path.IndexOf('\\', start);
        return end < 0 ? (path, "") : (path[..end], path[end..]);
    }

    private static string WithLetter(string path, (string Device, string Letter)[] drives)
    {
        foreach (var (device, letter) in drives)
            if (path.StartsWith(device + '\\', StringComparison.OrdinalIgnoreCase)) return letter + path[device.Length..];
        return path;
    }

    internal static (string Device, string Letter)[] Drives()
    {
        var drives = new List<(string, string)>();
        foreach (var drive in Environment.GetLogicalDrives())
        {
            var device = new StringBuilder(1024);
            if (QueryDosDeviceW(drive[..2], device, device.Capacity) != 0) drives.Add((device.ToString(), drive[..2]));
        }
        return [.. drives];
    }

    /// <summary>Where the folder is once links are followed, which is how Windows names it in events.</summary>
    internal static string RealPlace(string folder, (string Device, string Letter)[] drives)
    {
        const int readAttributes = 0x80, shareAll = 7, openExisting = 3, allowFolders = 0x02000000, deviceName = 2;
        using var open = CreateFileW(folder, readAttributes, shareAll, 0, openExisting, allowFolders, 0);
        Native.Check(!open.IsInvalid);
        var path = new StringBuilder(32768);
        Native.Check(GetFinalPathNameByHandleW(open, path, path.Capacity, deviceName) != 0);
        return WithLetter(path.ToString(), drives);
    }

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern int QueryDosDeviceW(string name, StringBuilder device, int length);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateFileW(string name, int access, int share, IntPtr security, int mode, int flags, IntPtr template);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern int GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, int length, int flags);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, int flags, StringBuilder name, ref int length);
    [DllImport("kernel32", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32")] private static extern int GetProcessId(SafeProcessHandle process);
    [DllImport("advapi32", SetLastError = true)] private static extern bool GetKernelObjectSecurity(SafeProcessHandle process, int what, byte[] descriptor, int length, out int needed);
    [DllImport("advapi32", SetLastError = true)] private static extern bool SetKernelObjectSecurity(SafeProcessHandle process, int what, byte[] descriptor);

    /// <summary>
    /// Windows' own threads bring the events; one thread of ours handles them in order, so that closing never has to wait
    /// for a slow report, and a report may itself close the vault.
    /// </summary>
    internal sealed class Listener : IDisposable
    {
        private readonly BlockingCollection<string?> _events = new(5000); // a program that copies everything makes far more; what does not fit is left out
        private readonly Lock _gate = new();
        private readonly Action<string> _handle;
        private readonly string _log, _query;
        private EventLogWatcher _source;
        private bool _stopped;

        public Listener(string log, string query, Action<string> handle)
        {
            (_log, _query, _handle) = (log, query, handle);
            _source = Subscribe();
            new Thread(Work) { IsBackground = true, Name = "Private file watch" }.Start();
        }

        /// <summary>From now on; what is already in the log is not read.</summary>
        private EventLogWatcher Subscribe()
        {
            var source = new EventLogWatcher(new EventLogQuery(_log, PathType.LogName, _query));
            var broken = false;
            source.EventRecordWritten += (_, e) =>
            {
                try
                {
                    using var record = e.EventRecord;
                    if (record is not null) _events.TryAdd(record.ToXml());
                    else if (!broken) broken = _events.TryAdd(null); // comes again and again until the source is closed
                }
                catch (Exception) { } // one event that cannot be read; thrown on, it would end the whole service
            };
            try { source.Enabled = true; }
            catch
            {
                source.Dispose();
                throw;
            }
            return source;
        }

        private void Work()
        {
            foreach (var xml in _events.GetConsumingEnumerable())
            {
                try
                {
                    if (xml is null) Resubscribe();
                    else _handle(xml);
                }
                catch (Exception) { } // a report that failed must not end the watching
            }
        }

        /// <summary>After Windows' log service was restarted. What happened in between is not seen.</summary>
        private void Resubscribe()
        {
            while (true)
            {
                lock (_gate)
                {
                    if (_stopped) return;
                    _source.Dispose();
                    try
                    {
                        _source = Subscribe();
                        return;
                    }
                    catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or OperationCanceledException) { }
                }
                Thread.Sleep(1000);
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_stopped) return;
                _stopped = true;
                _source.Dispose(); // waits for an event that is just coming in, so nothing is added after this
            }
            _events.CompleteAdding();
        }
    }
}
// by_claude
