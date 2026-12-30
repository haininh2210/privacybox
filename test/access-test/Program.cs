// by_claude
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Xml.Linq;

namespace PrivacyBox;

/// <summary>
/// access-test                      what can be tested without administrator rights
/// access-test elevated LOGFILE     the real class with real auditing, on a folder of its own; see ElevatedTest.cs
/// </summary>
internal static class Program
{
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] private static extern bool AuditLookupSubCategoryNameW(ref Guid part, out IntPtr name);

    private static int _failed, _passed;

    private static int Main(string[] args)
    {
        switch (args)
        {
            case ["elevated", var log]: return ElevatedTest.Run(log);
            case [var role, var target]: return Roles.Run(role, target);
            case []: break;
            default: return 64;
        }
        Parsing();
        Decisions();
        Folders();
        Log();
        NotElevated();
        Console.WriteLine($"\n{_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private static void Check(bool ok, string what)
    {
        if (ok) _passed++; else _failed++;
        Console.WriteLine($"{(ok ? "ok    " : "FAILED")} {what}");
    }

    // ---- events ----

    private const string User = "S-1-5-21-3457937927-2839227994-823803824-1001", Private = "S-1-5-21-3457937927-2839227994-823803824-1010", Sys = "S-1-5-18", Anon = "S-1-5-7";
    private const int Service = 0x1f40, Boxed = 0x2b04;
    private static readonly (string, string)[] TestDrives = [(@"\Device\HarddiskVolume3", "C:"), (@"\Device\HarddiskVolume5", "D:")];

    /// <summary>In the form Windows gives them; 4656 has a few fields more.</summary>
    private static string Event(int id, string subject, string type, string name, int rights, int pid, string program) => $"""
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='54849625-5478-4994-a5ba-3e3b0328c30d'/><EventID>{id}</EventID><Version>1</Version><Level>0</Level><Task>{(type == "File" ? 12800 : 12802)}</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-30T10:15:30.1234567Z'/><EventRecordID>273866</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='524'/><Channel>Security</Channel><Computer>PC</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>{subject}</Data><Data Name='SubjectUserName'>someone</Data><Data Name='SubjectDomainName'>PC</Data><Data Name='SubjectLogonId'>0x4367b</Data><Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>{type}</Data><Data Name='ObjectName'>{System.Security.SecurityElement.Escape(name)}</Data><Data Name='HandleId'>0x5d4</Data>{(id == 4656 ? "<Data Name='TransactionId'>{00000000-0000-0000-0000-000000000000}</Data>" : "")}<Data Name='AccessList'>%%4416
        				</Data>{(id == 4656 ? "<Data Name='AccessReason'>-</Data>" : "")}<Data Name='AccessMask'>0x{rights:x}</Data>{(id == 4656 ? "<Data Name='PrivilegeList'>-</Data><Data Name='RestrictedSidCount'>0</Data>" : "")}<Data Name='ProcessId'>0x{pid:x}</Data><Data Name='ProcessName'>{System.Security.SecurityElement.Escape(program)}</Data><Data Name='ResourceAttributes'>-</Data></EventData></Event>
        """;

    private static void Parsing()
    {
        Console.WriteLine("-- reading events");
        // Microsoft's own example of the event, with its nine digits of a second.
        const string sample = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}" /><EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2015-09-18T22:13:54.770429700Z" /><EventRecordID>273866</EventRecordID><Correlation /><Execution ProcessID="516" ThreadID="524" /><Channel>Security</Channel><Computer>DC01.contoso.local</Computer><Security /></System><EventData><Data Name="SubjectUserSid">S-1-5-21-3457937927-2839227994-823803824-1104</Data><Data Name="SubjectUserName">dadmin</Data><Data Name="SubjectDomainName">CONTOSO</Data><Data Name="SubjectLogonId">0x4367b</Data><Data Name="ObjectServer">Security</Data><Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Documents\HBI Data.txt</Data><Data Name="HandleId">0x1bc</Data><Data Name="AccessList">%%4417 %%4418</Data><Data Name="AccessMask">0x6</Data><Data Name="ProcessId">0x458</Data><Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data><Data Name="ResourceAttributes">S:AI(RA;ID;;;;WD;("Impact_MS",TI,0x10020,3000))</Data></EventData></Event>
            """;
        var access = AccessWatch.Parse(sample, TestDrives);
        Check(access is { Subject: "S-1-5-21-3457937927-2839227994-823803824-1104", Type: "File", Name: @"C:\Documents\HBI Data.txt", Rights: 6, Pid: 0x458, Program: @"C:\Windows\System32\notepad.exe" }, "Microsoft's example of 4663");
        Check(access?.Time.ToUniversalTime() is { Year: 2015, Hour: 22, Minute: 13, Second: 54, Millisecond: 770 } && access.Time.Kind == DateTimeKind.Local, "its time, as local time");
        Check(AccessWatch.Parse(Event(4656, User, "File", @"C:\a\b.txt", 1, 100, @"C:\x.exe"), TestDrives) is null, "4656 (only asked for) is not an access");
        Check(AccessWatch.Parse(Event(4663, User, "File", @"\Device\HarddiskVolume3\a\b & c.txt", 1, 100, @"\Device\HarddiskVolume5\x.exe"), TestDrives) is { Name: @"C:\a\b & c.txt", Program: @"D:\x.exe" }, "device names become drive letters");
        Check(AccessWatch.Parse(Event(4663, User, "File", @"\Device\HarddiskVolume30\a", 1, 100, "-"), TestDrives) is { Name: @"\Device\HarddiskVolume30\a", Program: "" }, "volume 30 is not volume 3, and '-' is no program");
        Check(new[] { "", "<", "<Event/>", sample.Replace("0x6", "zz"), sample.Replace("ObjectType", "Other") }.All(bad => AccessWatch.Parse(bad, TestDrives) is null), "broken events are skipped");
    }

    private static void Decisions()
    {
        Console.WriteLine("-- alarm or not");
        const string box = @"\Device\HarddiskVolume12\box\", letter = box + @"user\current\Documents\letter.txt", telegram = @"C:\Program Files\PrivacyBox\apps\telegram\Telegram.exe";
        const string service = @"C:\Program Files\PrivacyBox\PrivacyBox.exe", sandbox = @"C:\Program Files\Sandboxie-Plus\", windows = @"C:\Windows\System32\", evil = @"C:\Users\me\Downloads\tool.exe";
        const string defender = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe";
        var watched = new AccessWatch.Watched([@"C:\Program Files\PrivacyBoxVault\open\box", @"C:\Program Files\PrivacyBoxVault\open\keys", @"\Device\HarddiskVolume12\box", @"\Device\HarddiskVolume12\keys"],
            name => name.Equals(telegram, StringComparison.OrdinalIgnoreCase), new SecurityIdentifier(Private), Service, pid => pid == Boxed);
        void Alarm(string? expected, string subject, string type, string name, int rights, int pid, string program, string what, int id = 4663)
        {
            var access = AccessWatch.Parse(Event(id, subject, type, name, rights, pid, program), TestDrives);
            var said = access is null ? null : AccessWatch.Alarm(access, watched);
            Check(said == expected, $"{(expected is null ? "silent" : "ALARM ")} {what}{(said == expected ? "" : $"   got: {said ?? "nothing"}")}");
        }
        void File(string? expected, string subject, string name, int pid, string program, string what, int rights = 1) => Alarm(expected, subject, "File", name, rights, pid, program, what);
        void Memory(string? expected, string subject, int rights, int pid, string program, string what) => Alarm(expected, subject, "Process", @"\Device\HarddiskVolume3" + telegram[2..], rights, pid, program, what);

        const string opened = "Opened private files", read = "Read the memory of a private app";
        File(opened, User, letter, 5000, evil, "elevated program reads a file");
        File(opened, Sys, letter, 5000, evil, "the same as SYSTEM");
        File(opened, User, letter, 5000, windows + @"WindowsPowerShell\v1.0\powershell.exe", "a Windows tool reads a file");
        File(opened, User, letter, 5000, evil, "changes a file", 2);
        File(opened, User, letter, 5000, evil, "opens it to run and maps it into memory", 0x20);
        File(opened, User, @"\Device\HarddiskVolume12\keys\account.bin", 5000, evil, "reads the keys");
        File("Opened the decoy among the private files", User, box + @"user\current\Documents\" + AccessWatch.DecoyName, 5000, evil, "reads the decoy");
        File(opened, User, @"C:\Program Files\PrivacyBoxVault\open\box\a.txt", 5000, evil, "file named through the junction");
        File(opened, User, @"\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\box\a.txt", 5000, evil, "file named by volume id");
        File(opened, User, @"\Device\HarddiskVolumeShadowCopy4\box\a.txt", 5000, evil, "file in a shadow copy of the vault");
        File(null, User, @"D:\box\a.txt", 5000, evil, "another drive that has a folder called box");
        File(null, User, @"\Device\HarddiskVolume12\boxes\a.txt", 5000, evil, "a folder whose name only starts the same");
        File(null, User, @"C:\Windows\System32\drivers\etc\hosts", 5000, evil, "a file elsewhere that Windows audits");
        File(null, User, letter, 5000, evil, "looks at attributes only", 0x80);
        Alarm(null, User, "File", letter, 1, 5000, evil, "asked for a file, did not use it (4656)", 4656);
        Alarm(null, User, "Key", letter, 1, 5000, evil, "registry key");

        File(null, Private, letter, Boxed, telegram, "private account");
        File(null, Anon, letter, Boxed, telegram, "boxed program as ANONYMOUS LOGON");
        File(opened, Anon, letter, 5000, evil, "another program that calls itself ANONYMOUS LOGON");
        File(null, Sys, letter, Service, service, "our service");
        File(null, Sys, letter, 5000, service, "a helper of our service");
        File(opened, User, letter, 5000, service, "our program started by someone else than SYSTEM");
        File(opened, User, letter, 5000, telegram, "a private app's program started outside the box as administrator");
        File(opened, Sys, letter, 5000, @"C:\Program Files\PrivacyBox\other.exe", "another program in our folder");
        File(null, Sys, letter, 5000, sandbox + "SbieSvc.exe", "Sandboxie's service");
        File(opened, User, letter, 5000, sandbox + "MiniDump.exe", "another tool in Sandboxie's folder");
        File(opened, User, letter, 5000, sandbox + "SandMan.exe", "Sandboxie's window opens a private file");
        File(null, Sys, box + "RegHive", 4, "", "System process for itself (the box's registry, Sandboxie's driver)");
        File("Opened private files through Windows file sharing", User, letter, 4, "", @"System process for a user, through \\localhost\C$");
        File(null, Sys, letter, 5000, defender, "Defender");
        File(null, Sys, letter, 5000, @"C:\Program Files\Windows Defender\MsMpEng.exe", "Defender as delivered with Windows");
        File(opened, User, letter, 5000, @"C:\Users\me\Windows Defender\MsMpEng.exe", "a program that only has Defender's name");
        File(opened, User, letter, 5000, @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe", "or lies one folder too high");
        File(opened, Sys, letter, 5000, windows + "SearchProtocolHost.exe", "the search indexer (it would copy the text out of the vault)");
        File(opened, Sys, letter, 5000, windows + "wbengine.exe", "a backup program (the same)");
        File(null, Sys, box + @"drive\C\app\update.exe", 5000, windows + "svchost.exe", "Windows service checks a program that ran in the box", 1);
        File(opened, Sys, letter, 5000, windows + "svchost.exe", "Windows service reads a document (its download service can copy files)");
        File(opened, User, box + @"drive\C\app\update.exe", 5000, windows + "svchost.exe", "the same for a user");

        Memory(read, User, 0x10, 5000, evil, "elevated program reads memory");
        Memory(read, User, 0x10, 5000, sandbox + "MiniDump.exe", "Sandboxie's memory dump tool");
        Memory(read, Sys, 0x10, 5000, windows + "WerFault.exe", "Windows error reporting (it writes the memory to a file)");
        Memory("Ran its own code inside a private app", User, 0x2, 5000, evil, "starts a thread");
        Memory("Changed the memory of a private app", User, 0x28, 5000, evil, "writes memory");
        Memory("Took over files or connections of a private app", User, 0x40, 5000, evil, "duplicates handles");
        Memory("Made a copy of a private app, with its memory", User, 0x80, 5000, evil, "clones the process");
        Memory("Stopped or debugged a private app", User, 0x800, 5000, evil, "debugs it");
        Memory(null, User, 0x1400, 5000, evil, "only queries");
        Memory(null, Sys, 0x10, 700, windows + "csrss.exe", "csrss");
        Memory(null, Sys, 0x38, 900, windows + "lsass.exe", "lsass serves a sign-in request");
        Memory(null, Sys, 0x10, 900, windows + "svchost.exe", "Windows service");
        Memory(read, User, 0x10, 900, windows + "svchost.exe", "the same for a user");
        Memory(null, User, 0x10, 5000, windows + "Taskmgr.exe", "Task Manager reads the start command");
        Memory("Ran its own code inside a private app", User, 0x2, 5000, windows + "Taskmgr.exe", "Task Manager starts a thread");
        Memory(null, User, 0x10, 5000, windows + @"wbem\WmiPrvSE.exe", "WMI lists processes");
        Memory(null, User, 0x10, 5000, sandbox + "SandMan.exe", "Sandboxie's window reads the start command");
        Memory("Changed the memory of a private app", User, 0x20, 5000, sandbox + "SandMan.exe", "Sandboxie's window writes memory");
        Memory(null, Sys, 0x18, 5000, sandbox + "SbieSvc.exe", "Sandboxie's service");
        Memory(null, Sys, 0x10, 5000, defender, "Defender");
        Memory(null, Sys, 0x800, Service, service, "our service pauses the app");
        Memory(null, Anon, 0x10, Boxed, telegram, "one boxed program and another");
        Alarm(null, Sys, "Process", @"\Device\HarddiskVolume3\Windows\System32\lsass.exe", 0x10, 5000, evil, "memory of another process that Windows audits");
    }

    // ---- folders; allow entries stand in for audit entries, which follow the same rules but need administrator rights ----

    private static void Folders()
    {
        Console.WriteLine("-- folders");
        var security = new DirectorySecurity();
        AccessWatch.AddEntries(security);
        var entries = security.GetSecurityDescriptorSddlForm(AccessControlSections.Audit);
        Check(entries == "S:(AU;OIIOSA;CCDCLCWP;;;SY)(AU;OIIOSA;CCDCLCWP;;;BA)" || entries == "S:(AU;OIIOSA;CCDCLCWP;;;BA)(AU;OIIOSA;CCDCLCWP;;;SY)", "audit entries: " + entries);
        AccessWatch.AddEntries(security);
        Check(security.GetSecurityDescriptorSddlForm(AccessControlSections.Audit) == entries, "adding them again changes nothing");

        var root = Path.Combine(AppContext.BaseDirectory, "work-" + Guid.NewGuid().ToString("N"));
        string box = Path.Combine(root, "box"), outside = Path.Combine(root, "outside"), link = Path.Combine(root, "link");
        Directory.CreateDirectory(Path.Combine(box, "a", "b"));
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(box, "a", "b", "old.txt"), "x");
        File.WriteAllText(Path.Combine(outside, "other.txt"), "x");
        try
        {
            Junction(Path.Combine(box, "a", "way-out"), outside);
            const int count = 3000;
            for (var i = 0; i < count; i++) File.WriteAllText(Path.Combine(box, "a", $"{i}.txt"), "x");
            var guests = new SecurityIdentifier(WellKnownSidType.BuiltinGuestsSid, null);
            var folder = new DirectoryInfo(box);
            var access = folder.GetAccessControl();
            access.AddAccessRule(new FileSystemAccessRule(guests, FileSystemRights.ReadAttributes, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
            var clock = Stopwatch.StartNew();
            folder.SetAccessControl(access);
            Console.WriteLine($"       {count} files took {clock.ElapsedMilliseconds} ms");
            File.WriteAllText(Path.Combine(box, "a", "b", "new.txt"), "x");
            bool Has(string path, bool effective) => new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(r => r.IdentityReference == guests && r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) != effective);
            Check(Has(Path.Combine(box, "a", "b", "old.txt"), true) && Has(Path.Combine(box, "a", "2999.txt"), true), "files that were there get the entry");
            Check(Has(Path.Combine(box, "a", "b", "new.txt"), true), "new files get it");
            var middle = new DirectoryInfo(Path.Combine(box, "a", "b")).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Where(r => r.IdentityReference == guests).ToArray();
            Check(middle.Length == 1 && middle[0].PropagationFlags.HasFlag(PropagationFlags.InheritOnly), "folders pass it on and are not covered themselves");
            Check(!Has(Path.Combine(outside, "other.txt"), true) && !Has(Path.Combine(outside, "other.txt"), false), "links out of the box are not followed");

            Junction(link, box);
            Check(AccessWatch.RealPlace(link, AccessWatch.Drives()).Equals(box, StringComparison.OrdinalIgnoreCase), "a junction leads to the real folder: " + AccessWatch.RealPlace(link, AccessWatch.Drives()));
            Check(AccessWatch.RealPlace(link, []).StartsWith(@"\Device\HarddiskVolume", StringComparison.Ordinal), "without a letter: " + AccessWatch.RealPlace(link, []));

            var decoy = Path.Combine(box, "user", "current", "Documents", AccessWatch.DecoyName);
            AccessWatch.MakeDecoy(box);
            Check(File.Exists(decoy), "the decoy is made");
            File.WriteAllText(decoy, "the owner's own text");
            AccessWatch.MakeDecoy(box);
            Check(File.ReadAllText(decoy) == "the owner's own text", "a file with its name is not replaced");
            Directory.Delete(Path.Combine(box, "user", "current", "Documents"), recursive: true);
            Junction(Path.Combine(box, "user", "current", "Documents"), outside);
            AccessWatch.MakeDecoy(box);
            Check(!File.Exists(Path.Combine(outside, AccessWatch.DecoyName)), "no decoy behind a link");
        }
        finally
        {
            foreach (var made in new[] { link, Path.Combine(box, "a", "way-out"), Path.Combine(box, "user", "current", "Documents") })
                if (Directory.Exists(made) && new DirectoryInfo(made).Attributes.HasFlag(FileAttributes.ReparsePoint)) Directory.Delete(made);
            Directory.Delete(root, recursive: true);
        }
    }

    private static void Junction(string link, string target)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"") { UseShellExecute = false, RedirectStandardOutput = true })!;
        process.WaitForExit();
        if (process.ExitCode != 0) throw new InvalidOperationException("mklink failed");
    }

    // ---- the live log; the Application log, because reading the Security log needs administrator rights ----

    private static void Log()
    {
        Console.WriteLine("-- live log");
        using (var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, AccessWatch.Query(4660))))
            Check(reader.ReadEvent() is null, "Windows accepts the query");
        QueryWorks();

        const string source = ".NET Runtime"; // there on every computer with .NET; a new source would need administrator rights
        var mark = "PrivacyBox access-test " + Guid.NewGuid().ToString("N");
        var seen = new List<(string Text, DateTime Time, string? Thread)>();
        AccessWatch.Listener? listener = null;
        using var three = new CountdownEvent(3);
        listener = new AccessWatch.Listener("Application", $"*[System[Provider[@Name='{source}'] and EventID=1000]]", xml =>
        {
            if (!xml.Contains(mark)) return;
            lock (seen) seen.Add((xml, DateTime.UtcNow, Thread.CurrentThread.Name));
            if (three.CurrentCount == 1) listener!.Dispose(); // as when a report closes the vault
            three.Signal();
            throw new InvalidOperationException("the report failed");
        });
        for (var i = 0; i < 3; i++) EventLog.WriteEntry(source, $"{mark} {i} (a test, no error)", EventLogEntryType.Information, 1000);
        Check(three.Wait(TimeSpan.FromSeconds(10)), "events arrive, also after a report that failed");
        EventLog.WriteEntry(source, $"{mark} 3 (a test, no error)", EventLogEntryType.Information, 1000);
        Thread.Sleep(1500);
        lock (seen)
        {
            Check(seen.Count == 3, $"nothing after it was closed, by the report itself ({seen.Count} events)");
            Check(seen.All(s => s.Thread == "Private file watch"), "on its own thread");
            var delays = seen.Select(s => (s.Time - ((DateTime)XElement.Parse(s.Text).Descendants().First(e => e.Name.LocalName == "TimeCreated").Attribute("SystemTime")!).ToUniversalTime()).TotalMilliseconds).ToArray();
            Console.WriteLine($"       delay from event to report: {string.Join(", ", delays.Select(d => $"{d:0} ms"))}");
        }

        using var slow = new ManualResetEventSlim();
        using var began = new ManualResetEventSlim();
        var busy = new AccessWatch.Listener("Application", $"*[System[Provider[@Name='{source}'] and EventID=1000]]", xml => { began.Set(); slow.Wait(5000); });
        EventLog.WriteEntry(source, $"{mark} 4 (a test, no error)", EventLogEntryType.Information, 1000);
        Check(began.Wait(10_000), "a slow report begins");
        var clock = Stopwatch.StartNew();
        busy.Dispose();
        Check(clock.ElapsedMilliseconds < 500, $"closing does not wait for it ({clock.ElapsedMilliseconds} ms)");
        slow.Set();
    }

    /// <summary>The same kind of question as the real query, about an event that is in the System log now.</summary>
    private static void QueryWorks()
    {
        using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, "*[EventData[Data[@Name]]]") { ReverseDirection = true });
        while (reader.ReadEvent() is { } record)
            using (record)
            {
                var all = XElement.Parse(record.ToXml()).Descendants().Where(e => e.Name.LocalName == "Data" && (string?)e.Attribute("Name") is { Length: > 0 }).Select(e => (Name: (string)e.Attribute("Name")!, e.Value)).ToArray();
                if (all.Length < 2 || all.Any(d => d.Value.Length is 0 or > 100 || d.Value.Contains('\'') || d.Value.Contains('\n')) || all[0].Name == all[1].Name) continue;
                int Count(string value, string not) => Find($"*[System[EventID={record.Id} and EventRecordID={record.RecordId}] and EventData[(Data[@Name='{all[0].Name}']='nothing' or Data[@Name='{all[0].Name}']='{value}') and Data[@Name='{all[1].Name}']!='{not}']]");
                Check(Count(all[0].Value, "0x1") == 1 && Count("other", "0x1") == 0 && Count(all[0].Value, all[1].Value) == 0, $"a query of this form finds the right event and leaves out the right one (event {record.Id})");
                return;
            }
        Check(false, "no event to try the query on");
    }

    private static int Find(string query)
    {
        using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, query));
        var count = 0;
        while (reader.ReadEvent() is { } record)
        {
            record.Dispose();
            count++;
        }
        return count;
    }

    private static void NotElevated()
    {
        Console.WriteLine("-- without administrator rights");
        foreach (var (part, english) in new[] { (AccessWatch.FileSystem, "File System"), (AccessWatch.KernelObject, "Kernel Object") })
        {
            var id = part;
            var found = AuditLookupSubCategoryNameW(ref id, out var name);
            Check(found && (Marshal.PtrToStringUni(name) == english || System.Globalization.CultureInfo.InstalledUICulture.TwoLetterISOLanguageName != "en"), $"{part} is \"{Marshal.PtrToStringUni(name)}\"");
        }
        if (Environment.IsPrivilegedProcess) return;
        Check(Refused(() => AccessWatch.PolicyEnabled()), "the policy cannot be read, and that is said instead of guessed");
        using var watch = new AccessWatch(_ => { }, WindowsIdentity.GetCurrent().User!);
        Check(Refused(() => watch.VaultOpened(AppContext.BaseDirectory, AppContext.BaseDirectory)), "watching does not start silently broken");
        Check(!Directory.Exists(Path.Combine(AppContext.BaseDirectory, "user")), "and leaves nothing behind");
        static bool Refused(Action act)
        {
            try { act(); return false; }
            catch (UnauthorizedAccessException) { return true; }
        }
    }
}
// by_claude
