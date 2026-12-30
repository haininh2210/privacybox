// by_claude
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Xml.Linq;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// The real class with real auditing, run as administrator. It works in a folder of its own and on a copy of itself,
/// never on the vault. The audit policy is written to the log first and put back at the end, by a timer if need be.
/// </summary>
internal static class ElevatedTest
{
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool GetFileSecurityW(string file, int what, byte[] descriptor, int length, out int needed);
    [DllImport("advapi32", SetLastError = true)] private static extern bool GetKernelObjectSecurity(SafeProcessHandle handle, int what, byte[] descriptor, int length, out int needed);

    private sealed record Seen(GuardEvent Event, DateTime At);
    private sealed record Copy(string Name, Process Process, Task<string> Output);

    private static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "pb-access-test");
    private static readonly string Programs = Path.Combine(Root, "programs"), Exempt = Path.Combine(Root, "sandbox"), Box = Path.Combine(Root, "vault", "box"), Keys = Path.Combine(Root, "vault", "keys");
    private static readonly Guid Handles = new("0cce9223-69ae-11d9-bed3-505054503030");
    private static readonly Guid[] Parts = [AccessWatch.FileSystem, AccessWatch.KernelObject, Handles];
    private static readonly Stopwatch Clock = Stopwatch.StartNew();
    private static readonly Lock Gate = new();
    private static readonly ConcurrentQueue<Seen> Reports = new();
    private static readonly ConcurrentBag<Process> Started = [];
    private static uint[] _before = [];
    private static AccessWatch? _watch;
    private static StreamWriter? _log;
    private static int _failed, _cleaned;

    public static int Run(string file)
    {
        if (!Environment.IsPrivilegedProcess) { Console.Error.WriteLine("Run this as administrator."); return 2; }
        if (Path.Exists(Root)) { Console.Error.WriteLine($"{Root} is there already. Delete it first."); return 2; }
        _log = new StreamWriter(Path.GetFullPath(file)) { AutoFlush = true };
        Write($"started {DateTime.Now:s} as {WindowsIdentity.GetCurrent().Name}, Windows {Environment.OSVersion.Version}");
        _before = [.. Parts.Select(AccessWatch.ReadPolicy)];
        for (var i = 0; i < Parts.Length; i++)
            Write($"audit policy before: {{{Parts[i]}}} = {_before[i]}. To put it back by hand: auditpol /set /subcategory:{{{Parts[i]}}} /success:{OnOff(_before[i] & 1)} /failure:{OnOff(_before[i] & 2)}");
        using var limit = new System.Threading.Timer(_ =>
        {
            Write("FAILED: not finished after 36 seconds");
            CleanUp();
            Environment.Exit(3);
        }, null, 36_000, Timeout.Infinite);
        try { Test(); }
        catch (Exception e) { Expect(false, "the test itself: " + e); }
        CleanUp();
        Write($"{(_failed == 0 ? "ALL AS EXPECTED" : _failed + " FAILED")}, {Clock.Elapsed.TotalSeconds:0.0} s");
        return _failed == 0 ? 0 : 1;
    }

    private static string OnOff(uint set) => set != 0 ? "enable" : "disable";

    private static void Write(string text)
    {
        lock (Gate)
        {
            _log!.WriteLine($"{Clock.Elapsed.TotalSeconds,6:0.00}  {text}");
            Console.WriteLine(text);
        }
    }

    private static void Expect(bool ok, string what)
    {
        if (!ok) _failed++;
        Write($"{(ok ? "ok    " : "FAILED")} {what}");
    }

    private static void Test()
    {
        MakeFolders();
        var letter = Path.Combine(Box, "user", "current", "Documents", "letter.txt");
        string deep = Path.Combine(Box, "drive", "C", "a", "b", "data.bin"), key = Path.Combine(Keys, "account.bin"), low = Path.Combine(Box, "low.txt"), late = Path.Combine(Box, "late.txt"), other = Path.Combine(Box, "other.txt");
        foreach (var file in new[] { letter, deep, key, low, late, other })
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, "nothing private");
        }
        Run("icacls.exe", $"\"{low}\" /setintegritylevel L");

        AccessWatch.EnablePolicy();
        Expect(AccessWatch.PolicyEnabled(), "EnablePolicy, then PolicyEnabled");
        for (var i = 0; i < Parts.Length; i++) Expect(AccessWatch.ReadPolicy(Parts[i]) == (i < 2 ? _before[i] | 1 : _before[i]), $"{{{Parts[i]}}} is now {AccessWatch.ReadPolicy(Parts[i])}, nothing else was switched");
        Write("auditpol says: " + Run("auditpol.exe", $"/get /subcategory:{string.Join(',', Parts.Select(p => $"{{{p}}}"))} /r").ReplaceLineEndings(" / "));

        using var raw = Raw();
        // The stand-ins: this program is the service, and a copy of it in another folder is Sandboxie's.
        Setup.ProgramFolder = Path.Combine(Root, "no-such-folder");
        Sandbox.Folder = Exempt;
        var app = Start("private-app", "wait", "60").Process;
        app.StandardOutput.ReadLine();
        var first = true;
        _watch = new AccessWatch(e =>
        {
            Reports.Enqueue(new Seen(e, DateTime.UtcNow));
            Write($"REPORT {e.Detail} | {e.Program} | pid {e.Pid} | publisher '{e.Publisher}' | event {e.Time:HH:mm:ss.fff}");
            if (!first) return;
            first = false;
            throw new InvalidOperationException("a report that fails, on purpose");
        }, new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null));

        var (fileLabel, appLabel) = (Label(low), Label(app.SafeHandle));
        var clock = Stopwatch.StartNew();
        _watch.VaultOpened(Box, Keys);
        Write($"VaultOpened took {clock.ElapsedMilliseconds} ms");
        _watch.ProtectProcess(app.SafeHandle);
        Write("audit entries of a file: " + new FileInfo(deep).GetAccessControl(AccessControlSections.Audit).GetSecurityDescriptorSddlForm(AccessControlSections.Audit));
        Expect(fileLabel.Length > 20 && Label(low).SequenceEqual(fileLabel), "a file's integrity label is still there");
        Expect(Label(app.SafeHandle).SequenceEqual(appLabel), "the private app's integrity label is still there");
        // An entry for somebody else, as the entries are for the private account.
        var foreign = new FileSecurity();
        foreign.SetAuditRuleProtection(true, false);
        foreign.AddAuditRule(new FileSystemAuditRule(new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null), FileSystemRights.ReadData, AuditFlags.Success));
        new FileInfo(other).SetAccessControl(foreign);
        // Made after the vault was opened, with an access list of its own, as Sandboxie makes files.
        File.Delete(late);
        var own = new FileSecurity();
        own.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        using (var file = new FileInfo(late).Create(FileMode.CreateNew, FileSystemRights.WriteData, FileShare.None, 4096, FileOptions.None, own)) file.WriteByte(1);

        Write("---- what must stay silent");
        File.ReadAllText(letter); // as the service
        var pid = app.Id.ToString(CultureInfo.InvariantCulture);
        Copy[] quiet =
        [
            Start("SbieSvc", "read", letter, Exempt), Start("list-only", "list", Box), Start("query-only", "query", pid), Start("not-named", "read", other),
        ];
        foreach (var copy in quiet) Expect(Finish(copy).Ok, $"{copy.Name} could do it");
        Thread.Sleep(2500);
        Expect(Reports.IsEmpty, "no report");

        Write("---- what must be reported");
        var decoy = Path.Combine(Box, "user", "current", "Documents", AccessWatch.DecoyName);
        const string opened = "Opened private files", memory = "Read the memory of a private app";
        (Copy Copy, string Detail)[] loud =
        [
            (Start("intruder-file", "read", letter), opened), (Start("intruder-deep", "read", deep), opened), (Start("intruder-key", "read", key), opened),
            (Start("intruder-late", "read", late), opened), (Start("intruder-decoy", "read", decoy), "Opened the decoy among the private files"),
            (Start("intruder-memory", "memory", pid), memory), (Start("intruder-handles", "handles", pid), "Took over files or connections of a private app"),
        ];
        foreach (var (copy, detail) in loud) Judge(copy, detail);
        Finish(Start("intruder-file", "read", deep));

        // Through Windows file sharing the reader is the System process. This computer may have the C$ share switched off.
        var share = Start("intruder-share", "read", @"\\localhost\C$" + letter[2..]);
        if (Finish(share).Ok) Expect(Wait(s => s.Event is { Program: "", Pid: 4 }) is not null, @"a file read through \\localhost\C$ is reported");
        else Write(@"not tested: \\localhost\C$ cannot be read here: " + Finish(share).Text);
        Expect(Reports.Count(s => s.Event.Program.EndsWith("intruder-file.exe", StringComparison.OrdinalIgnoreCase)) == 1, "a program that comes back is reported once");

        if (!Reports.Any(s => s.Event.Program.EndsWith("intruder-memory.exe", StringComparison.OrdinalIgnoreCase)))
        {
            AccessWatch.WritePolicy(Handles, _before[2] | 1);
            Write("Handle Manipulation switched on for another try");
            Judge(Start("intruder-memory-again", "memory", pid), memory);
        }

        Write("---- closing");
        clock.Restart();
        _watch.VaultClosing();
        Expect(clock.ElapsedMilliseconds < 500, $"VaultClosing took {clock.ElapsedMilliseconds} ms");
        var count = Reports.Count;
        Finish(Start("intruder-after", "read", letter));
        Thread.Sleep(1000);
        Expect(Reports.Count == count, "no report after closing");
        try
        {
            Directory.Delete(Path.Combine(Root, "vault"), recursive: true);
            Expect(true, "nothing holds the folders open");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Expect(false, "the folders are still in use: " + e.Message); }
        CountAll();
    }

    private static void Judge(Copy copy, string detail)
    {
        var (ok, text) = Finish(copy);
        if (!ok) { Expect(false, $"{copy.Name} could not do it: {text}"); return; }
        var report = Wait(s => s.Event.Program.Equals(Path.Combine(Programs, copy.Name + ".exe"), StringComparison.OrdinalIgnoreCase));
        if (report is null) { Expect(false, $"{copy.Name}: no report"); return; }
        var delay = report.At - DateTime.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
        Expect(report.Event.Detail == detail && report.Event.Pid == copy.Process.Id, $"{copy.Name}: '{report.Event.Detail}', {delay.TotalMilliseconds:0} ms after the access");
    }

    private static Seen? Wait(Func<Seen, bool> which)
    {
        for (var i = 0; i < 40; i++)
        {
            if (Reports.FirstOrDefault(which) is { } found) return found;
            Thread.Sleep(100);
        }
        return null;
    }

    /// <summary>Text is the time of the access, or what went wrong.</summary>
    private static (bool Ok, string Text) Finish(Copy copy)
    {
        if (!copy.Process.WaitForExit(8000)) return (false, "it hangs");
        var parts = copy.Output.Result.Trim().Split('|');
        return parts is [var time, "ok"] ? (true, time) : (false, parts[^1]);
    }

    private static Copy Start(string name, string role, string target, string? folder = null)
    {
        var exe = Path.Combine(folder ?? Programs, name + ".exe");
        if (!File.Exists(exe)) File.Copy(Path.Combine(folder ?? Programs, "access-test.exe"), exe);
        var process = Process.Start(new ProcessStartInfo(exe, [role, target]) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        Started.Add(process);
        return new Copy(name, process, role == "wait" ? Task.FromResult("") : process.StandardOutput.ReadToEndAsync());
    }

    private static string Run(string tool, string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, tool), arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return output.Trim();
    }

    private static void MakeFolders()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(who, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        security.CreateDirectory(Root);
        // The programs in it run as administrator, so nobody else may have made it in the meantime.
        if (!new DirectoryInfo(Root).GetAccessControl().AreAccessRulesProtected || Directory.EnumerateFileSystemEntries(Root).Any()) throw new InvalidOperationException($"{Root} was made by someone else.");
        foreach (var folder in new[] { Programs, Exempt, Box, Keys }) Directory.CreateDirectory(folder);
        foreach (var folder in new[] { Programs, Exempt })
            foreach (var file in Directory.GetFiles(AppContext.BaseDirectory).Where(f => Path.GetExtension(f) is ".exe" or ".dll" or ".json")) File.Copy(file, Path.Combine(folder, Path.GetFileName(file)));
    }

    private static byte[] Label(string file)
    {
        const int label = 0x10;
        var bytes = new byte[1024];
        Native.Check(GetFileSecurityW(file, label, bytes, bytes.Length, out var length));
        return bytes[..length];
    }

    private static byte[] Label(SafeProcessHandle process)
    {
        const int label = 0x10;
        var bytes = new byte[1024];
        Native.Check(GetKernelObjectSecurity(process, label, bytes, bytes.Length, out var length));
        return bytes[..length];
    }

    /// <summary>Everything Windows logs about the test's own folder, also what the class does not ask for.</summary>
    private static EventLogWatcher Raw()
    {
        var raw = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, "*[System[EventID=4656 or EventID=4658 or EventID=4663 or EventID=4690 or EventID=4719 or EventID=4907 or EventID=1101]]"));
        raw.EventRecordWritten += (_, e) =>
        {
            try
            {
                using var record = e.EventRecord;
                if (record?.ToXml() is not { } xml || !(xml.Contains("pb-access-test", StringComparison.OrdinalIgnoreCase) || record.Id is 4719 or 1101)) return;
                Write($"event {record.Id}, {(DateTime.Now - record.TimeCreated!.Value).TotalMilliseconds:0} ms old: {string.Join("; ", XElement.Parse(xml).Descendants().Where(d => d.Name.LocalName == "Data").Select(d => $"{(string?)d.Attribute("Name")}={d.Value.ReplaceLineEndings(" ").Replace("\t", "")}"))}");
            }
            catch (Exception x) { Write("raw event: " + x.Message); }
        };
        raw.Enabled = true;
        return raw;
    }

    /// <summary>How much the two kinds of auditing add to the log on this computer, and because of whom.</summary>
    private static void CountAll()
    {
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, $"*[System[EventID=4663 and TimeCreated[timediff(@SystemTime) <= {Clock.ElapsedMilliseconds}]]]"));
        var others = new Dictionary<string, int>();
        var own = 0;
        while (reader.ReadEvent() is { } record)
            using (record)
            {
                var xml = record.ToXml();
                if (xml.Contains("pb-access-test", StringComparison.OrdinalIgnoreCase)) own++;
                else if (AccessWatch.Parse(xml, []) is { } access) others[$"{access.Type} by {access.Program}"] = others.GetValueOrDefault($"{access.Type} by {access.Program}") + 1;
            }
        Write($"4663 events in {Clock.Elapsed.TotalSeconds:0} s: {own} of this test, {others.Values.Sum()} others{string.Concat(others.OrderByDescending(o => o.Value).Take(10).Select(o => $"; {o.Value} {o.Key}"))}");
    }

    private static void CleanUp()
    {
        if (Interlocked.Exchange(ref _cleaned, 1) != 0) return;
        Attempt("stop watching", () => _watch?.Dispose());
        foreach (var process in Started) Attempt("stop a copy", () => { if (!process.HasExited) { process.Kill(); process.WaitForExit(2000); } });
        for (var i = 0; i < Parts.Length; i++) { var n = i; Attempt("put the audit policy back", () => AccessWatch.WritePolicy(Parts[n], _before[n])); }
        Attempt("check the audit policy", () => Expect(Parts.Select(AccessWatch.ReadPolicy).SequenceEqual(_before), "the audit policy is as it was"));
        Attempt("delete the folder", () =>
        {
            for (var i = 0; Directory.Exists(Root); i++)
                try { Directory.Delete(Root, recursive: true); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException && i < 20) { Thread.Sleep(100); }
            Expect(!Directory.Exists(Root), "the test's folder is gone");
        });
    }

    private static void Attempt(string what, Action act)
    {
        try { act(); }
        catch (Exception e) { Expect(false, $"{what}: {e.Message}"); }
    }
}
// by_claude
