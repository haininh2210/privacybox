// by_claude
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// Reports each program that has or gets administrator rights while the vault is open, and the moment Windows asks the
/// user about one. It compares the list of processes many times a second: Windows gives that list in one call of about
/// 0.06 ms, while its process events come through event tracing, which passes them on only about once a second.
/// </summary>
internal sealed class ElevationWatch(Action<GuardEvent> report) : IDisposable
{
    /// <summary>
    /// How long after the question a program still counts as the answer to it. Windows starts the program right after the
    /// user answers, but a virus scanner may first read a large installer. Longer would let a program that merely comes
    /// along later pass for the approved one. For the same reason one question covers one program.
    /// </summary>
    internal static readonly TimeSpan AnswerWindow = TimeSpan.FromSeconds(5);

    /// <summary>One line of the process list. Stamp is never used twice until Windows restarts, unlike Pid, and a program has a higher one than whatever started it.</summary>
    internal readonly record struct Listed(int Pid, int ParentPid, long Stamp, string Name);

    /// <summary>What could be read about a program. Path is empty and User null when it could not, mostly because it has ended.</summary>
    internal sealed record Facts(string Path, SecurityIdentifier? User = null, int Session = 0, bool Elevated = false, bool PartOfWindows = false, bool AutoElevates = false);

    internal enum Standing { Before, Approved, WavedThrough, Silent }

    /// <summary>A program with administrator rights and everything that got them from it. Reported is used for silent ones only.</summary>
    internal sealed class Chain(Standing standing)
    {
        public Standing Standing => standing;
        public HashSet<string> Reported { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    internal readonly record struct Verdict(Standing Standing, GuardKind? Report, bool UsesAnswer = false);

    private static readonly string WindowsFolder = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string System32 = Path.Combine(WindowsFolder, "System32");
    private static readonly string ServiceHost = Path.Combine(System32, "svchost.exe");
    private static readonly string[] OwnFolders = [.. new[] { "PrivacyBox", "Sandboxie-Plus" }
        .Select(name => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), name) + @"\")];

    /// <summary>Parts of Windows that run or load whatever they are told to. The last lines elevate without a question, so they matter most.</summary>
    private static readonly HashSet<string> RunsAnything = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash.exe", "wsl.exe", "wt.exe",
        "conhost.exe", "openconsole.exe", "rundll32.exe", "regsvr32.exe", "regsvcs.exe", "regasm.exe", "msbuild.exe", "installutil.exe", "msiexec.exe",
        "wmic.exe", "reg.exe", "regedit.exe", "regini.exe", "schtasks.exe", "at.exe", "sc.exe", "net.exe", "net1.exe", "netsh.exe", "bitsadmin.exe",
        "certutil.exe", "forfiles.exe", "pcalua.exe", "control.exe", "hh.exe", "odbcconf.exe", "cmstp.exe", "explorer.exe", "runas.exe", "sudo.exe",
        "infdefaultinstall.exe", "mavinject.exe", "scriptrunner.exe", "wsmprovhost.exe", "scrcons.exe",
        "msdt.exe", "printui.exe", "wusa.exe", "iscsicpl.exe",
    };

    private readonly Lock _gate = new();
    private readonly string _askingProgram = Path.Combine(System32, "consent.exe");
    private readonly SecurityIdentifier _askingUser = new(WellKnownSidType.LocalSystemSid, null);
    private Round? _round;

    /// <summary>For tests, which cannot show the real question.</summary>
    internal ElevationWatch(Action<GuardEvent> report, string askingProgram, SecurityIdentifier askingUser) : this(report)
    {
        _askingProgram = askingProgram;
        _askingUser = askingUser;
    }

    /// <summary>Throws when Windows gives no usable list of processes, because the watch would then see nothing.</summary>
    public void Start()
    {
        lock (_gate) _round ??= new Round(report, new Ledger(_askingProgram, _askingUser));
    }

    /// <summary>Set when looking has failed many times in a row, so nothing is seen any more.</summary>
    public string? Problem
    {
        get { lock (_gate) return _round is { Failures: > 40 } ? "The list of running programs cannot be read." : null; }
    }

    /// <summary>Does not wait for a report that is being made right now; no other one follows it.</summary>
    public void Stop()
    {
        lock (_gate)
        {
            _round?.End();
            _round = null;
        }
    }

    public void Dispose() => Stop();

    /// <summary>What the rights of a new program mean. Parent is null when the program that started it has no administrator rights or is not known.</summary>
    internal static Verdict Judge(string program, bool byWindows, Chain? parent, bool asked)
    {
        var own = IsOwn(program);
        if (parent is { Standing: Standing.Before or Standing.Approved }) return new(parent.Standing, null);
        if (parent is null && asked)
            return new(byWindows ? Standing.WavedThrough : Standing.Approved, own ? null : GuardKind.ApprovedElevation, UsesAnswer: !byWindows);
        if (parent is null && (byWindows || own)) return new(Standing.WavedThrough, null);
        // Every console program brings a conhost.exe along. Beside a program that was just reported it says nothing new.
        var known = own || parent is { Standing: Standing.Silent }
            && (parent.Reported.Contains(program) || Path.GetFileName(program).Equals("conhost.exe", StringComparison.OrdinalIgnoreCase));
        return new(Standing.Silent, known ? null : GuardKind.SilentElevation);
    }

    /// <summary>Only administrators can write to these folders.</summary>
    private static bool IsOwn(string program) => OwnFolders.Any(folder => program.StartsWith(folder, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Does Windows give this program administrator rights by itself? Either its manifest says so, or a Windows service
    /// started it, such as Task Scheduler. A manifest does not say it of mmc.exe, which is on a list inside Windows.
    /// </summary>
    internal static bool IsByWindows(Facts program, string starter) =>
        program.PartOfWindows && !RunsAnything.Contains(Path.GetFileName(program.Path))
        && (program.AutoElevates || Path.GetFileName(program.Path).Equals("mmc.exe", StringComparison.OrdinalIgnoreCase)
            || starter.Equals(ServiceHost, StringComparison.OrdinalIgnoreCase));

    /// <summary>Accounts that people sign in with: of this computer or a domain, or of Microsoft Entra. Services and Windows' own parts have others.</summary>
    internal static bool IsPerson(SecurityIdentifier user) =>
        user.Value.StartsWith("S-1-5-21-", StringComparison.Ordinal) || user.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal);

    /// <summary>Keeps track of who started whom and decides what to report. It asks Windows only through read, so tests can make programs up.</summary>
    internal sealed class Ledger(string askingProgram, SecurityIdentifier askingUser)
    {
        private sealed record Known(Listed Listed, Facts Facts, Chain? Chain);
        private sealed class Question(Listed asking) { public Listed Asking => asking; public DateTime? Closed { get; set; } } // null while it is on the screen

        private readonly Dictionary<int, Known> _programs = [];
        private readonly List<Question> _questions = [];

        /// <summary>Before is true for the programs that were there when the watch began. Publisher is still empty in the events.</summary>
        public IEnumerable<GuardEvent> Next(IReadOnlyList<Listed> started, IReadOnlyList<(int Pid, long Stamp)> ended, bool before, DateTime now, Func<Listed, Facts> read)
        {
            foreach (var listed in started)
            {
                // Any program may start consent.exe or call itself that. Only the one Windows itself starts asks a question.
                if (!listed.Name.Equals(Path.GetFileName(askingProgram), StringComparison.OrdinalIgnoreCase)) continue;
                var facts = read(listed);
                if (!facts.Path.Equals(askingProgram, StringComparison.OrdinalIgnoreCase) || facts.User != askingUser) continue;
                _questions.Add(new Question(listed));
                yield return new GuardEvent(GuardKind.UacPrompt, now.ToLocalTime(), "", "", listed.Pid, "Windows is asking whether a program may have administrator rights");
            }
            foreach (var question in _questions)
                if (question.Closed is null && ended.Contains((question.Asking.Pid, question.Asking.Stamp))) question.Closed = now;
            _questions.RemoveAll(question => question.Closed is { } closed && now - closed > AnswerWindow);

            var already = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var listed in started.OrderBy(p => p.Stamp)) // whoever started a program comes before it
            {
                var facts = read(listed);
                // A process id is used again after its program ends. A later program cannot have started this one.
                var starter = _programs.TryGetValue(listed.ParentPid, out var found) && found.Listed.Stamp < listed.Stamp ? found : null;
                var parent = starter?.Chain;
                // Of a program that ended too soon to be read, only its rights are certain: they are those of its parent.
                var elevated = facts.User is null ? parent is not null : facts.Elevated && facts.Session != 0 && IsPerson(facts.User);
                if (!elevated)
                {
                    _programs[listed.Pid] = new Known(listed, facts, null);
                    continue;
                }
                var program = facts.Path.Length > 0 ? facts.Path : listed.Name;
                var byWindows = IsByWindows(facts, starter?.Facts.Path ?? "");
                var question = _questions.FirstOrDefault();
                var verdict = before ? new(Standing.Before, !byWindows && !IsOwn(program) && already.Add(program) ? GuardKind.AlreadyElevated : null)
                    : Judge(program, byWindows, parent, question is not null);
                if (verdict.UsesAnswer) _questions.Remove(question!);
                var chain = parent is not null && parent.Standing == verdict.Standing ? parent : new Chain(verdict.Standing);
                _programs[listed.Pid] = new Known(listed, facts, chain);
                if (verdict.Report is not { } kind) continue;
                chain.Reported.Add(program);
                yield return new GuardEvent(kind, now.ToLocalTime(), facts.Path, "", listed.Pid, Explain(listed, facts, starter, before && byWindows));
            }
            // Only now, because a program that just ended may have started one of the new ones.
            foreach (var (pid, stamp) in ended)
                if (_programs.TryGetValue(pid, out var gone) && gone.Listed.Stamp == stamp) _programs.Remove(pid);
        }

        private static string Explain(Listed listed, Facts facts, Known? starter, bool ownPartOfWindows)
        {
            if (ownPartOfWindows) return "A part of Windows, which gives it administrator rights by itself";
            var text = starter is null ? "The program that started it has already ended"
                : "Started by " + (starter.Facts.Path.Length > 0 ? starter.Facts.Path : starter.Listed.Name)
                    + (starter.Chain is { Standing: Standing.WavedThrough } ? ", which can have administrator rights without a question" : "");
            return facts.Path.Length > 0 ? text : $"{text}; its name is {listed.Name}, its file is not known";
        }
    }

    /// <summary>From one Start to its Stop. Each has its own state, because after Stop the old thread may still be inside report.</summary>
    private sealed class Round
    {
        // A signature check reads the whole file. A program on a slow disk or network is reported without it rather than late.
        private const int SignatureMilliseconds = 3000;
        private readonly Action<GuardEvent> _report;
        private readonly Ledger _ledger;
        private readonly ProcessList _list = new();
        private readonly ManualResetEvent _end = new(false);
        private readonly List<(GuardEvent Event, Task<string?> Publisher, long Until)> _checking = [];

        public Round(Action<GuardEvent> report, Ledger ledger)
        {
            _report = report;
            _ledger = ledger;
            // Above normal, so that a computer busy with other work does not hold up the report of a question.
            new Thread(Watch) { IsBackground = true, Name = "Elevation watch", Priority = ThreadPriority.AboveNormal }.Start();
        }

        private int _failures;
        public int Failures => Volatile.Read(ref _failures);

        public void End() => _end.Set();

        private void Watch()
        {
            var failures = 0;
            for (var first = true; ; first = false)
            {
                try
                {
                    if (!first) _list.Refresh();
                    if (failures > 0) Volatile.Write(ref _failures, failures = 0);
                    if (_list.Started.Count + _list.Ended.Count > 0)
                        foreach (var seen in _ledger.Next(_list.Started, _list.Ended, first, DateTime.UtcNow, _list.Read))
                            if (seen.Program.Length == 0) Report(seen);
                            else _checking.Add((seen, Task.Run(() => PublisherOf(seen.Program)), Environment.TickCount64 + SignatureMilliseconds));
                    for (var i = _checking.Count - 1; i >= 0; i--)
                    {
                        var (seen, publisher, until) = _checking[i];
                        if (!publisher.IsCompleted && Environment.TickCount64 < until) continue;
                        _checking.RemoveAt(i);
                        Report(seen with { Publisher = publisher.IsCompletedSuccessfully ? publisher.Result ?? "" : "" });
                    }
                }
                catch (Exception) { Volatile.Write(ref _failures, ++failures); } // must not end the service, which holds the vault open; the next look follows at once
                if (_end.WaitOne(_list.Interval)) return;
            }
        }

        /// <summary>Not over the network: the service would sign in to whatever computer the path names.</summary>
        private static string? PublisherOf(string path) => path.StartsWith(@"\\", StringComparison.Ordinal) ? null : Signature.Publisher(path);

        private void Report(GuardEvent seen)
        {
            if (_end.WaitOne(0)) return;
            try { _report(seen); }
            catch (Exception) { } // the receiver's own trouble
        }
    }

    /// <summary>The running processes, and what has changed since the last look.</summary>
    internal sealed class ProcessList
    {
        /// <summary>Where the fields are in one entry, on 64-bit Windows, and how often to look at a list that takes this long to make.</summary>
        private sealed record Layout(int Kind, int Pid, int ParentPid, int Stamp, int Name, int Interval);

        // The short list exists since Windows 11 build 26100.4770; its stamp is a sequence number. The old one also describes
        // every thread, which takes Windows 80 times as long; its stamp is the time the process was created.
        private static readonly Layout Short = new(252, 8, 16, 24, 32, 50), Full = new(5, 80, 88, 32, 56, 250);
        private const int QueryLimited = 0x1000, TokenQuery = 8, TokenSessionId = 12, TokenElevation = 20, TooSmall = unchecked((int)0xC0000004);

        [DllImport("ntdll")] private static extern int NtQuerySystemInformation(int kind, byte[] data, int size, out int needed);
        [DllImport("ntdll")] private static extern int NtQueryInformationProcess(SafeProcessHandle process, int kind, out long data, int size, out int needed);
        [DllImport("kernel32")] private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32")] private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long ended, out long kernel, out long user);
        [DllImport("kernel32", CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, int native, [Out] char[] path, ref int size);
        [DllImport("kernel32", CharSet = CharSet.Unicode)] private static extern int QueryDosDeviceW(string drive, [Out] char[] device, int size);
        [DllImport("advapi32")] private static extern bool OpenProcessToken(SafeProcessHandle process, int access, out SafeAccessTokenHandle token);
        [DllImport("advapi32")] private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out int data, int size, out int needed);
        [DllImport("sfc", CharSet = CharSet.Unicode)] private static extern bool SfcIsFileProtected(IntPtr alwaysZero, string path);

        private readonly Dictionary<int, (long Stamp, int Look)> _running = [];
        private readonly char[] _text = new char[32768];
        private readonly Layout _layout;
        private byte[] _data = Buffer(1 << 17);
        private int _look;

        public List<Listed> Started { get; } = [];
        public List<(int Pid, long Stamp)> Ended { get; } = [];
        public int Interval => _layout.Interval;

        /// <summary>Takes the first look: Started then has every process.</summary>
        public ProcessList(bool fullOnly = false)
        {
            _layout = Short;
            if (!fullOnly && HasThisProcess()) return;
            _layout = Full;
            if (!HasThisProcess()) throw new InvalidOperationException("Windows does not give the list of running programs.");
        }

        /// <summary>Windows may change these lists. If this process is in it as it should be, the layout is still right.</summary>
        private bool HasThisProcess()
        {
            try
            {
                _running.Clear();
                Refresh();
                return Started.Any(p => p.Pid == Environment.ProcessId && p.Name.Equals(Path.GetFileName(Environment.ProcessPath), StringComparison.OrdinalIgnoreCase));
            }
            catch (Exception e) when (e is InvalidOperationException or ArgumentException) { return false; }
        }

        public void Refresh()
        {
            Started.Clear();
            Ended.Clear();
            int error;
            while ((error = NtQuerySystemInformation(_layout.Kind, _data, _data.Length, out var needed)) == TooSmall)
                _data = Buffer(Math.Max(needed, _data.Length) * 5 / 4);
            if (error != 0) throw new InvalidOperationException($"The list of running programs is not available (code 0x{error:X8}).");

            _look++;
            var count = 0;
            for (int at = 0, next = -1; next != 0; at += next)
            {
                next = BitConverter.ToInt32(_data, at);
                var pid = (int)BitConverter.ToInt64(_data, at + _layout.Pid);
                var stamp = BitConverter.ToInt64(_data, at + _layout.Stamp);
                count++;
                var known = _running.TryGetValue(pid, out var old);
                _running[pid] = (stamp, _look);
                if (known && old.Stamp == stamp) continue;
                if (known) Ended.Add((pid, old.Stamp));
                Started.Add(new Listed(pid, (int)BitConverter.ToInt64(_data, at + _layout.ParentPid), stamp, NameAt(at + _layout.Name)));
            }
            if (_running.Count == count) return;
            foreach (var (pid, (stamp, look)) in _running)
                if (look != _look)
                {
                    Ended.Add((pid, stamp));
                    _running.Remove(pid);
                }
        }

        /// <summary>A UNICODE_STRING: a length in bytes, then a pointer to text further on in the same buffer.</summary>
        private string NameAt(int at)
        {
            var start = BitConverter.ToInt64(_data, at + 8) - Marshal.UnsafeAddrOfPinnedArrayElement(_data, 0);
            var length = BitConverter.ToUInt16(_data, at);
            return length == 0 ? "" : Encoding.Unicode.GetString(_data, checked((int)start), length);
        }

        private static byte[] Buffer(int size) => GC.AllocateUninitializedArray<byte>(size, pinned: true);

        public Facts Read(Listed listed)
        {
            using var process = OpenProcess(QueryLimited, false, listed.Pid);
            if (process.IsInvalid || !IsStill(process, listed.Stamp)) return new Facts("");
            var path = PathOf(process);
            var opened = OpenProcessToken(process, TokenQuery, out var token);
            using (token)
            {
                if (!opened || !GetTokenInformation(token, TokenElevation, out var elevated, 4, out _) || !GetTokenInformation(token, TokenSessionId, out var session, 4, out _))
                    return new Facts(path);
                try
                {
                    using var identity = new WindowsIdentity(token.DangerousGetHandle());
                    var ofWindows = elevated != 0 && session != 0 && IsPartOfWindows(path);
                    return new Facts(path, identity.User, session, elevated != 0, ofWindows, ofWindows && SaysAutoElevate(path));
                }
                catch (Exception e) when (e is ArgumentException or System.Security.SecurityException or UnauthorizedAccessException) { return new Facts(path); }
            }
        }

        /// <summary>Is it the process from the list, and not a newer one with the same id?</summary>
        private bool IsStill(SafeProcessHandle process, long stamp)
        {
            const int sequenceNumber = 92;
            return _layout == Short
                ? NtQueryInformationProcess(process, sequenceNumber, out var number, 8, out _) == 0 && number == stamp
                : GetProcessTimes(process, out var created, out _, out _, out _) && created == stamp;
        }

        private string PathOf(SafeProcessHandle process)
        {
            var size = _text.Length;
            if (QueryFullProcessImageNameW(process, 0, _text, ref size)) return new string(_text, 0, size);
            // Of a process that has ended, Windows still tells the path with the device in place of the drive letter.
            size = _text.Length;
            if (!QueryFullProcessImageNameW(process, 1, _text, ref size)) return "";
            var path = new string(_text, 0, size);
            foreach (var drive in Environment.GetLogicalDrives())
            {
                if (QueryDosDeviceW(drive[..2], _text, _text.Length) == 0) continue;
                var device = new string(_text, 0, Array.IndexOf(_text, '\0')) + @"\";
                if (path.StartsWith(device, StringComparison.OrdinalIgnoreCase)) return drive + path[device.Length..];
            }
            return "";
        }

        /// <summary>
        /// In one of the folders Windows elevates from, and a file only the Windows installer can change. This stands for the
        /// signature: most Windows files carry none themselves but are listed in a signed catalog, which Signature does not read.
        /// </summary>
        internal static bool IsPartOfWindows(string path) =>
            Path.GetDirectoryName(path) is { } folder
            && (folder.Equals(System32, StringComparison.OrdinalIgnoreCase) || folder.Equals(WindowsFolder, StringComparison.OrdinalIgnoreCase)
                || folder.Equals(Path.Combine(WindowsFolder, "SysWOW64"), StringComparison.OrdinalIgnoreCase))
            && SfcIsFileProtected(0, path);

        /// <summary>The manifest inside the file has autoElevate set to true.</summary>
        internal static bool SaysAutoElevate(string path)
        {
            try
            {
                var file = File.ReadAllBytes(path).AsSpan();
                var at = file.IndexOf("autoElevate"u8);
                if (at < 0) return false;
                var text = Encoding.ASCII.GetString(file.Slice(at, Math.Min(200, file.Length - at)));
                return text[(text.IndexOf('>') + 1)..].TrimStart().StartsWith("true", StringComparison.Ordinal);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        }
    }
}
// by_claude
