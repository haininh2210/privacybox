// by_claude
// Tests ElevationWatch. Without arguments: everything that needs no administrator rights, in under a minute.
// "elevated <logfile>", to be started with administrator rights: watches for 40 seconds, writes what it sees and ends.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using PrivacyBox;
using static PrivacyBox.ElevationWatch;

internal static class ElevationTest
{
    [DllImport("kernel32")] private static extern bool QueryProcessCycleTime(IntPtr process, out ulong cycles);
    [DllImport("kernel32")] private static extern bool QueryThreadCycleTime(IntPtr thread, out ulong cycles);

    private const string W = @"C:\Windows\System32\", Asking = W + "consent.exe";
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null), User = new("S-1-5-21-1-2-3-1001"), Me = WindowsIdentity.GetCurrent().User!;
    private static readonly string Ping = W + "PING.EXE";
    private static int _failed;

    private static int Main(string[] args)
    {
        if (args is ["elevated", var log]) return Elevated(log);
        Logic();
        Windows();
        Watching();
        Cost();
        Console.WriteLine(_failed == 0 ? "\nALL PASSED" : $"\n{_failed} FAILED");
        return _failed;
    }

    private static void Check(string what, bool ok, string got = "")
    {
        if (!ok) _failed++;
        Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {what}{(got.Length > 0 ? "  -> " + got : "")}");
    }

    // ---- made-up programs ----

    private sealed class World
    {
        public readonly Ledger Ledger = new(Asking, System);
        private readonly Dictionary<(int, long), Facts> _facts = [];
        private readonly List<Listed> _started = [];
        private readonly List<(int, long)> _ended = [];
        private long _stamp = 100;
        public DateTime Now = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public string LastDetail = "";

        public long Add(int pid, int parent, Facts? facts, string name = "")
        {
            _facts[(pid, ++_stamp)] = facts ?? new Facts("");
            _started.Add(new Listed(pid, parent, _stamp, name.Length > 0 ? name : Path.GetFileName(facts!.Path)));
            return _stamp;
        }

        public void End(int pid, long stamp) => _ended.Add((pid, stamp));

        /// <summary>One look at the process list; the result reads like "Silent evil.exe, Approved setup.exe".</summary>
        public string Look(bool before = false, double seconds = 0.05, bool shuffle = false)
        {
            Now += TimeSpan.FromSeconds(seconds);
            if (shuffle) _started.Reverse();
            var seen = Ledger.Next(_started, _ended, before, Now, l => _facts[(l.Pid, l.Stamp)]).ToList();
            _started.Clear();
            _ended.Clear();
            if (seen.Count > 0) LastDetail = seen[^1].Detail;
            return string.Join(", ", seen.Select(e => e.Kind.ToString().Replace("Elevation", "").Replace("Elevated", "") + (e.Kind == GuardKind.UacPrompt ? "" : " " + (e.Program.Length > 0 ? Path.GetFileName(e.Program) : "?"))));
        }
    }

    private static Facts Normal(string path) => new(path, User, 1);
    private static Facts Admin(string path) => new(path, User, 1, true);
    private static Facts Part(string name, bool auto = false) => new(W + name, User, 1, true, true, auto);
    private static Facts Service(string path, int session = 0) => new(path, System, session, true);
    private const string Setup = @"C:\Users\u\Downloads\setup.exe", Evil = @"C:\Users\u\AppData\Local\Temp\evil.exe";

    /// <summary>explorer.exe is 10, the Windows service host 20.</summary>
    private static World Desktop(params (int Pid, int Parent, Facts Facts)[] more)
    {
        var world = new World();
        world.Add(20, 4, Service(W + "svchost.exe"));
        world.Add(10, 9, Normal(@"C:\Windows\explorer.exe"));
        foreach (var (pid, parent, facts) in more) world.Add(pid, parent, facts);
        return world;
    }

    private static void Expect(string what, string got, string expected) => Check(what, got == expected, got == expected ? "" : $"got \"{got}\", expected \"{expected}\"");

    private static World Asked(out long consent)
    {
        var world = Desktop();
        world.Look(before: true);
        consent = world.Add(50, 20, Service(Asking, 1));
        Expect("  question", world.Look(), "UacPrompt");
        return world;
    }

    private static void Logic()
    {
        Console.WriteLine("Decisions, with made-up programs");
        var w = Desktop((30, 10, Admin(@"C:\Tools\term.exe")), (31, 30, Admin(@"C:\Tools\git.exe")), (32, 30, Admin(@"C:\Tools\git.exe")), (33, 20, Part("taskhostw.exe")),
            (34, 9, Service(W + "winlogon.exe", 1)), (35, 10, Admin(@"C:\Program Files\PrivacyBox\PrivacyBox.exe")));
        Expect("there before: each program once, no services, not our own", w.Look(before: true), "Already term.exe, Already git.exe");
        w.Add(40, 30, Admin(W + "cmd.exe")); w.Add(41, 40, Admin(Evil));
        Expect("started by one that was there before", w.Look(), "");
        w.Add(42, 10, Normal(Evil)); w.Add(43, 20, Service(Evil)); w.Add(44, 20, Service(Evil, 1)); w.Add(45, 20, new Facts(Evil, User, 0, true));
        w.Add(46, 20, new Facts(W + "dwm.exe", new("S-1-5-90-0-1"), 1, true)); w.Add(47, 20, new Facts(W + "fontdrvhost.exe", new("S-1-5-96-0-1"), 1, true));
        w.Add(48, 20, new Facts(Evil, new(WellKnownSidType.LocalServiceSid, null), 1, true)); w.Add(49, 10, null, "gone.exe");
        Expect("no rights, SYSTEM, session 0, DWM, UMFD, LOCAL SERVICE, unreadable", w.Look(), "");

        w = Asked(out var consent);
        w.End(50, consent); w.Look(seconds: 8);
        w.Add(60, 10, Admin(Setup));
        Expect("question, then the program 1 s later", w.Look(seconds: 1), "Approved setup.exe");
        Expect("  detail", w.LastDetail, @"Started by C:\Windows\explorer.exe");
        w.Add(61, 60, Admin(W + "cmd.exe")); w.Add(62, 61, Admin(Evil));
        Expect("its children", w.Look(), "");
        w.Add(63, 10, Admin(Evil));
        Expect("a second program does not pass on the same answer", w.Look(), "Silent evil.exe");
        w = Asked(out consent);
        w.End(50, consent); w.Add(60, 10, Admin(Setup));
        Expect("question gone and program there in the same look", w.Look(), "Approved setup.exe");
        w = Asked(out consent);
        w.End(50, consent); w.Look(); w.Add(60, 10, Admin(Evil));
        Expect("6 s after the question", w.Look(seconds: 6), "Silent evil.exe");
        w = Asked(out consent);
        w.End(50, consent); w.Add(70, 20, Part("taskhostw.exe")); w.Add(60, 10, Admin(Setup));
        Expect("a part of Windows does not use up the answer", w.Look(), "Approved taskhostw.exe, Approved setup.exe");
        w = Asked(out consent);
        w.End(50, consent); w.Add(60, 10, Admin(@"C:\Program Files\PrivacyBox\PrivacyBox.exe")); w.Add(61, 60, Admin(W + "sc.exe"));
        Expect("our own program approved: silent, and its helpers too", w.Look(), "");
        w = Desktop(); w.Look(before: true);
        w.Add(50, 10, new Facts(Asking, User, 1)); w.Add(51, 10, Normal(@"C:\Users\u\consent.exe")); w.Add(52, 10, Service(@"C:\Users\u\consent.exe", 1)); w.Add(60, 10, Admin(Evil));
        Expect("a fake question counts for nothing", w.Look(), "Silent evil.exe");

        w = Desktop(); w.Look(before: true);
        w.Add(60, 10, Part("Taskmgr.exe", auto: true)); w.Add(61, 20, Part("taskhostw.exe")); w.Add(62, 20, Part("dllhost.exe")); w.Add(63, 10, Part("mmc.exe")); w.Add(64, 20, Part("ctfmon.exe"));
        Expect("what Windows elevates by itself", w.Look(), "");
        w.Add(65, 60, Admin(Evil)); w.Add(66, 61, Part("Taskmgr.exe", auto: true)); w.Add(67, 62, Part("cmd.exe"));
        Expect("but whatever these start is reported", w.Look(), "Silent evil.exe, Silent Taskmgr.exe, Silent cmd.exe");
        Expect("  detail", w.LastDetail, @"Started by C:\Windows\System32\dllhost.exe, which can have administrator rights without a question");
        w = Desktop(); w.Look(before: true);
        w.Add(60, 10, Part("fodhelper.exe", auto: true)); w.Add(61, 60, Part("cmd.exe")); w.Add(62, 61, Part("conhost.exe")); w.Add(63, 61, Admin(Evil)); w.Add(64, 61, Admin(Evil)); w.Add(65, 63, Admin(Setup));
        Expect("the usual UAC bypass, all in one look and out of order", w.Look(shuffle: true), "Silent cmd.exe, Silent evil.exe, Silent setup.exe");
        w = Desktop(); w.Look(before: true);
        w.Add(60, 10, Part("notepad.exe")); w.Add(61, 10, Admin(@"C:\Windows \System32\Taskmgr.exe")); w.Add(62, 10, new Facts(@"C:\Users\u\Taskmgr.exe", User, 1, true, false, true));
        Expect("Windows program that does not elevate itself, fake Windows folder, copy elsewhere", w.Look(), "Silent notepad.exe, Silent Taskmgr.exe, Silent Taskmgr.exe");
        w.Look();
        string[] launchers = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "wmic.exe", "msiexec.exe", "reg.exe", "schtasks.exe", "conhost.exe", "msdt.exe"];
        Check("launchers are never waved through", launchers.All(n => !IsByWindows(Part(n, auto: true), W + "svchost.exe")) && launchers.All(n => !IsByWindows(Part(n.ToUpperInvariant(), auto: true), W + "svchost.exe")));

        w = Desktop((30, 10, Admin(@"C:\Tools\term.exe"))); w.Look(before: true);
        var again = w.Add(30, 10, Normal(@"C:\Tools\other.exe")); w.Add(60, 30, Admin(Evil));
        Expect("process id of an elevated program used again by a normal one", w.Look(), "Silent evil.exe");
        Check("  the list's own check", again > 100);
        w = Desktop(); w.Look(before: true);
        w.Add(60, 30, Admin(Evil)); w.Add(30, 10, Admin(Setup));
        Expect("parent id belongs to a newer program", w.Look(), "Silent evil.exe, Silent setup.exe");
        w = Asked(out consent);
        w.End(50, consent); var setup = w.Add(60, 10, Admin(Setup)); w.Look();
        var step = w.Add(61, 60, Admin(W + "cmd.exe")); w.End(60, setup); w.Look(); w.Add(62, 61, Admin(Evil)); w.End(61, step);
        Expect("approved chain whose earlier links have ended", w.Look(), "");
        w.Look(); w.Add(63, 61, Admin(Evil));
        Expect("parent ended long ago", w.Look(), "Silent evil.exe");
        Expect("  detail", w.LastDetail, "The program that started it has already ended");

        w = Desktop(); w.Look(before: true);
        w.Add(60, 10, Part("fodhelper.exe", auto: true)); w.Add(61, 60, null, "evil.exe"); w.Add(62, 10, null, "gone.exe");
        Expect("ended before it could be read: only when its parent had the rights", w.Look(), "Silent ?");
        Console.WriteLine("       " + w.LastDetail);
        Check("Entra account counts as a person", IsPerson(new("S-1-12-1-1-2-3-4")) && !IsPerson(new("S-1-5-80-1-2-3-4-5")) && !IsPerson(System));
    }

    // ---- real Windows calls ----

    private static Process Run(string file, string args) =>
        Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;

    private static void Windows()
    {
        Console.WriteLine("\nReading from Windows");
        foreach (var fullOnly in new[] { false, true })
        {
            var list = new ProcessList(fullOnly);
            var count = list.Started.Count;
            Check($"{(list.Interval < 100 ? "short" : "full")} list has every process", Math.Abs(count - Process.GetProcesses().Length) < 15, $"{count} processes, every {list.Interval} ms");
            Check("  parents have lower stamps", list.Started.Where(p => p.Pid == Environment.ProcessId).All(me => list.Started.Any(p => p.Pid == me.ParentPid && p.Stamp < me.Stamp)));
            var clock = Stopwatch.StartNew();
            for (var i = 0; i < 100; i++) list.Refresh();
            Console.WriteLine($"     one look takes {clock.Elapsed.TotalMilliseconds / 100:0.000} ms");
            using var child = Run(W + "cmd.exe", "/c ping -n 20 127.0.0.1");
            list.Refresh();
            var listed = list.Started.FirstOrDefault(p => p.Pid == child.Id);
            var facts = list.Read(listed);
            Check("  child: parent, path, user, rights", listed.ParentPid == Environment.ProcessId && facts.Path.Equals(W + "cmd.exe", StringComparison.OrdinalIgnoreCase) && facts.User == Me && facts is { Elevated: false, Session: > 0 }, facts.ToString());
            Check("  another stamp means another process", list.Read(listed with { Stamp = listed.Stamp + 1 }) == new Facts(""));
            child.Kill(true);
            child.WaitForExit();
            facts = list.Read(listed);
            Check("  ended, but still held by someone", facts.Path.Equals(W + "cmd.exe", StringComparison.OrdinalIgnoreCase) && facts.User == Me, facts.Path);
            list.Refresh();
            Check("  end seen", list.Ended.Contains((listed.Pid, listed.Stamp)));
        }
        var all = new ProcessList();
        var reading = Stopwatch.StartNew();
        var read = all.Started.Select(all.Read).ToList();
        Console.WriteLine($"     reading all {read.Count} processes took {reading.Elapsed.TotalMilliseconds:0.0} ms, {read.Count(f => f.User is null)} not readable without administrator rights");
        using (var small = Run(@"C:\Windows\SysWOW64\cmd.exe", "/c ping -n 20 127.0.0.1"))
        {
            all.Refresh();
            Check("32-bit program: real path", all.Read(all.Started.First(p => p.Pid == small.Id)).Path.Equals(@"C:\Windows\SysWOW64\cmd.exe", StringComparison.OrdinalIgnoreCase));
            small.Kill(true);
        }
        var copy = Path.Combine(AppContext.BaseDirectory, "Taskmgr.exe");
        File.Copy(W + "Taskmgr.exe", copy, true);
        Check("part of Windows: Taskmgr, mmc, regedit, 32-bit cmd", new[] { W + "Taskmgr.exe", W + "mmc.exe", @"C:\Windows\regedit.exe", @"C:\Windows\SysWOW64\cmd.exe" }.All(ProcessList.IsPartOfWindows));
        Check("not: a copy, a missing file, no path", !new[] { copy, W + "no-such-file.exe", "" }.Any(ProcessList.IsPartOfWindows));
        Check("manifest: Taskmgr and eventvwr elevate themselves, cmd, mmc and chkntfs do not", ProcessList.SaysAutoElevate(W + "Taskmgr.exe") && ProcessList.SaysAutoElevate(W + "eventvwr.exe")
            && !ProcessList.SaysAutoElevate(W + "cmd.exe") && !ProcessList.SaysAutoElevate(W + "mmc.exe") && !ProcessList.SaysAutoElevate(W + "chkntfs.exe"));
        File.Delete(copy);
    }

    // ---- the running watch, with ping.exe in place of consent.exe ----

    private static double[] Latencies(int times)
    {
        var seen = new BlockingCollection<(GuardEvent Event, DateTime At)>();
        using var watch = new ElevationWatch(e => { if (e.Kind == GuardKind.UacPrompt) seen.Add((e, DateTime.UtcNow)); }, Ping, Me);
        watch.Start();
        Thread.Sleep(300);
        var took = new List<double>();
        for (var i = 0; i < times; i++)
        {
            Thread.Sleep(Random.Shared.Next(20, 120));
            using var ping = Run(Ping, "-n 20 127.0.0.1");
            var ok = seen.TryTake(out var got, 3000) && got.Event.Pid == ping.Id;
            took.Add(ok ? (got.At - ping.StartTime.ToUniversalTime()).TotalMilliseconds : 9999);
            ping.Kill();
        }
        return [.. took.Order()];
    }

    private static void Watching()
    {
        Console.WriteLine("\nThe running watch");
        var took = Latencies(60);
        Check("start seen within 300 ms", took[^1] < 300, $"60 starts: average {took.Average():0} ms, middle {took[30]:0} ms, longest {took[^1]:0} ms");
        var stop = false;
        var busy = Enumerable.Range(0, Environment.ProcessorCount * 2).Select(_ => new Thread(() => { while (!Volatile.Read(ref stop)) { } }) { IsBackground = true }).ToList();
        busy.ForEach(t => t.Start());
        took = Latencies(20);
        Volatile.Write(ref stop, true);
        busy.ForEach(t => t.Join());
        Check("same with every processor busy", took[^1] < 300, $"20 starts: average {took.Average():0} ms, longest {took[^1]:0} ms");

        // Even without administrator rights some elevated programs can be read, so there may be real AlreadyElevated events.
        var events = new ConcurrentQueue<GuardEvent>();
        void Keep(GuardEvent e) { if (e.Kind == GuardKind.UacPrompt) events.Enqueue(e); else Console.WriteLine($"     real event: {e.Kind} {e.Program}, publisher \"{e.Publisher}\", {e.Detail}"); }
        using (var real = new ElevationWatch(Keep, Ping, System))
        using (var watch = new ElevationWatch(Keep, Ping, Me))
        {
            real.Start(); watch.Start();
            using var other = Run(@"C:\Windows\SysWOW64\PING.EXE", "-n 20 127.0.0.1");
            Thread.Sleep(400);
            Check("same name in another folder is not the question", events.IsEmpty);
            watch.Stop(); watch.Stop();
            using var ping = Run(Ping, "-n 20 127.0.0.1");
            Thread.Sleep(400);
            Check("right path but wrong user; and nothing after Stop", events.IsEmpty);
            watch.Start(); watch.Start();
            Thread.Sleep(400);
            Check("Start again sees a question that is already there, once", events.Count == 1 && events.First().Pid == ping.Id, events.FirstOrDefault()?.ToString() ?? "");
            other.Kill(); ping.Kill();
        }

        var calls = 0;
        using var enter = new ManualResetEventSlim();
        using var leave = new ManualResetEventSlim();
        using var hard = new ElevationWatch(e => { if (e.Kind != GuardKind.UacPrompt) return; if (Interlocked.Increment(ref calls) == 1) throw new InvalidOperationException("from the receiver"); enter.Set(); leave.Wait(5000); }, Ping, Me);
        hard.Start();
        using var one = Run(Ping, "-n 20 127.0.0.1");
        Thread.Sleep(200);
        using var two = Run(Ping, "-n 20 127.0.0.1");
        Check("goes on after an exception in report", enter.Wait(1000), $"{calls} calls");
        using var three = Run(Ping, "-n 20 127.0.0.1");
        var clock = Stopwatch.StartNew();
        hard.Stop();
        Check("Stop does not wait for a report in progress", clock.ElapsedMilliseconds < 50, $"{clock.Elapsed.TotalMilliseconds:0.00} ms");
        leave.Set();
        Thread.Sleep(300);
        Check("and none follows", calls == 2, $"{calls} calls");
        one.Kill(); two.Kill(); three.Kill();
    }

    // ---- processor time, counted in cycles because the usual clock misses such short work ----

    private static ulong Cycles() { QueryProcessCycleTime(-1, out var cycles); return cycles; }

    private static double CyclesPerMillisecond()
    {
        QueryThreadCycleTime(-2, out var from);
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < 200) { }
        QueryThreadCycleTime(-2, out var to);
        return (to - from) / clock.Elapsed.TotalMilliseconds;
    }

    private static double Share(int milliseconds)
    {
        var perMillisecond = CyclesPerMillisecond();
        var from = Cycles();
        var clock = Stopwatch.StartNew();
        Thread.Sleep(milliseconds);
        return (Cycles() - from) / perMillisecond / clock.Elapsed.TotalMilliseconds * 100;
    }

    private static void Cost()
    {
        Console.WriteLine("\nProcessor time");
        var without = Share(5000);
        var count = Process.GetProcesses().Length;
        using var watch = new ElevationWatch(_ => { });
        watch.Start();
        Thread.Sleep(1000);
        var with = Share(10000);
        Check("well under 1% of one processor", with - without < 0.5, $"{with - without:0.000}% of one with {count} processes (this program alone {without:0.000}%)");
    }

    // ---- with administrator rights ----

    private static int Elevated(string log)
    {
        var gate = new Lock();
        void Write(string text) { lock (gate) File.AppendAllText(log, $"{DateTime.Now:HH:mm:ss.fff} {text}\n"); }
        File.WriteAllText(log, "");
        try
        {
            var elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            Write($"user {WindowsIdentity.GetCurrent().Name}, administrator rights: {elevated}, pid {Environment.ProcessId}");
            try { Process.EnterDebugMode(); } // the service has this right from the start
            catch (global::System.ComponentModel.Win32Exception) { Write("no debug right: some programs cannot be read"); }
            using var watch = new ElevationWatch(e => Write($"WATCH {e.Kind} seen {e.Time:HH:mm:ss.fff} pid {e.Pid} \"{e.Program}\" publisher \"{e.Publisher}\" | {e.Detail}"));
            watch.Start();
            Write("started. The watch counts this program as there before, so it should report no child of it");

            // Second reader of the same list, told that this program has no administrator rights: it should call the child silent.
            using var end = new ManualResetEventSlim();
            var second = new Thread(() =>
            {
                try
                {
                    var list = new ProcessList();
                    var ledger = new Ledger(Asking, System);
                    var names = new Dictionary<int, string>();
                    Facts Read(Listed p) => p.Pid == Environment.ProcessId ? list.Read(p) with { Elevated = false } : list.Read(p);
                    for (var first = true; ; first = false)
                    {
                        if (!first) list.Refresh();
                        foreach (var p in list.Started)
                            if ((names[p.Pid] = p.Name).Equals("consent.exe", StringComparison.OrdinalIgnoreCase)) Write($"consent.exe there, pid {p.Pid}, {list.Read(p)}");
                        foreach (var (pid, _) in list.Ended)
                            if (names.GetValueOrDefault(pid) is "consent.exe") Write($"consent.exe gone, pid {pid}");
                        foreach (var e in ledger.Next(list.Started, list.Ended, first, DateTime.UtcNow, Read))
                            if (!first) Write($"AS IF THIS PROGRAM WERE NORMAL {e.Kind} pid {e.Pid} \"{e.Program}\" | {e.Detail}");
                        if (first)
                        {
                            var hidden = list.Started.Where(p => p.Pid != 0 && list.Read(p).User is null).Select(p => p.Name).Distinct();
                            Write("first look done; not readable: " + string.Join(", ", hidden));
                        }
                        if (end.Wait(list.Interval)) return;
                    }
                }
                catch (Exception e) { Write("ERROR second reader: " + e); }
            });
            second.Start();
            Thread.Sleep(3000);
            using (var child = Process.Start(new ProcessStartInfo(W + "cmd.exe", "/c exit") { UseShellExecute = false, CreateNoWindow = true })!)
            {
                Write($"child cmd.exe started, pid {child.Id}");
                child.WaitForExit();
                Write($"child ended after {(child.ExitTime - child.StartTime).TotalMilliseconds:0} ms");
            }
            Write("for the rest of the 40 seconds: answer a question of Windows, or open Task Manager, to see it here");
            Thread.Sleep(36500);
            watch.Stop();
            end.Set();
            second.Join(2000);
            Write("finished");
            return 0;
        }
        catch (Exception e) { Write("ERROR: " + e); return 1; }
    }
}
// by_claude
