// by_claude
using System.Diagnostics;
using System.Reflection;
using System.Text;
using PrivacyBox;

static class AlertsTest
{
    private const BindingFlags Hidden = BindingFlags.NonPublic | BindingFlags.Instance;
    private static int _passed, _failed;
    private static string _pictures = "";

    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        _pictures = Directory.CreateDirectory(args.Length > 0 ? args[0] : Path.Combine(Setup.ProgramFolder, "pictures")).FullName;
        Directory.CreateDirectory(Setup.ProgramFolder);
        try
        {
            Check("folder defaults to Setup.ProgramFolder", AlertLog.Folder == Setup.ProgramFolder && TrustedPrograms.Folder == Setup.ProgramFolder);
            Storage();
            HeldFiles();
            Trust();
            // Kept for the window tests: pumping by hand would otherwise drop it, and replies would arrive on another thread.
            WindowsFormsSynchronizationContext.AutoInstall = false;
            SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
            MainWindow();
            AlertsWindow();
        }
        catch (Exception e)
        {
            Console.WriteLine(e);
            _failed++;
        }
        finally
        {
            try { Directory.Delete(Setup.ProgramFolder, recursive: true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Console.WriteLine("left behind: " + Setup.ProgramFolder); }
        }
        Console.WriteLine($"{_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private static void Check(string what, bool ok)
    {
        Console.WriteLine($"{(ok ? "pass" : "FAIL")}  {what}");
        if (ok) _passed++; else _failed++;
    }

    private static string Fresh(string name)
    {
        var folder = Directory.CreateDirectory(Path.Combine(Setup.ProgramFolder, name)).FullName;
        AlertLog.Folder = TrustedPrograms.Folder = folder;
        return folder;
    }

    private static GuardEvent Event(string program, GuardKind kind = GuardKind.DataTouched, DateTime? time = null, string publisher = "") =>
        new(kind, time ?? DateTime.Now, program, publisher, 4242, "opened a file in the vault");

    private static bool WaitFor(Func<bool> done, int milliseconds = 6000)
    {
        var clock = Stopwatch.StartNew();
        while (!done())
        {
            if (clock.ElapsedMilliseconds > milliseconds) return false;
            Thread.Sleep(20);
        }
        return true;
    }

    private static void Storage()
    {
        var folder = Fresh("storage");
        var file = Path.Combine(folder, "alerts.json");
        Check("missing file: empty list", AlertLog.Load().Length == 0);

        var time = new DateTime(2026, 12, 30, 10, 0, 0, DateTimeKind.Local);
        var first = Event(@"C:\x\first.exe", time: time, publisher: "Some Maker");
        AlertLog.Add(first, "Locked the vault");
        var stored = AlertLog.Load();
        Check("entry comes back as it was added", stored is [{ Seen: false, Action: "Locked the vault" }] && stored[0].Event == first && stored[0].Id.Length > 0);
        Check("no temporary file is left", !File.Exists(file + ".new"));
        AlertLog.Add(Event(@"C:\x\second.exe", time: time.AddSeconds(1)), "Only warned");
        Check("newest first", AlertLog.Load() is [var a, var b] && a.Event.Program.EndsWith("second.exe") && b.Event.Program.EndsWith("first.exe"));

        AlertLog.Add(Event(@"C:\X\FIRST.EXE", time: time.AddSeconds(59)), "");
        Check("same kind and program within a minute is not added", AlertLog.Load().Length == 2);
        AlertLog.Add(Event(@"C:\x\first.exe", GuardKind.SilentElevation, time.AddSeconds(30)), "");
        Check("another kind is added", AlertLog.Load().Length == 3);
        AlertLog.Add(Event(@"C:\x\third.exe", time: time.AddSeconds(30)), "");
        Check("another program is added", AlertLog.Load().Length == 4);
        AlertLog.Add(Event(@"C:\x\first.exe", time: time.AddSeconds(61)), "");
        Check("a repeat after a minute is added", AlertLog.Load().Length == 5);

        AlertLog.MarkSeen();
        Check("MarkSeen marks everything", AlertLog.Load().All(e => e.Seen));
        AlertLog.Add(Event(@"C:\x\later.exe"), "");
        Check("a later entry is unseen", AlertLog.Load() is [{ Seen: false }, ..] all && all.Count(e => !e.Seen) == 1);

        var filling = Stopwatch.StartNew();
        for (var i = 0; i < 510; i++) AlertLog.Add(Event($@"C:\many\{i}.exe"), "");
        Console.WriteLine($"      510 alerts added in {filling.ElapsedMilliseconds} ms");
        var many = AlertLog.Load();
        Check("keeps the newest 500", many.Length == 500 && many[0].Event.Program == @"C:\many\509.exe" && many[^1].Event.Program == @"C:\many\10.exe");

        string[] damaged =
        [
            "", "garbage", "{}", "null", "[null]", "[{}]", "[1,2]", "[{\"Id\":null,\"Event\":null,\"Action\":null,\"Seen\":false}]",
            "[{\"Id\":\"a\",\"Event\":{\"Kind\":1,\"Time\":\"not a time\",\"Program\":\"p\",\"Publisher\":\"\",\"Pid\":1,\"Detail\":\"\"},\"Action\":\"\",\"Seen\":false}]",
            "[{\"Id\":\"a\",\"Event\":{\"Kind\":1,\"Time\":\"2026-01-01T00:00:00\",\"Program\":null,\"Publisher\":\"\",\"Pid\":1,\"Detail\":\"\"},\"Action\":\"\",\"Seen\":false}]",
            "[{\"Id\":\"a\",\"Event\":{\"Kind\":1,",
        ];
        var allEmpty = true;
        foreach (var content in damaged)
        {
            File.WriteAllText(file, content);
            if (AlertLog.Load().Length != 0) { allEmpty = false; Console.WriteLine("      not empty for: " + content); }
        }
        File.WriteAllBytes(file, [0xFF, 0xFE, 0, 1, 2, 3, 0x80]);
        Check("damaged files: empty list, no exception", allEmpty && AlertLog.Load().Length == 0);
        AlertLog.Add(Event(@"C:\x\after.exe"), "");
        Check("adding works after damage", AlertLog.Load().Length == 1);
    }

    private static void HeldFiles()
    {
        var folder = Fresh("held");
        var file = Path.Combine(folder, "alerts.json");
        AlertLog.Add(Event(@"C:\x\old.exe"), "");

        foreach (var share in new[] { FileShare.ReadWrite, FileShare.Read, FileShare.None, FileShare.ReadWrite | FileShare.Delete })
        {
            var before = AlertLog.Load().Length;
            var held = new FileStream(file, FileMode.Open, FileAccess.Read, share);
            var release = new Thread(() => { Thread.Sleep(200); held.Dispose(); });
            release.Start();
            AlertLog.Add(Event($@"C:\x\short-{share}.exe"), "");
            release.Join();
            Check($"short hold (share {share}): written", WaitFor(() => (JsonList.Read<AlertEntry>(file)?.Length ?? 0) == before + 1));
        }

        foreach (var share in new[] { FileShare.Read, FileShare.None })
        {
            var before = AlertLog.Load().Length;
            var clock = new Stopwatch();
            bool shown;
            using (new FileStream(file, FileMode.Open, FileAccess.Read, share))
            {
                clock.Start();
                AlertLog.Add(Event($@"C:\x\long-{share}.exe"), "");
                AlertLog.Add(Event($@"C:\x\long-{share}.exe"), "");
                clock.Stop();
                var now = AlertLog.Load();
                // Behind a hold that forbids reading only the new entry is visible to the writer.
                shown = share == FileShare.None ? now.Length == 1 : now.Length == before + 1;
                Thread.Sleep(2500); // at least one retry runs into the hold as well
            }
            Check($"long hold (share {share}): no exception, gives up briefly ({clock.ElapsedMilliseconds} ms), entry kept once", shown && clock.ElapsedMilliseconds < 5000);
            Check($"long hold (share {share}): written after release, nothing lost", WaitFor(() => (JsonList.Read<AlertEntry>(file)?.Length ?? 0) == before + 1));
        }

        using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read)) AlertLog.MarkSeen();
        Check("MarkSeen on a held file is applied later", WaitFor(() => JsonList.Read<AlertEntry>(file) is { Length: > 0 } list && list.All(e => e.Seen)));

        // The window reads without the service's lock.
        folder = Fresh("concurrent");
        file = Path.Combine(folder, "alerts.json");
        AlertLog.Add(Event(@"C:\x\zero.exe"), "");
        var stop = false;
        var reads = 0;
        var bad = 0;
        var reader = new Thread(() =>
        {
            while (!Volatile.Read(ref stop))
            {
                if (JsonList.Read<AlertEntry>(file) is not { Length: > 0 }) bad++;
                reads++;
            }
        });
        reader.Start();
        for (var i = 0; i < 100; i++) AlertLog.Add(Event($@"C:\c\{i}.exe"), "");
        var complete = WaitFor(() => (JsonList.Read<AlertEntry>(file)?.Length ?? 0) == 101);
        Volatile.Write(ref stop, true);
        reader.Join();
        Check($"a reader reading non-stop ({reads} reads): every entry written, no broken read ({bad})", complete && bad == 0);

        var missing = Path.Combine(Setup.ProgramFolder, "not-there-yet");
        AlertLog.Folder = missing;
        Check("missing folder: empty list", AlertLog.Load().Length == 0);
        AlertLog.Add(Event(@"C:\x\nofolder.exe"), "");
        Directory.CreateDirectory(missing);
        Check("write that failed is retried by itself", WaitFor(() => JsonList.Read<AlertEntry>(Path.Combine(missing, "alerts.json")) is { Length: 1 }));
    }

    private static void Trust()
    {
        var folder = Fresh("trust");
        var list = Path.Combine(folder, "trusted.json");
        var tools = Directory.CreateDirectory(Path.Combine(folder, "tools")).FullName;
        var unsigned = Path.ChangeExtension(Environment.ProcessPath!, ".dll");
        string Put(string source, string name)
        {
            var target = Path.Combine(tools, name);
            File.Copy(source, target, overwrite: true);
            return target;
        }

        var edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
        var edgeOther = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge_proxy.exe";
        var git = @"C:\Program Files\Git\cmd\git.exe";
        if (File.Exists(edge) && File.Exists(edgeOther) && File.Exists(git))
        {
            var signed = Put(edge, "tool.exe");
            Check("signed file is added", TrustedPrograms.Add(signed) is null);
            var entry = TrustedPrograms.Load().Single();
            Check($"signed: kept by path and publisher ({entry.Publisher})", entry.Path == signed && entry.Publisher.Length > 0 && entry.Sha256.Length == 0);
            Check("signed: trusted", TrustedPrograms.Contains(signed) && TrustedPrograms.Contains(signed.ToUpperInvariant()));
            Put(edgeOther, "tool.exe");
            Check("signed: another file of the same publisher there (an update) is trusted", TrustedPrograms.Contains(signed));
            Put(git, "tool.exe");
            Check("signed: another publisher there is not trusted", !TrustedPrograms.Contains(signed));
            Put(unsigned, "tool.exe");
            Check("signed: an unsigned file there is not trusted", !TrustedPrograms.Contains(signed));
            var bytes = File.ReadAllBytes(edge);
            bytes[bytes.Length / 2] ^= 1;
            File.WriteAllBytes(signed, bytes);
            Check("signed: a tampered file is not trusted", !TrustedPrograms.Contains(signed));
            TrustedPrograms.Remove(signed);

        }
        else Console.WriteLine("SKIP  signed file tests: Edge or Git is not installed");

        var python = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\Python\Python312");
        if (File.Exists(Path.Combine(python, "python.exe")) && File.Exists(Path.Combine(python, @"DLLs\_bz2.pyd")))
        {
            var swapped = Put(Path.Combine(python, @"DLLs\_bz2.pyd"), "helper.exe");
            Check("a file signed by Python is added", TrustedPrograms.Add(swapped) is null && TrustedPrograms.Load().Single().Publisher.Length > 0 && TrustedPrograms.Contains(swapped));
            Put(Path.Combine(python, "python.exe"), "helper.exe");
            Check("an interpreter of the same publisher swapped in is not trusted", !TrustedPrograms.Contains(swapped));
            TrustedPrograms.Remove(swapped);
        }
        else Console.WriteLine("SKIP  swapped interpreter test: Python 3.12 is not installed");

        var plain = Put(unsigned, "plain.exe");
        Check("unsigned file is added", TrustedPrograms.Add(plain) is null);
        var byHash = TrustedPrograms.Load().Single();
        Check("unsigned: kept by path and SHA-256", byHash.Publisher.Length == 0 && byHash.Sha256.Length == 64);
        Check("unsigned: trusted", TrustedPrograms.Contains(plain) && TrustedPrograms.Contains(Path.Combine(tools, "PLAIN.exe")));
        Check("a path that Windows would tidy up is not trusted", !TrustedPrograms.Contains(Path.Combine(tools, ".", "plain.exe")) && !TrustedPrograms.Contains(tools + @".\plain.exe"));
        Check("shown and saved must be the same file", TrustedPrograms.Add(TrustedPrograms.Load().Single() with { Sha256 = new string('0', 64) }) is not null);
        var copy = Put(unsigned, "copy.exe");
        Check("the same contents at another path are not trusted", !TrustedPrograms.Contains(copy));
        File.AppendAllText(plain, "x");
        Check("unsigned: a changed file is not trusted", !TrustedPrograms.Contains(plain));
        Check("trusting it again replaces the entry", TrustedPrograms.Add(plain) is null && TrustedPrograms.Load().Length == 1 && TrustedPrograms.Contains(plain));

        using (new FileStream(plain, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var why = TrustedPrograms.Add(plain);
            Check("locked file: not trusted, with a reason: " + why, !TrustedPrograms.Contains(plain) && why is not null);
        }
        using (new FileStream(plain, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            Check("file open for writing: not trusted", !TrustedPrograms.Contains(plain));
        File.Delete(plain);
        Check("gone file: not trusted, with a reason: " + TrustedPrograms.Add(plain), !TrustedPrograms.Contains(plain) && TrustedPrograms.Add(plain) is not null);
        TrustedPrograms.Remove(plain.ToUpperInvariant());
        Check("Remove takes the entry out", TrustedPrograms.Load().Length == 0);

        foreach (var path in new[] { "", "tool.exe", @"tools\tool.exe", @"\\server\share\tool.exe", "//server/share/tool.exe", @"\\?\C:\Windows\notepad.exe", "C:\\a\0b.exe" })
            Check($"refused without a crash: '{path.Replace('\0', '0')}'", TrustedPrograms.Add(path) is not null && !TrustedPrograms.Contains(path));

        var system = Environment.SystemDirectory;
        string[] interpreters =
        [
            Path.Combine(system, "cmd.exe"), Path.Combine(system, @"WindowsPowerShell\v1.0\powershell.exe"), Path.Combine(system, "wscript.exe"), Path.Combine(system, "cscript.exe"),
            Path.Combine(system, "mshta.exe"), Path.Combine(system, "rundll32.exe"), Path.Combine(system, "regsvr32.exe"), Path.Combine(system, "msiexec.exe"), Path.Combine(system, "conhost.exe"),
        ];
        var accepted = interpreters.Where(File.Exists).Where(p => TrustedPrograms.Add(p)?.Contains("can run any script or program") != true).ToArray();
        Check("Windows interpreters are refused " + string.Join(", ", accepted), accepted.Length == 0);
        foreach (var name in new[] { "cmd.exe", @"WindowsPowerShell\v1.0\powershell.exe", "wscript.exe", "mshta.exe", "rundll32.exe", "msiexec.exe" })
        {
            var renamed = Put(Path.Combine(system, name), "updater.exe");
            Check("refused under another name: " + Path.GetFileName(name), TrustedPrograms.Add(renamed)?.Contains("can run any script or program") == true);
        }
        foreach (var path in new[] { @"C:\Program Files\dotnet\dotnet.exe", @"C:\Program Files\nodejs\node.exe" }.Where(File.Exists))
        {
            var renamed = Put(path, "updater.exe");
            Check("refused under another name: " + Path.GetFileName(path), TrustedPrograms.Add(renamed)?.Contains("can run any script or program") == true);
        }
        string[] byName = ["pwsh.exe", "python.exe", "python3.12.exe", "python3.13t.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "bash.exe", "MSBuild.exe", "PowerShell.exe"];
        var kept = byName.Where(n => TrustedPrograms.Add(Put(unsigned, n)) is null).ToArray();
        Check("refused by name " + string.Join(", ", kept), kept.Length == 0);
        Console.WriteLine("      reason shown: " + TrustedPrograms.Add(Path.Combine(tools, "node.exe")));
        foreach (var name in new[] { "Telegram.exe", "notepad++.exe", "7zFM.exe", "setup-x64.exe", "Codex.exe" })
            Check("an ordinary name is accepted: " + name, TrustedPrograms.Add(Put(unsigned, name)) is null);
        var notepad = Path.Combine(system, "notepad.exe");
        Check("Windows Notepad is accepted", TrustedPrograms.Add(notepad) is null && TrustedPrograms.Contains(notepad));

        File.WriteAllText(list, "[{\"Path\":null}]");
        Check("damaged list: empty, nothing trusted", TrustedPrograms.Load().Length == 0 && !TrustedPrograms.Contains(notepad));
        Check("adding works after damage", TrustedPrograms.Add(notepad) is null && TrustedPrograms.Load().Length == 1);

        var other = Put(unsigned, "other.exe");
        using (new FileStream(list, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var why = TrustedPrograms.Add(other);
            var thrown = false;
            try { TrustedPrograms.Remove(notepad); }
            catch (IOException) { thrown = true; }
            Check("held list: Add says why, Remove throws: " + why, why is not null && thrown);
        }
        using (new FileStream(list, FileMode.Open, FileAccess.Read, FileShare.None))
            Check("unreadable list: Add says why, nothing trusted: " + TrustedPrograms.Add(other), TrustedPrograms.Add(other) is not null && !TrustedPrograms.Contains(notepad));
        Check("the list survived", TrustedPrograms.Load() is [var only] && only.Path == notepad);
    }

    private static T Field<T>(object from, string name) => (T)from.GetType().GetField(name, Hidden)!.GetValue(from)!;
    private static void Set(object on, string name, object value) => on.GetType().GetField(name, Hidden)!.SetValue(on, value);
    private static object? Call(object on, string name, params object[] with) => on.GetType().GetMethod(name, Hidden)!.Invoke(on, with);

    private static void Pump(int milliseconds = 250)
    {
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < milliseconds)
        {
            Application.DoEvents();
            Thread.Sleep(10);
        }
    }

    private static void Snap(Form form, string name)
    {
        using var picture = new Bitmap(form.Width, form.Height);
        form.DrawToBitmap(picture, new Rectangle(0, 0, form.Width, form.Height));
        picture.Save(Path.Combine(_pictures, name));
    }

    private static void MadeUpAlerts()
    {
        var at = new DateTime(2026, 12, 30, 14, 2, 0, DateTimeKind.Local);
        AlertLog.Add(Event("", GuardKind.UacPrompt, at), "Paused the private apps");
        AlertLog.Add(Event(@"C:\Program Files\Example Tools\ExampleSetup.exe", GuardKind.ApprovedElevation, at.AddMinutes(1), "Example Software Ltd."), "Paused the private apps");
        AlertLog.Add(Event(@"C:\Program Files\Example Updater\updater.exe", GuardKind.AlreadyElevated, at.AddMinutes(50), "Example Software Ltd."), "Only warned");
        AlertLog.Add(Event(@"C:\Users\Someone\AppData\Local\Temp\a-folder-with-a-rather-long-name\nested\helper-service.exe", GuardKind.SilentElevation, at.AddMinutes(95)), "Locked the vault and closed the private apps");
        AlertLog.Add(new GuardEvent(GuardKind.DataTouched, at.AddMinutes(120), @"C:\Users\Someone\Downloads\viewer.exe", "", 9120, @"Opened P:\Documents\notes.txt"), "Locked the vault and closed the private apps");
    }

    private static void MainWindow()
    {
        Fresh("main");
        MadeUpAlerts();
        var list = Reply.Ok with
        {
            Unlocked = true, Encrypted = "open", AutoPauseMinutes = 10, WhenWindowsLocks = "lock", WhenUacShows = "lock",
            Apps = [new("telegram", "Telegram", @"C:\none\Telegram.exe", false, [1]), new("brave", "Brave", @"C:\none\brave.exe", true, [])],
        };
        ServiceClient.Answer = r => r.Verb == "list" ? list : Reply.Ok;

        using var form = new MainForm { StartPosition = FormStartPosition.Manual, Location = new Point(-3000, -3000), ShowInTaskbar = false };
        var tray = Field<NotifyIcon>(form, "_tray");
        tray.Visible = false; // no real notification on the screen of whoever runs this
        form.Show();
        Pump(800);
        Field<System.Windows.Forms.Timer>(form, "_refresh").Stop();
        var line = Field<LinkLabel>(form, "_alertLine");
        var guard = Field<LinkLabel>(form, "_guardLine");
        string Usable() => string.Join(" ", new[] { "_unlock", "_pause", "_lock", "_open", "_add", "_remove", "_settings", "_alertsButton" }.Select(n => (Name: n, Button: Field<ToolStripButton>(form, n))).Where(b => b.Button.Enabled && b.Button.Available).Select(b => b.Name[1..]));
        void State(string what, Reply reply, bool installed, string usable, string action, string vault = "")
        {
            Call(form, "Display", installed, reply);
            var button = Field<Button>(form, "_action");
            var now = button.Visible ? button.Text : "";
            Check($"{what}: usable buttons are '{usable}', big button is '{action}'", Usable() == usable && now == action && (vault.Length == 0 || Field<ToolStripStatusLabel>(form, "_vault").Text == vault));
        }
        State("unlocked", list, true, "pause lock add settings alertsButton", "", "Vault open");
        State("no apps", list with { Apps = [] }, true, "pause lock add settings alertsButton", "Add app...");
        State("locked", list with { Unlocked = false, Encrypted = "locked" }, true, "unlock settings alertsButton", "Unlock...", "Vault locked");
        State("paused", list with { Unlocked = false, Paused = true, Message = "Because." }, true, "unlock lock settings alertsButton", "Resume...", "Vault open");
        State("paused, service silent", Reply.Error("no connection"), true, "unlock lock settings alertsButton", "Resume...");
        Check("the reason for the pause stays, not the connection error", Field<Label>(form, "_explain").Text.StartsWith("Because."));
        State("no vault", list with { Unlocked = false, Encrypted = "none" }, true, "unlock settings alertsButton", "Create vault...", "No vault");
        State("not installed", Reply.Ok with { Encrypted = "none" }, false, "", "Install...");
        Set(form, "_loaded", false);
        State("no answer yet", Reply.Error("no connection"), true, "", "");
        Call(form, "Display", true, list with { GuardProblem = "x" });
        Check("nobody watching: warning is shown", guard.Visible);
        Call(form, "Display", true, list);
        Check("watching again: warning is gone", !guard.Visible);
        Set(form, "_busy", true);
        Call(form, "Check");
        Pump();
        Check("busy: no self-check starts", Field<bool>(form, "_busy") && Application.OpenForms.Count == 1);
        Set(form, "_busy", false);
        void Refresh(int alerts)
        {
            list = list with { NewAlerts = alerts };
            Call(form, "RefreshList");
            Pump();
        }

        Refresh(0);
        Check("no new alerts: no red line, no balloon", !line.Visible && tray.BalloonTipText.Length == 0);
        Snap(form, "main.png");
        Refresh(3);
        Check("3 new alerts: red line", line.Visible && line.Text == "3 new alerts. Click to see them.");
        Check("balloon names the newest program: " + tray.BalloonTipText.ReplaceLineEndings(" "), tray.BalloonTipText.StartsWith("Opened private data: viewer.exe."));
        Snap(form, "main-alerts.png");
        form.Size = form.MinimumSize;
        Pump();
        Snap(form, "main-alerts-min.png");

        tray.BalloonTipText = "";
        Refresh(4);
        Check("no second balloon within 30 seconds", tray.BalloonTipText.Length == 0 && line.Text.StartsWith("4 new"));
        Set(form, "_nextBalloon", 0L);
        Refresh(4);
        Check("the later one comes after the wait", tray.BalloonTipText.Length > 0);
        tray.BalloonTipText = "";
        Set(form, "_nextBalloon", 0L);
        Refresh(4);
        Check("no balloon while the number stays", tray.BalloonTipText.Length == 0);
        Refresh(1);
        Check("1 new alert: singular", line.Text == "1 new alert. Click to see it." && tray.BalloonTipText.Length == 0);

        var trayMenu = Field<ContextMenuStrip>(form, "_trayMenu");
        Call(form, "FillTrayMenu");
        Check("tray menu has Alerts (1)...", trayMenu.Items.Cast<ToolStripItem>().Any(i => i.Text == "Alerts (1)..."));
        Refresh(0);
        Call(form, "FillTrayMenu");
        Check("no alerts: line and tray entry gone", !line.Visible && !trayMenu.Items.Cast<ToolStripItem>().Any(i => i.Text!.StartsWith("Alerts")));

        SettingsForm? shown = null;
        void InSettings(Action<SettingsForm> act)
        {
            using var wait = new System.Windows.Forms.Timer { Interval = 300 };
            wait.Tick += (_, _) => { wait.Stop(); shown = Application.OpenForms.OfType<SettingsForm>().Single(); act(shown); };
            wait.Start();
            Call(form, "ShowSettings");
            Pump(400);
        }
        string[] choices = [];
        var chosen = "";
        ServiceClient.Sent.Clear();
        InSettings(s =>
        {
            var box = Field<ComboBox>(s, "_uacShows");
            choices = [.. box.Items.Cast<object>().Select(i => i.ToString()!)];
            chosen = box.Text;
            Snap(s, "settings.png");
            s.DialogResult = DialogResult.OK;
        });
        Check("the three choices, the current one chosen", string.Join("|", choices) == "Pause|Lock everything|Only warn" && chosen == "Lock everything");
        Check("OK without a change sends nothing", !ServiceClient.Sent.Any(r => r.Verb.StartsWith("when-") || r.Verb == "auto-pause"));
        InSettings(s => { Field<ComboBox>(s, "_uacShows").SelectedIndex = 2; s.DialogResult = DialogResult.Cancel; });
        Check("Cancel sends nothing", !ServiceClient.Sent.Any(r => r.Verb.StartsWith("when-")));
        InSettings(s => { Field<ComboBox>(s, "_uacShows").SelectedIndex = 2; Field<ComboBox>(s, "_autoPause").SelectedIndex = 0; s.DialogResult = DialogResult.OK; });
        Check("OK sends just what was changed", string.Join("|", ServiceClient.Sent.Where(r => r.Verb != "list").Select(r => r.Verb + " " + r.Arg)) == "auto-pause 1|when-uac-shows warn");
        Call(form, "FillMenus");
        Check("tools menu has Alerts...", Field<ToolStripMenuItem>(form, "_toolsMenu").DropDownItems.Cast<ToolStripItem>().Any(i => i.Text == "Alerts..."));
        Refresh(2);
        ServiceClient.Sent.Clear();
        var opened = 0;
        using var close = new System.Windows.Forms.Timer { Interval = 700 };
        close.Tick += (_, _) =>
        {
            close.Stop();
            Call(form, "ShowAlerts"); // the balloon clicked again while the window is open
            var windows = Application.OpenForms.OfType<AlertsForm>().ToArray();
            opened = windows.Length;
            foreach (var window in windows) window.Close();
        };
        close.Start();
        Call(form, "ShowAlerts");
        Pump(400);
        Check("opening the alerts shows one window, even when asked twice", opened == 1);
        Check("and sends alerts-seen", ServiceClient.Sent.Any(r => r.Verb == "alerts-seen"));

        Set(form, "_busy", true);
        var busy = (Task<Reply>)Call(form, "SendForAlerts", new Request("trust", @"C:\x.exe"))!;
        Check("while busy, a request from the alerts window is answered with a reason", busy.IsCompleted && busy.Result.Status == "ERROR");
        Set(form, "_busy", false);
        Set(form, "_quit", true);
        form.Close();
    }

    private static void AlertsWindow()
    {
        var folder = Fresh("alerts");
        MadeUpAlerts();
        TrustedProgram[] trusted =
        [
            new(@"C:\Program Files\Example Tools\ExampleSetup.exe", "Example Software Ltd.", ""),
            new(@"C:\Users\Someone\Downloads\viewer.exe", "", new string('A', 64)),
        ];
        JsonList.Write(Path.Combine(folder, "trusted.json"), trusted);

        var sent = new List<Request>();
        var answer = Reply.Ok;
        AlertsForm Open()
        {
            var window = new AlertsForm(r => { sent.Add(r); return Task.FromResult(answer); }) { StartPosition = FormStartPosition.Manual, Location = new Point(-3000, -3000) };
            window.Show();
            Pump(400);
            return window;
        }

        using (var form = Open())
        {
            var alerts = Field<ListView>(form, "_alerts");
            var details = Field<TextBox>(form, "_details");
            var trust = Field<Button>(form, "_trust");
            var untrust = Field<Button>(form, "_untrust");
            var note = Field<Label>(form, "_note");
            var tabs = Field<TabControl>(form, "_tabs");
            Check("sends alerts-seen when shown", sent is [{ Verb: "alerts-seen" }]);
            Check("newest is first and selected", alerts.Items.Count == 5 && alerts.Items[0].Selected && alerts.Items[0].SubItems[2].Text == "viewer.exe");
            Check("unsigned is said so", alerts.Items[0].SubItems[3].Text == "not signed");
            Check("advice for private data", details.Text.Contains("Settings > Devices") && details.Text.Contains(@"C:\Users\Someone\Downloads\viewer.exe"));
            Snap(form, "alerts-data.png");

            alerts.Items[1].Selected = true;
            Pump();
            Check("advice for rights without a question", details.Text.Contains("Settings > Devices"));
            Snap(form, "alerts-silent.png");
            alerts.Items[4].Selected = true;
            Pump();
            Check("unknown program: cannot be trusted from here", !trust.Enabled && alerts.Items[4].SubItems[2].Text == "not known" && alerts.Items[4].SubItems[3].Text == "not known");
            Snap(form, "alerts-question.png");

            alerts.Items[0].Selected = true;
            Pump();
            sent.Clear();
            trust.PerformClick();
            Pump();
            Check("trust sends the path", sent is [{ Verb: "trust", Arg: @"C:\Users\Someone\Downloads\viewer.exe" }] && note.Text == "PrivacyBox now trusts viewer.exe.");
            Snap(form, "alerts-trusted-note.png");
            sent.Clear();
            answer = Reply.Cancelled;
            trust.PerformClick();
            Pump();
            Check("cancelled: nothing claimed, button usable again", sent.Count == 1 && note.Text.Length == 0 && trust.Enabled);
            answer = Reply.Ok;

            alerts.Items[2].Selected = true;
            Pump();
            AlertLog.Add(Event(@"C:\x\arrived.exe"), "Only warned");
            form.Reload();
            Check("reload shows a new alert and keeps the selection", alerts.Items.Count == 6 && alerts.SelectedItems is [var kept] && kept.SubItems[2].Text == "updater.exe");
            form.ShowNewest();
            Pump();
            Check("brought up again: newest selected", alerts.Items[0].Selected && alerts.Items[0].SubItems[2].Text == "arrived.exe");

            tabs.SelectedIndex = 1;
            Pump();
            var list = Field<ListView>(form, "_trusted");
            Check("trusted programs are listed", list.Items.Count == 2 && !untrust.Enabled && list.Items[1].SubItems[2].Text == "This exact file only");
            list.Items[0].Selected = true;
            Pump();
            Snap(form, "trusted.png");
            sent.Clear();
            untrust.PerformClick();
            Pump();
            Check("stop trusting sends the path", sent is [{ Verb: "untrust", Arg: @"C:\Program Files\Example Tools\ExampleSetup.exe" }]);
            form.Size = form.MinimumSize;
            Pump();
            Snap(form, "trusted-min.png");
            tabs.SelectedIndex = 0;
            alerts.Items[2].Selected = true;
            Pump();
            Snap(form, "alerts-min.png");
            form.Close();
        }

        Fresh("empty");
        using (var form = Open())
        {
            Check("empty list: says so, nothing to trust", Field<Label>(form, "_noAlerts").Visible && !Field<Button>(form, "_trust").Enabled);
            Snap(form, "alerts-empty.png");
            form.Close();
        }
    }
}
// by_claude
