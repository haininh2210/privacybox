// by_claude
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>Does what the window asks: opens listed apps with the private account in the sandbox, and changes the list after the password.</summary>
internal sealed class AppLauncher : IDisposable
{
    public const string Account = "PrivacyBox";
    public const string Box = "PrivateApps";
    private const string SandboxStart = @"C:\Program Files\Sandboxie-Plus\Start.exe";

    // The first sign-in is kept while the service runs: closing it would unload the account's registry under open apps.
    private SafeAccessTokenHandle? _signIn;
    private readonly Vault _vault = new();
    private readonly ConcurrentQueue<GuardEvent> _noticed = new();
    private readonly ElevationWatch _elevation;
    private readonly AccessWatch _access;
    private readonly HashSet<int> _audited = [];
    private bool _guarding;
    private DateTime _guardingSince;
    private string _guardProblem = "", _pausedBecause = "";
    private bool _paused;
    private int _wrong;
    private long _refuseUntil, _nextIdleCheck, _nextAudit;
    private IntPtr _profile;
    // There from the password until Lock or Pause. While it is there, nothing asks for the password again.
    private SafeAccessTokenHandle? _unlocked;
    private uint _unlockedSession;
    private SafeProcessHandle? _watcher;
    private volatile bool _screenLocked, _signedOut;
    private readonly SecurityIdentifier _account = (SecurityIdentifier)new NTAccount(Environment.MachineName, Account).Translate(typeof(SecurityIdentifier));
    private volatile SafeProcessHandle? _prompt;
    private const uint PromptKilled = 99;
    private static readonly string Self = $"\"{Environment.ProcessPath}\"";

    /// <summary>Set by the service: ends its wait for a request, so that Tick runs at once.</summary>
    public Action Wake { get; set; } = () => { };
    public bool HasNews => !_noticed.IsEmpty;

    public AppLauncher()
    {
        _elevation = new ElevationWatch(Notice);
        _access = new AccessWatch(Notice, _account);
    }

    /// <summary>From the detectors' own threads. Everything that changes state happens in Tick.</summary>
    private void Notice(GuardEvent seen)
    {
        _noticed.Enqueue(seen);
        if (Stops(seen)) CancelPrompt(); // an open question must not hold up the answer to this
        Wake();
    }

    private static string ActionFor(GuardKind kind) => kind switch
    {
        GuardKind.UacPrompt or GuardKind.ApprovedElevation => Options.Load().WhenUacShows,
        GuardKind.AlreadyElevated => Options.Warn,
        _ => Options.Lock,
    };

    private static bool Stops(GuardEvent seen) => ActionFor(seen.Kind) != Options.Warn;

    /// <summary>
    /// Runs slow work, on files that other programs may hold up, while alarms and a locked screen are still acted on.
    /// The work must not touch this object's state.
    /// </summary>
    private T Meanwhile<T>(Func<T> work, TimeSpan? limit = null)
    {
        var task = Task.Run(work);
        var clock = Stopwatch.StartNew();
        while (!((IAsyncResult)task).AsyncWaitHandle.WaitOne(250))
        {
            if (limit is { } most && clock.Elapsed > most) throw new IOException("Another program is blocking the file.");
            ReactToNews();
        }
        return task.GetAwaiter().GetResult();
    }

    private void ReactToNews()
    {
        while (_noticed.TryDequeue(out var seen)) React(seen);
        if (_signedOut || (_screenLocked && Options.Load().WhenWindowsLocks == Options.Lock)) Lock();
    }

    private void StartGuard()
    {
        if (_guarding) return;
        _guarding = true;
        _noticed.Clear();
        _audited.Clear();
        _guardingSince = DateTime.UtcNow;
        // A detector that fails is no reason to keep the user out; the self-check then says that nobody is watching.
        _guardProblem = Try(() => _access.VaultOpened(Vault.BoxFolder, Vault.KeysFolder)) + Try(_elevation.Start);
    }

    private static string Try(Action start)
    {
        try
        {
            start();
            return "";
        }
        catch (Exception e) when (e is not OutOfMemoryException) { return e.Message + " "; }
    }

    /// <summary>To be called before the vault closes: the disk cannot go while somebody reads from it.</summary>
    private void StopGuard()
    {
        if (!_guarding) return;
        _guarding = false;
        _elevation.Stop();
        _access.VaultClosing();
    }

    private void CloseVault(bool atOnce = false)
    {
        StopGuard();
        _vault.Close(atOnce);
    }

    private void React(GuardEvent seen)
    {
        if (seen.Time.ToUniversalTime() < _guardingSince) return; // left over from the time before the vault was last closed
        if (seen.Program.Length > 0 && TrustedPrograms.Contains(seen.Program)) return;
        var action = ActionFor(seen.Kind);
        var did = "Warned only";
        if (!_vault.IsOpen) did = "The vault was already locked";
        else
            try
            {
                if (action == Options.Lock)
                {
                    // Whoever is already reading must be stopped at once, before the apps are closed; otherwise they may save first.
                    var reading = seen.Kind == GuardKind.DataTouched;
                    if (reading) CloseVault(atOnce: true);
                    Lock(gently: !reading);
                    did = "Locked the vault";
                }
                else if (action == Options.Pause)
                {
                    if (!_paused)
                    {
                        Pause();
                        _pausedBecause = "Paused because Windows asked for administrator rights.";
                    }
                    did = _vault.IsOpen ? "Paused private apps" : "Locked the vault";
                }
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                CloseVault(atOnce: true); // the apps lose their files, which is better than leaving them open to this
                did = "Closed the vault without closing the apps first: " + e.Message;
            }
        // The question itself is no news to the user, who is looking at it. What got the rights is.
        if (seen.Kind != GuardKind.UacPrompt) AlertLog.Add(seen, did);
    }

    /// <summary>New private apps get their audit entry within a few seconds of starting.</summary>
    private void AuditNewProcesses()
    {
        var running = BoxProcesses.Running(_account);
        _audited.IntersectWith(running);
        foreach (var pid in running)
        {
            if (!_audited.Add(pid)) continue;
            try
            {
                using var process = Process.GetProcessById(pid);
                _access.ProtectProcess(process.SafeHandle);
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { } // it has just closed
        }
    }

    public Reply SetWhenUacShows(string what)
    {
        var said = what switch
        {
            Options.Lock => "When Windows asks for administrator rights: lock everything",
            Options.Pause => "When Windows asks for administrator rights: pause private apps",
            Options.Warn => "When Windows asks for administrator rights: only warn",
            _ => null,
        };
        if (said is null) return Reply.Error("Invalid choice.");
        if (Approve(Session(), new PromptText("Change what happens at administrator questions", [said], "Change")) is { } refused) return refused;
        Options.Save(Options.Load() with { WhenUacShows = what });
        return Reply.Ok;
    }

    /// <summary>Asks on the password screen: a trusted program no longer locks the vault, whatever it does.</summary>
    public Reply Trust(string path)
    {
        if (AppImporter.Refuse(path) is { } reason) return Reply.Error(reason);
        var session = Session();
        Native.Check(Native.WTSQueryUserToken(session, out var token));
        using var user = token;
        // Where any program can write, another file could take this one's place, or a library be put next to it.
        if (!Meanwhile(() => AppImporter.IsProtected(user, path) || AppImporter.IsInWindowsFolder(user, path), TimeSpan.FromSeconds(20)))
            return Reply.Error("Only programs in Program Files or directly in the Windows folder, where changes need administrator rights, can be trusted.");
        var (program, refusal) = Meanwhile(() => TrustedPrograms.Describe(path), TimeSpan.FromSeconds(10));
        if (program is null) return Reply.Error(refusal!);
        List<string> details = ["Publisher: " + (program.Publisher.Length > 0 ? program.Publisher : "NO valid signature"), "File: " + Short(path),
            "PrivacyBox will not warn about this program or lock because of it, even if it opens your private data. Do this only for programs you know, such as your antivirus or backup."];
        if (Approve(session, new PromptText($"Trust {Short(Path.GetFileName(path))}", [.. details], "Trust")) is { } refused) return refused;
        return Meanwhile(() => TrustedPrograms.Add(program), TimeSpan.FromSeconds(10)) is { } problem ? Reply.Error(problem) : Reply.Ok;
    }

    public Reply StopTrusting(string path)
    {
        TrustedPrograms.Remove(path);
        return Reply.Ok;
    }

    public Reply AlertsSeen()
    {
        AlertLog.MarkSeen();
        return Reply.Ok;
    }

    public Reply List()
    {
        var apps = AppCatalog.Load().Select(a => new AppState(a.Key, a.Value.Name, a.Value.FullPath, a.Value.CannotHide, [.. BoxProcesses.Running(_account, a.Value.FullPath)]));
        var options = Options.Load();
        var alerts = AlertLog.Load();
        return Reply.Ok with
        {
            Apps = [.. apps], Unlocked = IsUnlocked(Session()), Paused = _paused, AutoPauseMinutes = options.AutoPauseMinutes, WhenWindowsLocks = options.WhenWindowsLocks,
            WhenUacShows = options.WhenUacShows, NewAlerts = alerts.Count(a => !a.Seen), GuardProblem = _guardProblem, NewestAlert = alerts.FirstOrDefault()?.Id ?? "", Message = _paused ? _pausedBecause : "",
            Encrypted = _vault.IsOpen ? "open" : Vault.Exists ? "locked" : "none",
        };
    }

    /// <summary>One password for everything: opens the vault, or wakes paused apps, and stays unlocked.</summary>
    public Reply Unlock() => Ensure(Session(), new PromptText(_paused ? "Resume PrivacyBox" : "Unlock PrivacyBox", [], _paused ? "Resume" : "Unlock")) ?? Reply.Ok;

    private Reply? Ensure(uint session, PromptText text)
    {
        if (IsUnlocked(session)) return null;
        if (Authorize(session, text) is { } refused) return refused;
        SignIn(session);
        return null;
    }

    /// <summary>
    /// For what must not happen without the user: another program can send any request, and can press buttons in windows.
    /// It cannot reach the password screen, so when already unlocked one click there is enough.
    /// </summary>
    private Reply? Approve(uint session, PromptText text)
    {
        var isNew = !Vault.Exists; // making the vault does not show what was asked for
        if (!IsUnlocked(session))
        {
            var refused = Ensure(session, text);
            if (refused is not null || !isNew) return refused;
        }
        var answer = AskPassword(session, text with { Kind = PromptKind.Confirm });
        return answer is null ? Reply.Cancelled : null;
    }

    public Reply Open(string id)
    {
        if (!AppCatalog.Load().TryGetValue(id, out var app)) return Reply.Error("This app is not in the list.");
        if (!File.Exists(app.FullPath)) return Reply.Error($"Cannot find {app.Name}.");
        return Start(app.FullPath, app.Args, new PromptText($"Open {app.Name}", [], "Open"));
    }

    /// <summary>Opens the private files window in the sandbox. Explorer does not work reliably with another account.</summary>
    public Reply OpenFiles() => Start(Environment.ProcessPath!, "files", new PromptText("Open private files", [], "Open"), PrivateFiles.MakeFolders);

    private Reply Start(string exe, string args, PromptText text, Action? prepare = null)
    {
        var session = Session();
        if (Ensure(session, text) is { } refused) return refused;
        prepare?.Invoke();
        var answer = Start(_unlocked!, exe, args);
        // An app that allows one copy hands over to the copy already open and closes the new one.
        return answer == "OK" || BoxProcesses.Running(_account, exe).Count > 0 ? Reply.Ok : Reply.Error(answer);
    }

    /// <summary>Closes every private app and the encrypted vault. It needs no password: it only takes access away.</summary>
    public Reply Lock(bool gently = true)
    {
        ForgetUnlock();
        var session = Native.WTSGetActiveConsoleSessionId();
        if (gently && !_paused && session != uint.MaxValue) CloseWindows(session);
        // At least once: Sandboxie's own helpers in the box keep files open as well.
        for (var i = 0; i < 3; i++)
        {
            using (var stop = StartAsSystem(session == uint.MaxValue ? 0 : session, $"\"{SandboxStart}\" /box:{Box} /silent /terminate", inherit: false))
                Native.WaitForSingleObject(stop, 10_000);
            if (AllEnded(TimeSpan.FromSeconds(1))) break;
            BoxProcesses.End(_account);
            if (AllEnded(TimeSpan.FromSeconds(2))) break;
        }
        // Whatever is still there loses its files: nothing, a program posing as a private app least of all, may keep the vault open.
        _paused = false;
        // Sandboxie lets go of the box's registry a moment after the last program ends.
        var hive = Path.Combine(Vault.BoxFolder, "RegHive");
        for (var wait = 0; _vault.IsOpen && wait < 50 && InUse(hive); wait++) Thread.Sleep(200);
        CloseVault();
        return Reply.Ok;
    }

    /// <summary>Lets the apps save and close by themselves first. What is still open after that is ended.</summary>
    private void CloseWindows(uint session)
    {
        var pids = BoxProcesses.Running(_account);
        if (pids.Count == 0) return;
        try { RunAsSystem(session, "close-windows " + string.Join(',', pids)); }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception) { return; }
        AllEnded(TimeSpan.FromSeconds(2.5));
    }

    private bool AllEnded(TimeSpan patience)
    {
        for (var clock = Stopwatch.StartNew(); BoxProcesses.Running(_account).Count > 0; Thread.Sleep(100))
            if (clock.Elapsed > patience) return false;
        return true;
    }

    private static bool InUse(string file)
    {
        try
        {
            if (!File.Exists(file)) return false;
            using var open = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return true; }
    }

    /// <summary>Hides and freezes every private app where it is. The vault stays open, because the apps hold files in it.</summary>
    public Reply Pause()
    {
        if (_paused) return Reply.Ok;
        var pids = BoxProcesses.Running(_account);
        if (pids.Count == 0) return Lock(); // nothing to keep
        ForgetUnlock();
        _pausedBecause = "";
        try
        {
            RunAsSystem(Session(), "hide-windows " + string.Join(',', pids));
            Thread.Sleep(300); // a frozen window could no longer hide itself
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception) { } // freezing matters more
        _paused = true;
        foreach (var pid in pids) BoxProcesses.Suspend(pid);
        // One that started in between.
        foreach (var pid in BoxProcesses.Running(_account).Except(pids)) BoxProcesses.Suspend(pid);
        return Reply.Ok;
    }

    private void Unfreeze(uint session)
    {
        var pids = BoxProcesses.Running(_account);
        foreach (var pid in pids) BoxProcesses.Resume(pid);
        if (pids.Count > 0) RunAsSystem(session, "show-windows " + string.Join(',', pids));
        _paused = false;
    }

    /// <summary>Called every few seconds between requests.</summary>
    public void Tick()
    {
        var screenLocked = _screenLocked;
        var signedOut = _signedOut;
        _screenLocked = _signedOut = false;
        while (_noticed.TryDequeue(out var seen)) React(seen);
        if (_elevation.Problem is { } problem) _guardProblem = problem;
        if (!_vault.IsOpen) return;
        var onLock = screenLocked ? Options.Load().WhenWindowsLocks : Options.Nothing;
        if (signedOut || onLock == Options.Lock) Lock();
        else if (_unlocked is not null && !_paused)
        {
            if (onLock == Options.Pause || UnusedTooLong()) Pause();
            else if (Environment.TickCount64 >= _nextAudit)
            {
                _nextAudit = Environment.TickCount64 + 3000;
                AuditNewProcesses();
            }
        }
        else if (Environment.TickCount64 >= _nextIdleCheck)
        {
            _nextIdleCheck = Environment.TickCount64 + 15_000;
            if (BoxProcesses.Running(_account).Count == 0) Lock(); // paused apps that have ended, or a sign-in that failed
            else if (!_paused) Pause(); // apps woken just before the sign-in failed
        }
    }

    /// <summary>From Windows' own thread; the next Tick acts on them.</summary>
    public void ScreenLocked()
    {
        _screenLocked = true;
        CancelPrompt(); // an open question must not hold up the pause
    }

    public void SignedOut()
    {
        _signedOut = true;
        CancelPrompt();
    }

    /// <summary>Which window is in use can only be seen from the user's session, so a helper there waits and then ends.</summary>
    private bool UnusedTooLong()
    {
        var minutes = Options.Load().AutoPauseMinutes;
        if (minutes == 0) return false;
        if (_watcher is null)
        {
            _watcher = StartAsSystem(_unlockedSession, $"{Self} watch {minutes} {_account.Value}", inherit: false);
            return false;
        }
        if (Native.WaitForSingleObject(_watcher, 0) != 0) return false;
        Native.Check(Native.GetExitCodeProcess(_watcher, out var code));
        StopWatching();
        return code == 0;
    }

    private void StopWatching()
    {
        if (_watcher is null) return;
        Native.TerminateProcess(_watcher, 1);
        _watcher.Dispose();
        _watcher = null;
    }

    public Reply SetAutoPause(string text)
    {
        if (!int.TryParse(text, out var minutes) || minutes is < 0 or > 240) return Reply.Error("Invalid time.");
        var said = minutes == 0 ? "Never pause automatically" : $"Pause after {minutes} minute(s) without use";
        if (Approve(Session(), new PromptText("Change auto-pause", [said], "Change")) is { } refused) return refused;
        Options.Save(Options.Load() with { AutoPauseMinutes = minutes });
        StopWatching();
        return Reply.Ok;
    }

    public Reply SetWhenWindowsLocks(string what)
    {
        var said = what switch
        {
            Options.Lock => "When Windows locks: close private apps and lock the vault",
            Options.Pause => "When Windows locks: only pause private apps",
            Options.Nothing => "When Windows locks: do nothing",
            _ => null,
        };
        if (said is null) return Reply.Error("Invalid choice.");
        if (Approve(Session(), new PromptText("Change what happens when Windows locks", [said], "Change")) is { } refused) return refused;
        Options.Save(Options.Load() with { WhenWindowsLocks = what });
        return Reply.Ok;
    }

    /// <summary>Shown on the password screen only; the user needs it to change other Sandboxie boxes.</summary>
    public Reply ShowSandboxPassword()
    {
        if (SandboxPassword.Load() is not { } password) return Reply.Error("PrivacyBox does not manage the Sandboxie password yet. Run Tools > Update or repair.");
        var session = Session();
        if (Approve(session, new PromptText("Show the Sandboxie password", ["You need it only to change settings in Sandboxie-Plus yourself."], "Show")) is { } refused) return refused;
        AskPassword(session, new PromptText("Sandboxie settings password", ["Type this in Sandboxie-Plus when it asks for a password:", password], "Close", PromptKind.Show));
        return Reply.Ok;
    }

    /// <summary>
    /// Files that only hold content just need the vault unlocked. For others the user is asked: another program could
    /// otherwise plant something to run in the box.
    /// </summary>
    public Reply Import(string[] chosen)
    {
        if (chosen.Length == 0) return Reply.Error("No files were chosen.");
        foreach (var path in chosen) if (PrivateFiles.Refuse(path) is { } reason) return Reply.Error(reason);
        var session = Session();
        Native.Check(Native.WTSQueryUserToken(session, out var token));
        using var user = token;
        var (files, skipped) = Meanwhile(() => WindowsIdentity.RunImpersonated(user, () => PrivateFiles.Expand(chosen)));
        if (files.Length == 0) return Reply.Error("There are no files in there.");
        List<string> names = [.. chosen.Take(8).Select(f => Short(Path.GetFileName(f)))];
        if (chosen.Length > names.Count) names.Add($"and {chosen.Length - names.Count} more");
        var others = files.Where(f => !PrivateFiles.IsPlainContent(f.Source)).Select(f => Path.GetFileName(f.Source)).ToArray();
        if (others.Length > 0) names.Add($"{others.Length} of them may be programs or scripts: {Short(string.Join(", ", others.Take(5)))}");
        var text = new PromptText($"Add {files.Length} file(s) to private files", [.. names], "Add");
        if ((others.Length == 0 ? Ensure(session, text) : Approve(session, text)) is { } refused) return refused;
        PrivateFiles.MakeFolders();
        return Reply.Ok with { Copied = Meanwhile(() => PrivateFiles.Import(user, files)), Skipped = skipped };
    }

    /// <summary>Always asks: any program may send this request, and it brings files out of the vault.</summary>
    public Reply Export()
    {
        var session = Session();
        Native.Check(Native.WTSQueryUserToken(session, out var token));
        using var user = token;
        var folder = Path.Combine(Native.DocumentsOf(user), "PrivacyBox");
        if (Ensure(session, new PromptText("Take files out of the vault", [], "Continue")) is { } locked) return locked;
        PrivateFiles.MakeFolders();
        var files = PrivateFiles.Waiting();
        if (files.Length == 0) return Reply.Error($"The \"{PrivateFiles.TakeOutName}\" folder is empty. Open private files and move files into it first.");
        // Exactly the files named here go out; what is moved in meanwhile waits for the next time.
        List<string> details = [$"{files.Length} file(s) move to {Short(folder)}, where other programs can read them:"];
        details.AddRange(files.Take(12).Select(f => Short(PrivateFiles.PlaceOf(f))));
        if (files.Length > 12) details.Add($"and {files.Length - 12} MORE");
        if (Approve(session, new PromptText("Take files out of the vault", [.. details], "Take out")) is { } refused) return refused;
        Meanwhile(() => { PrivateFiles.Export(user, files, folder); return true; });
        return Reply.Ok with { Message = $"{files.Length} file(s) moved to {folder}" };
    }

    private void ForgetUnlock()
    {
        StopWatching();
        Interlocked.Exchange(ref _unlocked, null)?.Dispose();
    }

    private static string Short(string text)
    {
        text = AppImporter.Printable(text);
        return text.Length <= 120 ? text : text[..50] + " ... " + text[^65..];
    }

    public Reply Add(string path, bool wholeFolder)
    {
        if (AppImporter.Refuse(path) is { } reason) return Reply.Error(reason);
        var session = Session();
        Native.Check(Native.WTSQueryUserToken(session, out var userToken));
        using var user = userToken;
        using var import = new AppImporter(user, path, wholeFolder);
        if (Meanwhile(import.Prepare) is { } problem) return Reply.Error(problem);
        var apps = AppCatalog.Load();
        if (import.InPlace && apps.Values.Any(a => a.FullPath.Equals(path, StringComparison.OrdinalIgnoreCase))) return Reply.Error("This app is already in the list.");

        List<string> details = ["Publisher: " + (import.Publisher ?? "NO valid signature")];
        if (!import.InPlace) details.Add(import.Files == 1 ? "Only the .exe file was copied." : $"The whole folder was copied. Files: {import.Files}. Program files NOT from the publisher above: {import.OtherCode}.");
        if (!import.InPlace) details.Add("Add it only if you yourself just chose this app.");
        if (import.CannotHide) details.Add("Chromium-based app: its data is protected, but its windows can still be captured.");
        details.Add("File: " + Short(path));
        if (Approve(session, new PromptText($"Add {import.Name}", [.. details], "Add")) is { } refused) return refused;

        var id = AppCatalog.NewId(import.Name, apps);
        apps[id] = import.Finish(id);
        AppCatalog.SaveIcon(id, apps[id].FullPath);
        AppCatalog.Save(apps);
        return Reply.Ok with { Message = import.Name };
    }

    /// <summary>Removes an app from the list, with its copy in Program Files. Its data stays in the private account.</summary>
    public Reply Remove(string id)
    {
        var apps = AppCatalog.Load();
        if (!apps.TryGetValue(id, out var app)) return Reply.Error("This app is not in the list.");
        if (BoxProcesses.Running(_account, app.FullPath).Count > 0) return Reply.Error($"{app.Name} is running. Close it or click Lock first.");
        if (Approve(Session(), new PromptText($"Remove {app.Name} from the list", ["The app's data stays in the vault."], "Remove")) is { } refused) return refused;

        var below = Path.GetRelativePath(AppCatalog.AppsFolder, app.FullPath);
        string? leaving = null;
        if (!Path.IsPathFullyQualified(below) && !below.StartsWith("..", StringComparison.Ordinal))
        {
            var copy = Path.Combine(AppCatalog.AppsFolder, below.Split('\\')[0]);
            leaving = Path.Combine(AppCatalog.AppsFolder, ".removed-" + Guid.NewGuid().ToString("N"));
            try { if (Directory.Exists(copy)) Directory.Move(copy, leaving); }
            catch (IOException) { return Reply.Error($"{app.Name} still has files in use. Click Lock, then remove it again."); }
        }
        apps.Remove(id);
        AppCatalog.Save(apps);
        AppCatalog.DeleteIcon(id);
        if (leaving is not null && Directory.Exists(leaving)) Directory.Delete(leaving, recursive: true);
        return Reply.Ok;
    }

    public Reply ChangePassword()
    {
        var session = Session();
        if (!Vault.Exists) return CreateVault(session) ?? Reply.Ok with { Message = "The vault is ready." };
        var typed = AskPassword(session, new PromptText("Change PrivacyBox password", [], "Change", PromptKind.Change));
        if (typed is null) return Reply.Cancelled;
        try
        {
            var split = Array.IndexOf(typed, '\0');
            var old = typed[..(split + 1)];
            var next = typed[(split + 1)..];
            try
            {
                if (TryPassword(old) is { } refused) return refused;
                _vault.ChangePassword(next);
                return Reply.Ok with { Message = "Password changed." };
            }
            finally
            {
                Array.Clear(old);
                Array.Clear(next);
            }
        }
        finally
        {
            Array.Clear(typed);
        }
    }

    private const string LockedOut = "Too many wrong attempts. Try again in ten minutes.";

    private static uint Session()
    {
        var session = Native.WTSGetActiveConsoleSessionId();
        return session != uint.MaxValue ? session : throw new InvalidOperationException("No one is signed in.");
    }

    private bool IsUnlocked(uint session) => _unlocked is { IsClosed: false } && _unlockedSession == session && !_paused;

    /// <summary>Signs in to the private account with the password kept in the vault.</summary>
    private void SignIn(uint session)
    {
        var password = _vault.AccountPassword();
        var error = Native.SignIn(Account, password, UserSignInId(session), out var token);
        Array.Clear(password);
        try
        {
            if (error != 0) throw new Win32Exception(error);
            KeepProfileLoaded(token);
            Native.Check(Native.SetTokenInformation(token, Native.TokenSessionId, ref session, sizeof(uint)));
            // The shared sign-in id would let the user's programs read the app's memory (the leak found in step 2), because
            // Windows puts it in the list of who may open a new process. This list has only the account and SYSTEM.
            using var identity = new WindowsIdentity(token.DangerousGetHandle());
            Native.SetDefaultAccess(token, identity.User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        }
        catch
        {
            token.Dispose();
            throw;
        }
        ForgetUnlock();
        _unlockedSession = session;
        _unlocked = token;
    }

    /// <summary>
    /// Asks for the password, opens the vault with it and wakes paused apps. Null means yes. The first time ever, it makes
    /// the vault instead, with a password the user chooses.
    /// </summary>
    private Reply? Authorize(uint session, PromptText text)
    {
        if (!Vault.Exists) return CreateVault(session);
        var password = AskPassword(session, text);
        if (password is null) return Reply.Cancelled;
        try
        {
            if (TryPassword(password) is { } refused) return refused;
        }
        finally
        {
            Array.Clear(password);
        }
        if (_paused) Unfreeze(session);
        return null;
    }

    private Reply? TryPassword(char[] password)
    {
        if (Environment.TickCount64 < _refuseUntil) return Reply.Error(LockedOut);
        if (_vault.Open(password))
        {
            _wrong = 0;
            StartGuard();
            return null;
        }
        if (++_wrong < 10) return Reply.Error("Wrong PrivacyBox password.");
        _wrong = 0;
        _refuseUntil = Environment.TickCount64 + 600_000;
        return Reply.Error(LockedOut);
    }

    private Reply? CreateVault(uint session)
    {
        var password = AskPassword(session, new PromptText("Create your encrypted vault",
            ["Private apps and files will be kept in it. Choose a long password: it is the only thing that opens the vault."], "Create", PromptKind.New));
        if (password is null) return Reply.Cancelled;
        try
        {
            var recovery = _vault.Create(password);
            var seen = AskPassword(session, new PromptText("Your recovery key",
                ["Write this key on paper. It is not shown again.", recovery, $"If you forget the password, an administrator can still open the file {Vault.DiskFile} in Windows with this key and copy your files out."],
                "I have written it down", PromptKind.Show));
            if (seen is null)
            {
                _vault.Close();
                return Reply.Error("The vault was not made, because the recovery key was not confirmed. Try again.");
            }
            _vault.Commit();
            StartGuard();
            return null;
        }
        finally
        {
            Array.Clear(password);
        }
    }

    private string Start(SafeAccessTokenHandle token, string exe, string args)
    {
        Native.Check(Native.CreateEnvironmentBlock(out var environment, token, false));
        try
        {
            var profileDirectory = ProfileDirectory(token);
            var line = $"\"{SandboxStart}\" /box:{Box} \"{exe}\" {args.Replace("%USERPROFILE%", profileDirectory)}";
            var before = BoxProcesses.Running(_account, exe);
            using var start = Native.StartProcess(token, line, environment, profileDirectory, inherit: false);
            return WaitUntilRunning(start, exe, before, _account);
        }
        finally
        {
            Native.DestroyEnvironmentBlock(environment);
        }
    }

    /// <summary>
    /// Answers OK only once a new copy of the app has stayed open for three seconds. A copy that closes is not yet a
    /// failure: Firefox starts itself again and closes the first one.
    /// </summary>
    private static string WaitUntilRunning(SafeProcessHandle start, string exe, HashSet<int> before, SecurityIdentifier account)
    {
        var clock = Stopwatch.StartNew();
        var seen = new Dictionary<int, (Process App, TimeSpan Since)>();
        var lastOpen = TimeSpan.Zero;
        try
        {
            while (clock.Elapsed < TimeSpan.FromSeconds(25))
            {
                foreach (var id in BoxProcesses.Running(account, exe))
                {
                    if (before.Contains(id) || seen.ContainsKey(id)) continue;
                    try
                    {
                        var app = Process.GetProcessById(id);
                        _ = app.SafeHandle; // keeps the exit code readable
                        seen[id] = (app, clock.Elapsed);
                    }
                    catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { }
                }
                foreach (var (app, since) in seen.Values)
                {
                    if (app.HasExited) continue;
                    lastOpen = clock.Elapsed;
                    if (clock.Elapsed - since >= TimeSpan.FromSeconds(3)) return "OK";
                }
                if (seen.Count > 0 && clock.Elapsed - lastOpen > TimeSpan.FromSeconds(3))
                {
                    var ended = seen.Values.MaxBy(copy => copy.Since).App.ExitCode;
                    // Zero is a normal end: the user closed it at once, or it handed over to a copy already open.
                    return ended == 0 ? "OK" : $"The app closed by itself right after opening (code 0x{ended:X8}).";
                }
                Thread.Sleep(100);
            }
        }
        finally
        {
            foreach (var (app, _) in seen.Values) app.Dispose();
        }
        if (Native.WaitForSingleObject(start, 0) != 0) return "Sandboxie has not opened the app. Check the Sandboxie message on the screen.";
        Native.Check(Native.GetExitCodeProcess(start, out var code));
        return $"Sandboxie could not open the app (code 0x{code:X8}).";
    }

    /// <summary>
    /// The id of the user's own sign-in. Windows starts no program in a session without it (0xC0000142), so the private
    /// account's token carries it too, as with runas.
    /// </summary>
    private static SecurityIdentifier UserSignInId(uint session)
    {
        Native.Check(Native.WTSQueryUserToken(session, out var user));
        using (user) return Native.LogonSid(user);
    }

    private void KeepProfileLoaded(SafeAccessTokenHandle token)
    {
        if (_signIn is not null) return;
        var info = new Native.ProfileInfo { Size = Marshal.SizeOf<Native.ProfileInfo>(), Flags = Native.ProfileNoUi, UserName = Account };
        Native.Check(Native.DuplicateTokenEx(token, Native.TokenAllAccess, IntPtr.Zero, 2, 1, out var copy));
        if (!Native.LoadUserProfile(copy, ref info))
        {
            var error = Marshal.GetLastWin32Error();
            copy.Dispose();
            throw new Win32Exception(error);
        }
        _signIn = copy;
        _profile = info.Profile;
    }

    private static string ProfileDirectory(SafeAccessTokenHandle token)
    {
        var size = 260;
        var text = new StringBuilder(size);
        Native.Check(Native.GetUserProfileDirectory(token, text, ref size));
        return text.ToString();
    }

    /// <summary>
    /// Runs the password window as SYSTEM on its own desktop (see PasswordPrompt), out of reach of programs at the
    /// worker's level. Returns null when the user cancels.
    /// </summary>
    private char[]? AskPassword(uint session, PromptText text)
    {
        using var pipe = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        using var question = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        using var process = StartAsSystem(session, $"{Self} prompt {pipe.GetClientHandleAsString()} {question.GetClientHandleAsString()}", inherit: true);
        _prompt = process;
        if (_noticed.Any(Stops) || _screenLocked || _signedOut) CancelPrompt(); // came in before there was a window to close
        var bytes = new byte[1024];
        try
        {
            pipe.DisposeLocalCopyOfClientHandle();
            // The window closes itself; this is for a prompt that hangs.
            using var timeout = new System.Threading.Timer(_ => Native.TerminateProcess(process, PromptKilled), null, text.CloseAfter + TimeSpan.FromSeconds(30), Timeout.InfiniteTimeSpan);
            question.DisposeLocalCopyOfClientHandle();
            question.Write(Encoding.ASCII.GetBytes(text.Encode() + "\n")); // not on the command line, which Windows may log
            var length = 0;
            for (int read; length < bytes.Length && (read = pipe.Read(bytes, length, bytes.Length - length)) > 0;) length += read;
            Native.WaitForSingleObject(process, 5000);
            Native.Check(Native.GetExitCodeProcess(process, out var code));
            if (code == PasswordPrompt.Cancelled) return null;
            if (code == PromptKilled)
            {
                // Not waited for: while Windows' own question is on screen, the way back opens only afterwards.
                StartAsSystem(session, $"{Self} restore-desktop", inherit: false).Dispose();
                return null;
            }
            if (code != PasswordPrompt.Entered || length == 0)
            {
                // It may have died while its own desktop was showing.
                RunAsSystem(session, "restore-desktop");
                throw new InvalidOperationException($"The password window failed (code {code}).");
            }
            // LogonUser reads up to a terminating zero, which the new array already has.
            var password = new char[length / 2 + 1];
            Encoding.Unicode.GetChars(bytes, 0, length, password, 0);
            return password;
        }
        finally
        {
            Array.Clear(bytes);
            _prompt = null;
        }
    }

    /// <summary>Called when the service stops while the password window is open.</summary>
    public void CancelPrompt()
    {
        try { if (_prompt is { IsClosed: false } prompt) Native.TerminateProcess(prompt, PromptKilled); }
        catch (ObjectDisposedException) { }
    }

    private static void RunAsSystem(uint session, string arguments)
    {
        using var process = StartAsSystem(session, $"{Self} {arguments}", inherit: false);
        if (Native.WaitForSingleObject(process, 10_000) != 0 || !Native.GetExitCodeProcess(process, out var code) || code != 0)
            throw new InvalidOperationException("A helper step failed: " + arguments.Split(' ')[0]);
    }

    /// <summary>
    /// Starts this program or Sandboxie as SYSTEM in the user's session. It inherits the service's environment, where install.ps1
    /// turns .NET diagnostics off; nothing in it can be edited by ordinary programs.
    /// </summary>
    private static SafeProcessHandle StartAsSystem(uint session, string line, bool inherit)
    {
        using var self = WindowsIdentity.GetCurrent(TokenAccessLevels.AllAccess);
        Native.Check(Native.DuplicateTokenEx(self.AccessToken, Native.TokenAllAccess, IntPtr.Zero, 2, 1, out var copy));
        using var system = copy;
        Native.Check(Native.SetTokenInformation(system, Native.TokenSessionId, ref session, sizeof(uint)));
        return Native.StartProcess(system, line, IntPtr.Zero, AppContext.BaseDirectory, inherit);
    }

    public void Dispose()
    {
        try { Lock(); }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or IOException) { }
        finally
        {
            StopGuard();
            _vault.Dispose();
            _elevation.Dispose();
            _access.Dispose();
        }
        if (_signIn is null) return;
        Native.UnloadUserProfile(_signIn, _profile);
        _signIn.Dispose();
        _signIn = null;
    }
}
// by_claude
