// by_claude
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;

namespace PrivacyBox;

/// <summary>
/// Takes requests one at a time. Any program may send one: every request that opens or changes something leads to the
/// password window, which says what was asked. The password never travels through this pipe.
/// </summary>
internal sealed class BoxService : ServiceBase
{
    private const int MaxRequestBytes = 1 << 20;
    private readonly CancellationTokenSource _stop = new();
    private readonly AppLauncher _launcher = new();
    private Task? _loop;
    private readonly Lock _waitLock = new();
    private CancellationTokenSource? _wait;

    public BoxService()
    {
        ServiceName = "PrivacyBox";
        CanHandleSessionChangeEvent = CanShutdown = true;
        _launcher.Wake = () => { lock (_waitLock) _wait?.Cancel(); };
    }

    protected override void OnSessionChange(SessionChangeDescription change)
    {
        if (change.Reason == SessionChangeReason.SessionLock) _launcher.ScreenLocked();
        if (change.Reason is SessionChangeReason.SessionLogoff or SessionChangeReason.ConsoleDisconnect) _launcher.SignedOut();
    }

    protected override void OnStart(string[] args) => _loop = Task.Run(() => ServeAsync(_stop.Token));

    protected override void OnShutdown() => OnStop();

    protected override void OnStop()
    {
        RequestAdditionalTime(110_000); // closing the apps and the vault
        _stop.Cancel();
        _launcher.CancelPrompt();
        try { _loop?.Wait(TimeSpan.FromSeconds(50)); } catch (AggregateException) { }
        _launcher.Dispose();
    }

    /// <summary>One pipe is kept for the service's whole life, so no other program can take its name between requests.</summary>
    private async Task ServeAsync(CancellationToken stop)
    {
        NamedPipeServerStream? pipe = null;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                pipe ??= CreatePipe();
                using (var wait = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    wait.CancelAfter(TimeSpan.FromSeconds(3));
                    lock (_waitLock) _wait = wait;
                    if (_launcher.HasNews) wait.Cancel(); // came in before there was a wait to end
                    try { await pipe.WaitForConnectionAsync(wait.Token); }
                    catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                    {
                        Tick();
                        continue;
                    }
                    finally { lock (_waitLock) _wait = null; }
                }
                string request;
                using (var limit = TimeLimit(stop)) request = await ReadRequestAsync(pipe, limit.Token);
                var answer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(Handle(request)) + "\n");
                using (var limit = TimeLimit(stop, 15)) await pipe.WriteAsync(answer, limit.Token); // an import lists every file
                using (var limit = TimeLimit(stop)) await pipe.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false, limit.Token); // until the client has read it and closed
            }
            catch (OperationCanceledException) { }
            catch (IOException) when (pipe is not null) { }
            catch (Exception e)
            {
                Log("Request loop: " + e);
                try { await Task.Delay(5000, stop); } catch (OperationCanceledException) { }
            }
            try { if (pipe is not null) pipe.Disconnect(); }
            catch (InvalidOperationException) { }
            catch (IOException) { pipe!.Dispose(); pipe = null; }
            Tick();
        }
        pipe?.Dispose();
    }

    private void Tick()
    {
        try { _launcher.Tick(); }
        catch (Exception e) { Log("Between requests: " + e); }
    }

    private static CancellationTokenSource TimeLimit(CancellationToken stop, int seconds = 3)
    {
        var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(TimeSpan.FromSeconds(seconds));
        return limit;
    }

    private Reply Handle(string text)
    {
        try
        {
            return JsonSerializer.Deserialize<Request>(text) switch
            {
                { Verb: "list" } => _launcher.List(),
                { Verb: "open", Arg: { } id } => _launcher.Open(id),
                { Verb: "lock" } => _launcher.Lock(),
                { Verb: "add", Arg: { } path } request => _launcher.Add(path, request.WholeFolder),
                { Verb: "remove", Arg: { } id } => _launcher.Remove(id),
                { Verb: "pause" } => _launcher.Pause(),
                { Verb: "unlock" } => _launcher.Unlock(),
                { Verb: "auto-pause", Arg: { } minutes } => _launcher.SetAutoPause(minutes),
                { Verb: "when-windows-locks", Arg: { } what } => _launcher.SetWhenWindowsLocks(what),
                { Verb: "when-uac-shows", Arg: { } what } => _launcher.SetWhenUacShows(what),
                { Verb: "trust", Arg: { } path } => _launcher.Trust(path),
                { Verb: "untrust", Arg: { } path } => _launcher.StopTrusting(path),
                { Verb: "alerts-seen" } => _launcher.AlertsSeen(),
                { Verb: "sandbox-password" } => _launcher.ShowSandboxPassword(),
                { Verb: "files" } => _launcher.OpenFiles(),
                { Verb: "import", Files: { } files } when files.All(f => f is not null) => _launcher.Import(files),
                { Verb: "export" } => _launcher.Export(),
                { Verb: "password" } => _launcher.ChangePassword(),
                _ => Reply.Error("Invalid request."),
            };
        }
        catch (JsonException) { return Reply.Error("Invalid request."); }
        catch (Exception e)
        {
            Log("Request failed: " + e);
            return Reply.Error("Could not do that: " + e.Message);
        }
    }

    private static async Task<string> ReadRequestAsync(Stream pipe, CancellationToken cancel)
    {
        var text = new List<byte>();
        var one = new byte[1];
        while (text.Count < MaxRequestBytes && await pipe.ReadAsync(one, cancel) == 1 && one[0] != '\n') text.Add(one[0]);
        return Encoding.UTF8.GetString([.. text]).TrimStart('\uFEFF');
    }

    internal static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return NamedPipeServerStreamAcl.Create(Program.PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 1024, 1024, security);
    }

    private void Log(string text)
    {
        try { EventLog.WriteEntry(text, EventLogEntryType.Error); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException) { }
    }
}
// by_claude
