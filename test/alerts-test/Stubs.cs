// by_claude
namespace PrivacyBox;

// The records are copies of the ones in Protocol.cs, which cannot be compiled here without the real ServiceClient.
internal sealed record Request(string Verb, string Arg = "", bool WholeFolder = false, string[]? Files = null);
internal sealed record AppState(string Id, string Name, string Exe, bool CannotHide, int[] Pids);
internal sealed record CopiedFile(string Path, long Size, DateTime Changed);
internal sealed record Reply(string Status, string Message = "", AppState[]? Apps = null, bool Unlocked = false, bool Paused = false, int AutoPauseMinutes = 0, string WhenWindowsLocks = "", string WhenUacShows = "", int NewAlerts = 0, string NewestAlert = "", string GuardProblem = "", string Encrypted = "", CopiedFile[]? Copied = null, int Skipped = 0)
{
    public static readonly Reply Ok = new("OK"), Cancelled = new("CANCELLED");
    public static Reply Error(string message) => new("ERROR", message);
}

/// <summary>No pipe: what would be sent is kept, and the test decides the answer.</summary>
internal static class ServiceClient
{
    public static readonly List<Request> Sent = [];
    public static Func<Request, Reply> Answer = _ => Reply.Ok;

    public static Reply Send(Request request, int connectMilliseconds = 5000)
    {
        lock (Sent) Sent.Add(request);
        return Answer(request);
    }
}

internal static class Setup
{
    public static readonly string ProgramFolder = Path.Combine(Path.GetTempPath(), "PrivacyBox.AlertsTest." + Environment.ProcessId);
    public static bool ServiceInstalled => true;
    public static bool Launch(string task = "setup") => false;
}

internal enum CheckResult { Pass, Fail, Unknown }
internal sealed record CheckLine(CheckResult Result, string Text);
internal static class SelfCheck { public static List<CheckLine> Run() => []; }

internal static class FileAdder
{
    public static void AddToSendTo() { }
    public static void OfferToDelete(IWin32Window? owner, string[] chosen, Reply reply) { }
}

internal static class BoxWindows
{
    public static List<IntPtr> Of(IReadOnlyCollection<int> pids) => [];
    public static bool IsHidden(IntPtr window) => true;
}
// by_claude
