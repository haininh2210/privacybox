// by_claude
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;

namespace PrivacyBox;

/// <summary>What the window asks of the service. No password is ever in here; the service asks for it on its own screen.</summary>
internal sealed record Request(string Verb, string Arg = "", bool WholeFolder = false, string[]? Files = null);

internal sealed record AppState(string Id, string Name, string Exe, bool CannotHide, int[] Pids);

/// <summary>A file as it was when it was copied into the vault, so that only an unchanged original is deleted.</summary>
internal sealed record CopiedFile(string Path, long Size, DateTime Changed);

/// <summary>Status is OK, CANCELLED or ERROR.</summary>
internal sealed record Reply(string Status, string Message = "", AppState[]? Apps = null, bool Unlocked = false, bool Paused = false, int AutoPauseMinutes = 0, string WhenWindowsLocks = "", string WhenUacShows = "", int NewAlerts = 0, string GuardProblem = "", string NewestAlert = "", string Encrypted = "", CopiedFile[]? Copied = null, int Skipped = 0)
{
    public static readonly Reply Ok = new("OK"), Cancelled = new("CANCELLED");
    public static Reply Error(string message) => new("ERROR", message);
}

internal static class ServiceClient
{
    public static Reply Send(Request request, int connectMilliseconds = 5000)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", Program.PipeName, PipeAccessRights.ReadWrite, PipeOptions.None,
                TokenImpersonationLevel.Identification, HandleInheritability.None);
            pipe.Connect(connectMilliseconds);
            using var writer = new StreamWriter(pipe, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, leaveOpen: true);
            writer.Write(JsonSerializer.Serialize(request) + "\n");
            return JsonSerializer.Deserialize<Reply>(reader.ReadLine() ?? "null") ?? Reply.Error("The service closed the connection.");
        }
        catch (Exception e) when (e is System.TimeoutException or IOException or UnauthorizedAccessException or JsonException)
        {
            return Reply.Error("Cannot connect to the PrivacyBox service: " + e.Message);
        }
    }
}
// by_claude
