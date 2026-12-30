// by_claude
using System.Text.Json;

namespace PrivacyBox;

internal sealed record AlertEntry(string Id, GuardEvent Event, string Action, bool Seen);

/// <summary>A list in a file that one program writes while others may be reading it.</summary>
internal static class JsonList
{
    private static readonly JsonSerializerOptions Json = new() { RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true };
    private const int PatienceMilliseconds = 500;

    // Uneven, so that the tries do not keep step with someone who opens the file at regular times.
    private static void Wait() => Thread.Sleep(Random.Shared.Next(1, 30));

    /// <summary>Empty when the file is missing or damaged, null when it cannot be read right now.</summary>
    public static T[]? Read<T>(string file) where T : class
    {
        var until = Environment.TickCount64 + PatienceMilliseconds;
        while (true)
        {
            try
            {
                // Copied and closed before it is parsed: the file cannot be replaced while anyone has it open.
                using var copy = new MemoryStream();
                using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) stream.CopyTo(copy);
                copy.Position = 0;
                return [.. (JsonSerializer.Deserialize<T?[]>(copy, Json) ?? []).OfType<T>()];
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or JsonException) { return []; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (Environment.TickCount64 >= until) return null;
                Wait();
            }
        }
    }

    /// <summary>Replaces the whole file, or leaves it as it was. False when someone keeps it open.</summary>
    public static bool Write<T>(string file, T[] items)
    {
        var next = file + ".new";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(items, Json);
        var until = Environment.TickCount64 + PatienceMilliseconds;
        while (true)
        {
            try
            {
                File.WriteAllBytes(next, bytes);
                File.Move(next, file, overwrite: true);
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (Environment.TickCount64 >= until) return false;
                Wait();
            }
        }
    }
}

/// <summary>What the guard saw and what was done about it. In Program Files, so ordinary programs can read it but not change it.</summary>
internal static class AlertLog
{
    private const int Limit = 500;
    private static readonly TimeSpan RepeatsWithin = TimeSpan.FromMinutes(1);
    private static readonly Lock Gate = new();
    // Any program that may read the file can also hold it open. What could not be written then waits here.
    private static readonly List<AlertEntry> Waiting = [];
    private static bool _seenWaiting;
    private static System.Threading.Timer? _again;

    internal static string Folder { get; set; } = Setup.ProgramFolder;
    private static string LogFile => Path.Combine(Folder, "alerts.json");

    /// <summary>For the service only. The same kind from the same program within a minute is not added again.</summary>
    public static void Add(GuardEvent e, string action)
    {
        lock (Gate)
        {
            if (Load().Any(a => a.Event.Kind == e.Kind && string.Equals(a.Event.Program, e.Program, StringComparison.OrdinalIgnoreCase)
                && (e.Time - a.Event.Time).Duration() < RepeatsWithin)) return;
            Waiting.Insert(0, new AlertEntry(Guid.NewGuid().ToString("N"), e, action, false));
            if (Waiting.Count > Limit) Waiting.RemoveAt(Limit);
            Store();
        }
    }

    /// <summary>Newest first.</summary>
    public static AlertEntry[] Load()
    {
        lock (Gate) return WithWaiting(JsonList.Read<AlertEntry>(LogFile) ?? []);
    }

    /// <summary>For the service only.</summary>
    public static void MarkSeen()
    {
        lock (Gate)
        {
            for (var i = 0; i < Waiting.Count; i++) Waiting[i] = Waiting[i] with { Seen = true };
            _seenWaiting = true;
            Store();
        }
    }

    private static AlertEntry[] WithWaiting(AlertEntry[] stored) =>
        [.. Waiting.Concat(_seenWaiting ? stored.Select(a => a with { Seen = true }) : stored).Take(Limit)];

    private static void Store()
    {
        lock (Gate)
        {
            if (Waiting.Count == 0 && !_seenWaiting) return;
            // Not written over a file that cannot be read: its entries would be lost.
            if (JsonList.Read<AlertEntry>(LogFile) is { } stored && JsonList.Write(LogFile, WithWaiting(stored)))
            {
                Waiting.Clear();
                _seenWaiting = false;
            }
            else (_again ??= new System.Threading.Timer(_ => Store())).Change(2000, Timeout.Infinite);
        }
    }
}
// by_claude
