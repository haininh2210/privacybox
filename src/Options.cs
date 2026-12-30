// by_claude
using System.Text.Json;

namespace PrivacyBox;

/// <summary>Settings of the program. In Program Files, so only the service can change them.</summary>
internal sealed record Options(int AutoPauseMinutes = 10, string WhenWindowsLocks = Options.Lock, string WhenUacShows = Options.Pause)
{
    public const string Lock = "lock", Pause = "pause", Nothing = "nothing", Warn = "warn";
    private static readonly string OptionsFile = Path.Combine(AppContext.BaseDirectory, "settings.json");

    // Any program may hold the file open. The service then goes on with what it last read, not with the defaults.
    private static Options _last = new();

    public static Options Load()
    {
        try { return _last = JsonSerializer.Deserialize<Options>(File.ReadAllText(OptionsFile)) ?? new Options(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return _last; }
    }

    public static void Save(Options options) => File.WriteAllText(OptionsFile, JsonSerializer.Serialize(options));
}
// by_claude
