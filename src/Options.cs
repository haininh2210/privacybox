// by_claude
using System.Text.Json;

namespace PrivacyBox;

/// <summary>Settings of the program. In Program Files, so only the service can change them.</summary>
internal sealed record Options(int AutoPauseMinutes = 10, string WhenWindowsLocks = Options.Lock)
{
    public const string Lock = "lock", Pause = "pause", Nothing = "nothing";
    private static readonly string OptionsFile = Path.Combine(AppContext.BaseDirectory, "settings.json");

    public static Options Load()
    {
        try { return JsonSerializer.Deserialize<Options>(File.ReadAllText(OptionsFile)) ?? new Options(); }
        catch (Exception e) when (e is IOException or JsonException) { return new Options(); }
    }

    public static void Save(Options options) => File.WriteAllText(OptionsFile, JsonSerializer.Serialize(options));
}
// by_claude
