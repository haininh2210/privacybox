// by_claude
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace PrivacyBox;

/// <summary>Exe is a full path, or a path below the program's folder for apps kept there.</summary>
internal sealed record AppEntry(string Name, string Exe, string Args, bool CannotHide = false)
{
    [JsonIgnore] public string FullPath => Path.Combine(AppContext.BaseDirectory, Exe);
}

/// <summary>The app list. It lives in Program Files, so only the service and administrators can change it.</summary>
internal static partial class AppCatalog
{
    public static readonly string AppsFolder = Path.Combine(AppContext.BaseDirectory, "apps");
    private static readonly string ListFile = Path.Combine(AppContext.BaseDirectory, "apps.json");
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static Dictionary<string, AppEntry> Load() =>
        File.Exists(ListFile) ? JsonSerializer.Deserialize<Dictionary<string, AppEntry>>(File.ReadAllText(ListFile), Json) ?? [] : [];

    public static void Save(Dictionary<string, AppEntry> apps)
    {
        var next = ListFile + ".new";
        File.WriteAllText(next, JsonSerializer.Serialize(apps, Json));
        File.Move(next, ListFile, overwrite: true);
    }

    public static string NewId(string name, Dictionary<string, AppEntry> apps)
    {
        var stem = NotIdCharacter().Replace(name.ToLowerInvariant(), "");
        if (stem.Length == 0) stem = "app";
        if (stem.Length > 20) stem = stem[..20];
        var id = stem;
        for (var i = 2; apps.ContainsKey(id) || Directory.Exists(Path.Combine(AppsFolder, id)); i++) id = stem + i;
        return id;
    }

    /// <summary>Copied programs are closed to other accounts, so the window gets their pictures from here.</summary>
    private static string IconFile(string id) => Path.Combine(AppContext.BaseDirectory, "icons", id + ".png");

    public static void SaveIcon(string id, string exe)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(IconFile(id))!);
        using var icon = Icon.ExtractAssociatedIcon(exe);
        using var picture = icon?.ToBitmap();
        picture?.Save(IconFile(id));
    }

    public static void DeleteIcon(string id) => File.Delete(IconFile(id));

    public static Bitmap? LoadIcon(string id, string exe)
    {
        try
        {
            if (File.Exists(IconFile(id))) return new Bitmap(IconFile(id));
            using var icon = File.Exists(exe) ? Icon.ExtractAssociatedIcon(exe) : null;
            return icon?.ToBitmap();
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Sandboxie cannot hide windows drawn by Chromium 128 or later (Sandboxie issue 4302), Electron apps included.</summary>
    public static bool LooksLikeChromium(string folder) =>
        Directory.EnumerateFiles(folder, "chrome_100_percent.pak", new EnumerationOptions
        {
            RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
        }).Any();

    [GeneratedRegex("[^a-z0-9]")] private static partial Regex NotIdCharacter();
}
// by_claude
