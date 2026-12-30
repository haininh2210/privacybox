// by_claude
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace PrivacyBox;

/// <summary>Publisher is set for a signed program, Sha256 for one without a signature; the other one is empty.</summary>
internal sealed record TrustedProgram(string Path, string Publisher, string Sha256);

/// <summary>
/// Programs the user chose to trust. A path alone proves nothing, because many folders can be written by any program:
/// a signed file is known by path and publisher, so that updates keep working, an unsigned one by path and contents.
/// </summary>
internal static partial class TrustedPrograms
{
    private static readonly Lock Gate = new();

    /// <summary>They run whatever they are given, so trusting one would trust all of that.</summary>
    private static readonly HashSet<string> RunsAnything = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "powershell_ise", "pwsh", "wscript", "cscript", "mshta", "bash", "sh", "zsh", "wsl", "wslhost", "git-bash", "git-cmd", "mintty",
        "conhost", "openconsole", "windowsterminal", "wt",
        "python", "pythonw", "py", "pyw", "node", "java", "javaw", "ruby", "rubyw", "perl", "php", "lua", "tclsh", "wish", "deno", "bun", "dotnet", ".NET Host", "csi", "fsi",
        "autohotkey", "autohotkeyu", "autohotkeya", "autoit",
        "rundll", "regsvr", "msbuild", "msiexec", "installutil", "regasm", "regsvcs", "dllhost", "svchost", "taskhostw", "mmc", "forfiles", "pcalua", "wmic",
        "certutil", "reg", "regedit", "net", "net1", "netsh", "bitsadmin", "mavinject", "scriptrunner", "robocopy", "xcopy", "esentutl", "tar", "curl", "ssh", "scp", "sftp", "rclone", "7z", "7za", "7zg", "rar", "winrar",
        "wsmprovhost", "hh", "msdt", "explorer", "runas", "schtasks", "sc", "psexec", "sudo", "gsudo",
    };

    internal static string Folder { get; set; } = Setup.ProgramFolder;
    private static string ListFile => System.IO.Path.Combine(Folder, "trusted.json");

    public static TrustedProgram[] Load() => JsonList.Read<TrustedProgram>(ListFile) ?? [];

    /// <summary>For the service: is the file at this path, as it is now, trusted?</summary>
    public static bool Contains(string path)
    {
        // The list first, so that no file is opened only because someone named it.
        if (Full(path) is not { } full || Load().FirstOrDefault(t => Same(t.Path, full)) is not { } trusted) return false;
        // A name that Windows would tidy up ("C:\Program Files.\...") belongs to another file than the one it turns into.
        if (!Same(full, path)) return false;
        // Whoever may read a file can also make opening it wait.
        var examined = Task.Run(() => Examine(full).Now);
        return examined.Wait(TimeSpan.FromSeconds(3)) && examined.Result is { } now && now.Publisher == trusted.Publisher && now.Sha256 == trusted.Sha256;
    }

    /// <summary>What trusting this file would save, to be shown to the user first.</summary>
    public static (TrustedProgram? Now, string? Refusal) Describe(string path) =>
        Full(path) is { } full && Same(full, path) && !full.StartsWith(@"\\", StringComparison.Ordinal) ? Examine(full) : (null, "Only a program on this computer can be trusted.");

    /// <summary>Saves what the user was shown, provided the file is still the same. Null when added, else why not.</summary>
    public static string? Add(TrustedProgram shown) => Describe(shown.Path).Now == shown ? Add(shown.Path) : "The file has changed. Try again.";

    /// <summary>For the service: null when added, else why not.</summary>
    public static string? Add(string path)
    {
        // Not over the network: the service would sign in to whatever computer a request names.
        if (Full(path) is not { } full || full.StartsWith(@"\\", StringComparison.Ordinal)) return "Only a program on this computer can be trusted.";
        var (now, refusal) = Examine(full);
        if (now is null) return refusal;
        lock (Gate)
        {
            if (JsonList.Read<TrustedProgram>(ListFile) is not { } list) return "Cannot read the list of trusted programs right now. Try again.";
            return JsonList.Write(ListFile, [.. list.Where(t => !Same(t.Path, full)), now]) ? null : "Cannot save the list of trusted programs right now. Try again.";
        }
    }

    public static void Remove(string path)
    {
        lock (Gate)
        {
            // Thrown, not ignored: the user must not believe that trust is gone when it is not.
            var list = JsonList.Read<TrustedProgram>(ListFile) ?? throw new IOException("Cannot read the list of trusted programs right now. Try again.");
            if (!JsonList.Write(ListFile, [.. list.Where(t => !Same(t.Path, path))])) throw new IOException("Cannot save the list of trusted programs right now. Try again.");
        }
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static string? Full(string path) => System.IO.Path.IsPathFullyQualified(path) && !path.Contains('\0') ? System.IO.Path.GetFullPath(path) : null;

    /// <summary>The entry that would trust the file as it is now, or why there can be none.</summary>
    private static (TrustedProgram? Now, string? Refusal) Examine(string path)
    {
        var name = System.IO.Path.GetFileName(path);
        try
        {
            // Held so that nobody can change the file between the checks: they are all about the same contents.
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var version = FileVersionInfo.GetVersionInfo(path); // still tells what a renamed copy really is
            if (new[] { name, version.OriginalFilename, version.InternalName }.Any(RunsOtherCode))
                return (null, $"{name} can run any script or program, so trusting it would trust whatever it runs. It cannot be trusted.");
            var publisher = Signature.Publisher(path) ?? "";
            return (new TrustedProgram(path, publisher, publisher.Length > 0 ? "" : Convert.ToHexString(SHA256.HashData(held))), null);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return (null, $"{name} is no longer there."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return (null, $"Cannot read {name}. It may be in use or protected.");
        }
    }

    private static bool RunsOtherCode(string? name) => !string.IsNullOrEmpty(name) && RunsAnything.Contains(VersionAndExtension().Replace(name, ""));

    [GeneratedRegex(@"(\d[\d.]*t?)?(\.(exe|com|scr|dll))?(\.mui)?$", RegexOptions.IgnoreCase)] private static partial Regex VersionAndExtension();
}
// by_claude
