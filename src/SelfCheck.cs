// by_claude
using System.Diagnostics;

namespace PrivacyBox;

internal enum CheckResult { Pass, Fail, Unknown }
internal sealed record CheckLine(CheckResult Result, string Text);

/// <summary>Tries, with an ordinary program's rights, what a program outside should not be able to do.</summary>
internal static class SelfCheck
{
    public static List<CheckLine> Run()
    {
        var lines = new List<CheckLine>();
        void Add(bool pass, string good, string bad) => lines.Add(new(pass ? CheckResult.Pass : CheckResult.Fail, pass ? good : bad));

        if (Environment.IsPrivilegedProcess)
            return [new(CheckResult.Unknown, "PrivacyBox is running as administrator, so the results would be wrong. Open it normally and try again.")];

        var list = ServiceClient.Send(new Request("list"));
        Add(list.Status == "OK", "The service is running", "The service is not responding: " + list.Message + " Try Tools > Restart service");

        Add(!CanWrite(Setup.ProgramFolder), "Program files cannot be changed", "Program files can be changed from outside");
        Add(list.Encrypted is "open" or "locked", list.Encrypted == "open" ? "Private data is in the encrypted vault (now open; Lock closes it)" : "Private data is in the encrypted vault, and the vault is locked",
            "There is no encrypted vault yet. It is made when you first open an app");
        Add(!CanList(Vault.Folder), "The vault file cannot be read from outside", "The vault file can be read from outside");
        Add(!CanList(Setup.DataFolder), "Data in the box cannot be read", "Data in the box can be read from outside");
        var profile = Path.Combine(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!, AppLauncher.Account);
        Add(!CanList(profile), "The PrivacyBox account folder cannot be read", "The PrivacyBox account folder can be read");

        var cover = Sandbox.Get(AppLauncher.Box, "CoverBoxedWindows");
        Add(cover == "y", "Capture protection is on", "Capture protection is off");
        // Writes the value that is already there, so nothing changes even if it is let through.
        Add(cover is not null && Sandbox.Set(AppLauncher.Box, "CoverBoxedWindows", cover) != 0, "Sandboxie settings are locked with a password",
            "Sandboxie settings can be changed. Run Tools > Update or repair");

        if (list.Encrypted == "open")
            Add(list.GuardProblem.Length == 0, "Watching for programs that get administrator rights or open private data", "Not watching for other programs: " + list.GuardProblem);

        foreach (var app in list.Apps ?? [])
        {
            if (app.Pids.Length > 0)
            {
                Add(!app.Pids.Any(BoxWindows.CanReadMemory), $"{app.Name}: memory cannot be read (processes: {app.Pids.Length})", $"{app.Name}: memory can be read from outside");
                var windows = BoxWindows.Of(app.Pids);
                if (windows.Count == 0) lines.Add(new(CheckResult.Unknown, $"{app.Name}: no open window to test screen capture"));
                else Add(windows.All(BoxWindows.IsHidden), $"{app.Name}: windows are hidden from screen capture", $"{app.Name}: windows can be captured");
            }
            var outside = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(app.Exe));
            if (outside.Any(p => !app.Pids.Contains(p.Id))) lines.Add(new(CheckResult.Fail, $"{app.Name}: a copy is running outside PrivacyBox, and that copy is not protected"));
            foreach (var p in outside) p.Dispose();
        }
        if (list.Apps is { } apps && apps.All(a => a.Pids.Length == 0)) lines.Add(new(CheckResult.Unknown, "No private app is open. Open one and try again to check screen capture and memory."));
        return lines;
    }

    private static bool CanList(string folder)
    {
        try { _ = Directory.GetFileSystemEntries(folder); return true; }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return false; }
    }

    private static bool CanWrite(string folder)
    {
        try { using var file = new FileStream(Path.Combine(folder, Path.GetRandomFileName()), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose); return true; }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return false; }
    }
}
// by_claude
