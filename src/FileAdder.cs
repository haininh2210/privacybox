// by_claude
namespace PrivacyBox;

/// <summary>Adds files to the vault from the user's side: the button, drag and drop, and Explorer's "Send to" menu.</summary>
internal static class FileAdder
{
    /// <summary>To be called after the service has copied the files. An original that has changed since then is kept.</summary>
    public static void OfferToDelete(IWin32Window? owner, string[] chosen, Reply reply)
    {
        var copied = reply.Copied ?? [];
        var skipped = reply.Skipped == 0 ? "" : $"\n\n{reply.Skipped} link(s) were not copied and stay where they are.";
        if (MessageBox.Show(owner, $"{copied.Length} file(s) copied into the vault.{skipped}\n\nDelete the originals? They are deleted for good, without the Recycle Bin.", "PrivacyBox",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var failed = new List<string>();
        foreach (var file in copied)
        {
            try
            {
                var now = new FileInfo(file.Path);
                if (!now.Exists) continue;
                if (now.Length == file.Size && now.LastWriteTimeUtc == file.Changed) now.Delete();
                else failed.Add(file.Path + " (changed after it was copied)");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { failed.Add(file.Path); }
        }
        foreach (var folder in chosen.Where(Directory.Exists)) RemoveEmpty(folder);
        if (failed.Count > 0) MessageBox.Show(owner, $"{failed.Count} original(s) were not deleted, for example:\n{failed[0]}", "PrivacyBox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    private static void RemoveEmpty(string folder)
    {
        try
        {
            if (File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint)) return;
            foreach (var below in Directory.GetDirectories(folder)) RemoveEmpty(below);
            if (!Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>For "Send to": one request without the main window.</summary>
    public static int Run(string[] chosen)
    {
        var reply = ServiceClient.Send(new Request("import", Files: chosen));
        if (reply.Status == "ERROR") return Fail(reply.Message);
        if (reply.Status == "OK") OfferToDelete(null, chosen, reply);
        return 0;
    }

    private static int Fail(string message)
    {
        MessageBox.Show(message, "PrivacyBox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        return 1;
    }

    /// <summary>Puts PrivacyBox in Explorer's "Send to" menu of the signed-in user.</summary>
    public static void AddToSendTo()
    {
        try
        {
            var link = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SendTo), "PrivacyBox.lnk");
            var program = Path.Combine(Setup.ProgramFolder, "PrivacyBox.exe");
            if (File.Exists(link) || !File.Exists(program)) return;
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
            var shortcut = shell.CreateShortcut(link);
            shortcut.TargetPath = program;
            shortcut.Arguments = "add-files";
            shortcut.Save();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException) { } // only a convenience
    }
}
// by_claude
