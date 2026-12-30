// by_claude
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// Moves files between the user's folders and the private account's Documents folder inside the vault. The service touches
/// the user's side only with the user's rights, so it cannot be used to read or write anything the user could not.
/// </summary>
internal static class PrivateFiles
{
    public const string TakeOutName = "Take out";
    private static readonly EnumerationOptions All = new() { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
    // Where Sandboxie keeps the boxed user's own Documents folder.
    private static readonly string Documents = Path.Combine(Vault.BoxFolder, "user", "current", "Documents");
    private static string TakeOut => Path.Combine(Documents, TakeOutName);

    /// <summary>An app in the box could turn these folders into links to somewhere else, which the service must not follow.</summary>
    public static void MakeFolders()
    {
        Directory.CreateDirectory(TakeOut);
        CheckNoLinks(TakeOut);
    }

    private static void CheckNoLinks(string path)
    {
        for (var folder = new DirectoryInfo(path); folder.FullName != Vault.BoxFolder; folder = folder.Parent!)
            if (folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidOperationException("The private files folder is a link. Not used.");
    }

    public static string? Refuse(string path) =>
        path.Length > 1000 || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.IndexOf(':', 2) >= 0 || Path.GetFullPath(path) != path
            ? "The path is not valid: " + AppImporter.Printable(path) : null;

    /// <summary>
    /// The files behind the chosen files and folders, each with its place below Documents. Links are left out and counted;
    /// a folder that cannot be read stops everything, so nothing is missed silently.
    /// </summary>
    public static ((string Source, string Place)[] Files, int Skipped) Expand(string[] chosen)
    {
        var everything = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = false };
        var files = new List<(string, string)>();
        var skipped = 0;
        foreach (var path in chosen)
        {
            if (!Directory.Exists(path))
            {
                files.Add((path, Path.GetFileName(path)));
                continue;
            }
            var parent = Path.GetDirectoryName(path) ?? throw new InvalidOperationException("A whole drive cannot be added.");
            var found = new System.IO.Enumeration.FileSystemEnumerable<(string Path, bool Link, bool Folder)>(path,
                (ref System.IO.Enumeration.FileSystemEntry e) => (e.ToFullPath(), e.Attributes.HasFlag(FileAttributes.ReparsePoint), e.IsDirectory), everything)
            {
                ShouldRecursePredicate = (ref System.IO.Enumeration.FileSystemEntry e) => !e.Attributes.HasFlag(FileAttributes.ReparsePoint),
            };
            foreach (var (item, link, folder) in found)
            {
                if (link) skipped++;
                else if (!folder) files.Add((item, Path.GetRelativePath(parent, item)));
                if (files.Count > MaxFiles) throw new InvalidOperationException($"More than {MaxFiles:N0} files. Add them in smaller parts.");
            }
        }
        return ([.. files], skipped);
    }

    private const int MaxFiles = 20_000;

    /// <summary>Kinds that only hold content. Anything else could run something when it is opened in the box.</summary>
    public static bool IsPlainContent(string file) => Path.GetExtension(file).ToLowerInvariant() is ".jpg" or ".jpeg" or ".png" or ".gif" or ".bmp" or ".webp" or ".heic" or ".tif" or ".tiff"
        or ".txt" or ".md" or ".csv" or ".json" or ".log" or ".pdf" or ".docx" or ".xlsx" or ".pptx" or ".zip" or ".rar" or ".7z"
        or ".mp3" or ".wav" or ".m4a" or ".flac" or ".ogg" or ".mp4" or ".mkv" or ".mov" or ".avi" or ".webm";

    public static CopiedFile[] Import(SafeAccessTokenHandle user, (string Source, string Place)[] files)
    {
        var copied = new List<CopiedFile>();
        foreach (var (source, place) in files)
        {
            var target = Path.Combine(Documents, place);
            var folder = Path.GetDirectoryName(target)!;
            Directory.CreateDirectory(folder);
            CheckNoLinks(folder);
            using var input = UserFiles.OpenRead(user, source, FileShare.Read);
            var original = new CopiedFile(source, input.Length, File.GetLastWriteTimeUtc(input.SafeFileHandle));
            Copy(input, name => new FileStream(name, FileMode.CreateNew, FileAccess.Write), target);
            copied.Add(original);
        }
        return [.. copied];
    }

    public static string PlaceOf(string file) => Path.GetRelativePath(TakeOut, file);

    public static string[] Waiting() => Directory.Exists(TakeOut) ? Directory.GetFiles(TakeOut, "*", All) : [];

    /// <summary>Copies the waiting files out and then removes them from the Take out folder.</summary>
    public static void Export(SafeAccessTokenHandle user, string[] files, string folder)
    {
        foreach (var file in files)
        {
            var target = Path.Combine(folder, Path.GetRelativePath(TakeOut, file));
            using (var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
                AsUser(user, () =>
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    Copy(input, name => new FileStream(name, FileMode.CreateNew, FileAccess.Write), target);
                    return true;
                });
            File.SetAttributes(file, FileAttributes.Normal); // a read-only file could not be deleted
            File.Delete(file);
        }
    }

    /// <summary>Never overwrites: a taken name gets a number.</summary>
    private static void Copy(Stream input, Func<string, FileStream> create, string target)
    {
        var name = target;
        for (var i = 2; ; i++)
        {
            FileStream output;
            try { output = create(name); }
            catch (IOException) when (File.Exists(name) && i < 1000)
            {
                name = Path.Combine(Path.GetDirectoryName(target)!, $"{Path.GetFileNameWithoutExtension(target)} ({i}){Path.GetExtension(target)}");
                continue;
            }
            try
            {
                using (output)
                {
                    input.CopyTo(output);
                    output.Flush(flushToDisk: true); // the original may be deleted next
                }
                return;
            }
            catch
            {
                File.Delete(name); // no half copies, for example when the disk is full
                throw;
            }
        }
    }

    private static T AsUser<T>(SafeAccessTokenHandle user, Func<T> act) => WindowsIdentity.RunImpersonated(user, act);
}
// by_claude
