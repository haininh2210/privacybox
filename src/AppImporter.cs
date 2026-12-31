// by_claude
using System.Diagnostics;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>
/// Prepares a program for the list. A program other apps can edit is copied into Program Files first, so what the user
/// approved is what will run. Files are read with the user's rights: the service must not copy out what the user cannot read.
/// </summary>
internal sealed class AppImporter(SafeAccessTokenHandle user, string source, bool wholeFolder) : IDisposable
{
    private const long MaxBytes = 4L << 30;
    private const int MaxFiles = 50_000;
    private static readonly string Staging = Path.Combine(AppCatalog.AppsFolder, ".staging");
    private readonly string _folder = Path.GetDirectoryName(source)!;

    public bool InPlace { get; private set; }
    public string Name { get; private set; } = "";
    public string? Publisher { get; private set; }
    public bool CannotHide { get; private set; }
    /// <summary>What was copied, and how many programs and libraries in it are not signed by the app's publisher.</summary>
    public int Files { get; private set; } = 1;
    public int OtherCode { get; private set; }

    /// <summary>Returns why the path cannot be used, or null.</summary>
    public static string? Refuse(string path)
    {
        if (path.Length > 1000 || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)
            || path.IndexOf(':', 2) >= 0 || path.IndexOfAny(['"', '\r', '\n', '\0']) >= 0 || Path.GetFullPath(path) != path)
            return "The path is not valid.";
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return "Only .exe files can be added.";
        if (path.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase)) return "Apps from the Microsoft Store are not supported yet.";
        if (path.StartsWith(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase)) return "This file already belongs to PrivacyBox.";
        return null;
    }

    /// <summary>Copies everything (or, in Program Files, just inspects it) before the user is asked, so what is approved is what is stored.</summary>
    public string? Prepare()
    {
        var length = AsUser(() => File.Exists(source) ? new FileInfo(source).Length : 0);
        if (length == 0) return "File not found, or it is only a shortcut to a Store app.";
        if (length > MaxBytes / 4) return "The .exe file is larger than 1 GB.";
        InPlace = IsProtected();
        var exe = source;
        if (!InPlace)
        {
            Clear();
            CreateStaging();
            exe = Path.Combine(Staging, Path.GetFileName(source));
            Copy(source, exe);
            if (wholeFolder) CopyFolder();
        }
        var version = FileVersionInfo.GetVersionInfo(exe);
        Name = Clean(version.ProductName) ?? Clean(version.FileDescription) ?? Path.GetFileNameWithoutExtension(source);
        Publisher = Signature.Publisher(exe);
        CannotHide = InPlace ? AsUser(() => AppCatalog.LooksLikeChromium(_folder)) : AppCatalog.LooksLikeChromium(Staging);
        if (!InPlace)
        {
            var copied = Directory.GetFiles(Staging, "*", SearchOption.AllDirectories);
            Files = copied.Length;
            OtherCode = copied.Count(f => f != exe && IsCode(f) && (Publisher is null || Signature.Publisher(f) != Publisher));
        }
        return null;
    }

    public AppEntry Finish(string id)
    {
        if (InPlace) return new AppEntry(Name, source, "", CannotHide);
        Directory.Move(Staging, Path.Combine(AppCatalog.AppsFolder, id));
        return new AppEntry(Name, Path.Combine("apps", id, Path.GetFileName(source)), "", CannotHide);
    }

    /// <summary>The copy is open to the private account only: an app's folder may hold more than the program.</summary>
    private static void CreateStaging()
    {
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        void Allow(IdentityReference who, FileSystemRights rights) => access.AddAccessRule(new FileSystemAccessRule(who, rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        using var service = WindowsIdentity.GetCurrent();
        Allow(service.User!, FileSystemRights.FullControl);
        Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
        Allow(new NTAccount(Environment.MachineName, AppLauncher.Account), FileSystemRights.ReadAndExecute);
        Directory.CreateDirectory(AppCatalog.AppsFolder);
        new DirectoryInfo(Staging).Create(access);
    }

    private void CopyFolder()
    {
        var all = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
        var files = AsUser(() => new DirectoryInfo(_folder).EnumerateFiles("*", all).Take(MaxFiles + 1).Select(f => (f.FullName, f.Length)).ToArray());
        if (files.Length > MaxFiles || files.Sum(f => f.Length) > MaxBytes)
            throw new InvalidOperationException("The app folder is too large (over 4 GB or 50,000 files).");
        foreach (var (file, _) in files)
        {
            if (string.Equals(file, source, StringComparison.OrdinalIgnoreCase)) continue; // the approved copy is already there
            var relative = Path.GetRelativePath(_folder, file);
            // Telegram keeps the signed-in session next to the program. Private data must not be copied along.
            if (relative.StartsWith(@"tdata\", StringComparison.OrdinalIgnoreCase)) continue;
            var target = Path.Combine(Staging, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            Copy(file, target);
        }
    }

    private void Copy(string from, string to)
    {
        using var input = UserFiles.OpenRead(user, from, FileShare.ReadWrite | FileShare.Delete);
        using var output = new FileStream(to, FileMode.CreateNew, FileAccess.Write);
        input.CopyTo(output);
    }

    private bool IsProtected() => IsProtected(user, source);

    /// <summary>True for a program in Program Files that the user's own programs may not write to.</summary>
    public static bool IsProtected(SafeAccessTokenHandle user, string source)
    {
        string[] roots = [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)];
        if (!roots.Any(root => root.Length > 0 && source.StartsWith(root + @"\", StringComparison.OrdinalIgnoreCase))) return false;
        return WindowsIdentity.RunImpersonated(user, () =>
        {
            var folder = Path.GetDirectoryName(source)!;
            var all = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true };
            return Directory.EnumerateDirectories(folder, "*", all).Prepend(folder).All(CannotAdd)
                && Directory.EnumerateFiles(folder, "*", all).Where(IsCode).All(CannotChange);
        });
    }

    /// <summary>For trust only: directly in the Windows folder, where tools such as Sysmon put themselves. Not deeper; there Windows keeps its own tools, and folders open to all.</summary>
    public static bool IsInWindowsFolder(SafeAccessTokenHandle user, string source)
    {
        var folder = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.Equals(Path.GetDirectoryName(source), folder, StringComparison.OrdinalIgnoreCase)) return false;
        return WindowsIdentity.RunImpersonated(user, () => CannotAdd(folder) && Directory.EnumerateFiles(folder).Where(IsCode).All(CannotChange));
    }

    private static bool IsCode(string file) => Path.GetExtension(file).ToLowerInvariant() is ".exe" or ".dll";

    private static bool CannotChange(string file)
    {
        try { using var open = new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete); return false; }
        catch (UnauthorizedAccessException) { return true; }
        catch (IOException) { return false; }
    }

    private static bool CannotAdd(string folder)
    {
        try { using var probe = new FileStream(Path.Combine(folder, Path.GetRandomFileName()), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose); return false; }
        catch (UnauthorizedAccessException) { return true; }
        catch (IOException) { return false; }
    }

    private T AsUser<T>(Func<T> read) => WindowsIdentity.RunImpersonated(user, read);

    private static string? Clean(string? text)
    {
        text = Printable(text ?? "").Trim();
        return text.Length == 0 ? null : text.Length > 40 ? text[..40] : text;
    }

    /// <summary>Drops characters that could add lines to the password window or turn its text around.</summary>
    public static string Printable(string text) => new([.. text.Where(c => char.GetUnicodeCategory(c) is not
        (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator))]);

    private static void Clear() { if (Directory.Exists(Staging)) Directory.Delete(Staging, recursive: true); }

    public void Dispose() => Clear();
}
// by_claude
