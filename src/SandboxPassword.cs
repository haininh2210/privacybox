// by_claude
using System.Security.Cryptography;
using System.Text;

namespace PrivacyBox;

/// <summary>
/// The password that locks Sandboxie's settings. PrivacyBox makes it and keeps it where only administrators can read it.
/// It is not the user's password: Sandboxie keeps a fast hash of it in a file that every program can read.
/// </summary>
internal static class SandboxPassword
{
    private static readonly string PasswordFile = Path.Combine(Vault.Folder, "sandboxie-password.txt");

    public static string? Load() => File.Exists(PasswordFile) ? File.ReadAllText(PasswordFile).Trim() : null;
    public static void Save(string password) => File.WriteAllText(PasswordFile, password);

    /// <summary>Twenty characters that cannot be mistaken for one another.</summary>
    public static string New() => RandomNumberGenerator.GetString("abcdefghjkmnpqrstuvwxyz23456789", 20);

    /// <summary>What Sandboxie 1.19 stores: Base64 of a 16-byte salt and SHA-256 of salt and password in UTF-16.</summary>
    public static string Stored(string password, byte[]? salt = null)
    {
        salt ??= RandomNumberGenerator.GetBytes(16);
        return Convert.ToBase64String([.. salt, .. SHA256.HashData([.. salt, .. Encoding.Unicode.GetBytes(password)])]);
    }

    /// <summary>Checks a password against the settings file itself.</summary>
    public static bool Matches(string password)
    {
        var stored = Sandbox.Get("GlobalSettings", "EditPassword") ?? "";
        var bytes = new byte[48];
        return stored.Length == 64 && Convert.TryFromBase64String(stored, bytes, out var length) && length == 48 && Stored(password, bytes[..16]) == stored;
    }
}
// by_claude
