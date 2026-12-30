// by_claude
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PrivacyBox;

internal static class Signature
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoData { public int Size; public IntPtr Path, File, Subject; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public int Size; public IntPtr Policy, Sip; public int Ui, Revocation, Union; public IntPtr File;
        public int StateAction; public IntPtr State, Url; public int Flags, UiContext; public IntPtr Settings;
    }

    [DllImport("sfc", CharSet = CharSet.Unicode)] private static extern bool SfcIsFileProtected(IntPtr server, string file);
    [DllImport("wintrust")] private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    /// <summary>The company that signed the file, or null when there is no signature Windows accepts.</summary>
    public static string? Publisher(string file)
    {
        if (!string.Equals(Path.GetFullPath(file), file, StringComparison.OrdinalIgnoreCase)) return null; // Windows would check another file
        var verify = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        var path = Marshal.StringToHGlobalUni(file);
        var info = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoData>());
        try
        {
            Marshal.StructureToPtr(new FileInfoData { Size = Marshal.SizeOf<FileInfoData>(), Path = path }, info, false);
            const int noUi = 2, fileChoice = 1, cacheOnly = 0x1000;
            var data = new TrustData { Size = Marshal.SizeOf<TrustData>(), Ui = noUi, Union = fileChoice, File = info, Flags = cacheOnly };
            if (WinVerifyTrust(-1, ref verify, ref data) != 0)
                return SfcIsFileProtected(0, file) ? "Microsoft Windows" : null; // most of Windows' own files are signed in a separate catalog
#pragma warning disable SYSLIB0057 // the replacement cannot read the certificate of a signed program
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(file));
#pragma warning restore SYSLIB0057
            return certificate.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return null; }
        finally
        {
            Marshal.FreeHGlobal(info);
            Marshal.FreeHGlobal(path);
        }
    }
}
// by_claude
