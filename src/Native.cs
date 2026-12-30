// by_claude
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

internal static class Native
{
    public const int LogonInteractive = 2, TokenSessionId = 12, ProfileNoUi = 1;
    public const int ErrorLogonFailure = 1326, ErrorAccountLocked = 1909;
    public const uint TokenAllAccess = 0xF01FF, ExcludeFromCapture = 0x11;
    private const int UnicodeEnvironment = 0x400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ProfileInfo
    {
        public int Size, Flags;
        public string UserName;
        public string? ProfilePath, DefaultPath, ServerName, PolicyPath;
        public IntPtr Profile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public int X, Y, Width, Height, CharsX, CharsY, Fill, Flags;
        public short Show, Reserved2Size;
        public IntPtr Reserved2, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SecurityAttributes { public int Size; public IntPtr Descriptor; public int Inherit; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public IntPtr Process, Thread; public int ProcessId, ThreadId; }

    [DllImport("kernel32")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("shell32")] private static extern int SHGetKnownFolderPath(ref Guid folder, int flags, SafeAccessTokenHandle user, out IntPtr path);

    public static string DocumentsOf(SafeAccessTokenHandle user)
    {
        var documents = new Guid("FDD39AD0-238F-46AF-ADB4-6C85480369C7");
        const int doNotVerify = 0x4000;
        Marshal.ThrowExceptionForHR(SHGetKnownFolderPath(ref documents, doNotVerify, user, out var path));
        try { return Marshal.PtrToStringUni(path)!; }
        finally { Marshal.FreeCoTaskMem(path); }
    }

    [DllImport("netapi32", CharSet = CharSet.Unicode)] private static extern int NetUserSetInfo(string? server, string user, int level, ref IntPtr password, out int badField);

    public static void SetPassword(string user, string password)
    {
        const int passwordOnly = 1003;
        var text = Marshal.StringToHGlobalUni(password);
        try
        {
            var error = NetUserSetInfo(null, user, passwordOnly, ref text, out _);
            if (error != 0) throw new InvalidOperationException($"Could not set up the PrivacyBox account (code {error}).");
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(text); }
    }
    [DllImport("wtsapi32", SetLastError = true)] public static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);
    [DllImport("advapi32", EntryPoint = "LogonUserExExW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LogonUserExEx(string user, string domain, [In] char[] password, int type, int provider, ref OneGroup groups,
        out SafeAccessTokenHandle token, IntPtr logonSid, IntPtr profile, IntPtr profileLength, IntPtr quotas);
    [DllImport("advapi32", SetLastError = true)]
    public static extern bool DuplicateTokenEx(SafeAccessTokenHandle token, uint access, IntPtr attributes, int level, int type, out SafeAccessTokenHandle copy);
    [DllImport("advapi32", SetLastError = true)]
    public static extern bool SetTokenInformation(SafeAccessTokenHandle token, int kind, ref uint value, int size);
    [DllImport("advapi32", SetLastError = true)]
    private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int kind, ref IntPtr value, int size);
    [DllImport("userenv", EntryPoint = "LoadUserProfileW", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LoadUserProfile(SafeAccessTokenHandle token, ref ProfileInfo info);
    [DllImport("userenv", SetLastError = true)] public static extern bool UnloadUserProfile(SafeAccessTokenHandle token, IntPtr profile);
    [DllImport("userenv", EntryPoint = "GetUserProfileDirectoryW", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetUserProfileDirectory(SafeAccessTokenHandle token, StringBuilder path, ref int size);
    [DllImport("userenv", SetLastError = true)] public static extern bool CreateEnvironmentBlock(out IntPtr environment, SafeAccessTokenHandle token, bool inherit);
    [DllImport("userenv")] public static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("advapi32", EntryPoint = "CreateProcessAsUserW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string? app, StringBuilder line, IntPtr processAttributes, IntPtr threadAttributes,
        bool inherit, int flags, IntPtr environment, string directory, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32", SetLastError = true)] public static extern bool TerminateProcess(SafeProcessHandle process, uint code);
    [DllImport("kernel32", SetLastError = true)] public static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32", SetLastError = true)] public static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint code);
    [DllImport("user32")] public static extern bool SetWindowDisplayAffinity(IntPtr window, uint affinity);
    [DllImport("user32", EntryPoint = "OpenDesktopW", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr OpenDesktop(string name, int flags, bool inherit, int access);

    [DllImport("user32", EntryPoint = "CreateDesktopW", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, int flags, int access, ref SecurityAttributes security);
    [DllImport("user32", SetLastError = true)] public static extern bool SetThreadDesktop(IntPtr desktop);
    [DllImport("user32", SetLastError = true)] public static extern bool SwitchDesktop(IntPtr desktop);
    [DllImport("user32")] public static extern bool CloseDesktop(IntPtr desktop);

    [DllImport("advapi32", SetLastError = true)] private static extern bool GetKernelObjectSecurity(SafeProcessHandle handle, int what, byte[] descriptor, int length, out int needed);

    /// <summary>
    /// True for a process the service started with the account, or one that such a process started. The access list alone
    /// is not enough, because a program may put any name in its own. The owner cannot be made up: it is the account, or
    /// ANONYMOUS LOGON, which Sandboxie turns it into.
    /// </summary>
    public static bool IsOpenTo(SafeProcessHandle process, System.Security.Principal.SecurityIdentifier account)
    {
        const int ownerAndAccessList = 5;
        var bytes = new byte[4096];
        if (!GetKernelObjectSecurity(process, ownerAndAccessList, bytes, bytes.Length, out _)) return false;
        var security = new System.Security.AccessControl.RawSecurityDescriptor(bytes, 0);
        return security.Owner is { } owner && (owner == account || owner.IsWellKnown(System.Security.Principal.WellKnownSidType.AnonymousSid))
            && security.DiscretionaryAcl is { } list
            && list.OfType<System.Security.AccessControl.CommonAce>().Any(entry => entry.SecurityIdentifier == account);
    }

    [DllImport("user32", SetLastError = true)] private static extern IntPtr OpenInputDesktop(int flags, bool inherit, int access);
    [DllImport("user32", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformationW(IntPtr handle, int what, StringBuilder text, int bytes, out int needed);

    /// <summary>The desktop now on screen, or an empty text when Windows' own secure desktop is showing.</summary>
    public static string InputDesktopName()
    {
        const int readObjects = 1, name = 2;
        var desktop = OpenInputDesktop(0, false, readObjects);
        if (desktop == IntPtr.Zero) return "";
        var text = new StringBuilder(256);
        GetUserObjectInformationW(desktop, name, text, 512, out _);
        CloseDesktop(desktop);
        return text.ToString();
    }

    public static void Check(bool ok)
    {
        if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    [DllImport("advapi32", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, byte[]? data, int length, out int needed);

    [StructLayout(LayoutKind.Sequential)]
    private struct OneGroup { public int Count; public IntPtr Sid; public uint Attributes; }

    /// <summary>Signs in with an existing sign-in id instead of a new one. Needs SYSTEM. Returns 0 or the Windows error.</summary>
    public static int SignIn(string user, char[] password, System.Security.Principal.SecurityIdentifier signInId, out SafeAccessTokenHandle token)
    {
        const uint LogonIdEnabled = 0xC0000007;
        var bytes = new byte[signInId.BinaryLength];
        signInId.GetBinaryForm(bytes, 0);
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var groups = new OneGroup { Count = 1, Sid = pinned.AddrOfPinnedObject(), Attributes = LogonIdEnabled };
            return LogonUserExEx(user, ".", password, LogonInteractive, 0, ref groups, out token, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero)
                ? 0 : Marshal.GetLastWin32Error();
        }
        finally
        {
            pinned.Free();
        }
    }

    /// <summary>Sets who may open the processes and other objects made with this token: only the given ids, with all rights.</summary>
    public static void SetDefaultAccess(SafeAccessTokenHandle token, params System.Security.Principal.SecurityIdentifier[] allowed)
    {
        const int TokenDefaultDacl = 6, GenericAll = 0x10000000;
        var list = new System.Security.AccessControl.RawAcl(2, allowed.Length);
        foreach (var id in allowed)
            list.InsertAce(list.Count, new System.Security.AccessControl.CommonAce(System.Security.AccessControl.AceFlags.None,
                System.Security.AccessControl.AceQualifier.AccessAllowed, GenericAll, id, false, null));
        var bytes = new byte[list.BinaryLength];
        list.GetBinaryForm(bytes, 0);
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var pointer = pinned.AddrOfPinnedObject();
            Check(SetTokenInformation(token, TokenDefaultDacl, ref pointer, IntPtr.Size));
        }
        finally
        {
            pinned.Free();
        }
    }

    /// <summary>The id Windows gave this one sign-in (TokenLogonSid): a count, then a pointer into the same buffer.</summary>
    public static System.Security.Principal.SecurityIdentifier LogonSid(SafeAccessTokenHandle token)
    {
        const int TokenLogonSid = 28;
        GetTokenInformation(token, TokenLogonSid, null, 0, out var size);
        var data = new byte[size];
        var pinned = GCHandle.Alloc(data, GCHandleType.Pinned);
        try
        {
            Check(GetTokenInformation(token, TokenLogonSid, data, size, out _));
            return new System.Security.Principal.SecurityIdentifier(Marshal.ReadIntPtr(pinned.AddrOfPinnedObject(), IntPtr.Size));
        }
        finally
        {
            pinned.Free();
        }
    }

    public static SafeProcessHandle StartProcess(SafeAccessTokenHandle token, string line, IntPtr environment, string directory, bool inherit)
    {
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = @"winsta0\default" };
        Check(CreateProcessAsUser(token, null, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, inherit, UnicodeEnvironment, environment, directory, ref startup, out var process));
        CloseHandle(process.Thread);
        return new SafeProcessHandle(process.Process, true);
    }
}
// by_claude
