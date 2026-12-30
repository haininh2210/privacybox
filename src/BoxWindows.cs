// by_claude
using System.Runtime.InteropServices;

namespace PrivacyBox;

/// <summary>Looks at the private apps from outside, with an ordinary program's rights.</summary>
internal static class BoxWindows
{
    private delegate bool Each(IntPtr window, IntPtr data);
    [DllImport("user32")] private static extern bool EnumWindows(Each each, IntPtr data);
    [DllImport("user32")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("user32")] private static extern bool GetWindowDisplayAffinity(IntPtr window, out uint affinity);
    [DllImport("user32")] private static extern bool PostMessageW(IntPtr window, uint message, IntPtr a, IntPtr b);
    [DllImport("kernel32", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32")] private static extern bool CloseHandle(IntPtr handle);

    [DllImport("user32")] private static extern bool ShowWindowAsync(IntPtr window, int command);
    [DllImport("user32", CharSet = CharSet.Unicode)] private static extern bool SetPropW(IntPtr window, string name, IntPtr value);
    [DllImport("user32", CharSet = CharSet.Unicode)] private static extern IntPtr RemovePropW(IntPtr window, string name);
    private const string Mark = "PrivacyBox.Paused";

    [StructLayout(LayoutKind.Sequential)] private struct LastInput { public int Size; public uint Time; }
    [DllImport("user32")] private static extern bool GetLastInputInfo(ref LastInput info);
    [DllImport("user32")] private static extern IntPtr GetForegroundWindow();

    /// <summary>Returns once no private app, nor PrivacyBox itself, has been in front with the user at the keyboard or mouse for this long.</summary>
    public static int WaitUntilUnused(TimeSpan limit, System.Security.Principal.SecurityIdentifier account)
    {
        for (var lastUse = Environment.TickCount64; ;)
        {
            Thread.Sleep(2000);
            var now = Environment.TickCount64;
            var input = new LastInput { Size = Marshal.SizeOf<LastInput>() };
            if (IsOurs(GetForegroundWindow(), account) && GetLastInputInfo(ref input)) lastUse = Math.Max(lastUse, now - unchecked((uint)Environment.TickCount - input.Time));
            if (now - lastUse >= limit.TotalMilliseconds) return 0;
        }
    }

    private static bool IsOurs(IntPtr window, System.Security.Principal.SecurityIdentifier account)
    {
        if (window == 0) return false;
        GetWindowThreadProcessId(window, out var pid);
        try
        {
            using var process = System.Diagnostics.Process.GetProcessById(pid);
            return Native.IsOpenTo(process.SafeHandle, account) || string.Equals(process.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { return false; }
    }

    /// <summary>Marks what it hides, so that only those windows come back.</summary>
    public static void Hide(IReadOnlyCollection<int> pids)
    {
        const int hide = 0;
        foreach (var window in Of(pids))
        {
            SetPropW(window, Mark, 1);
            ShowWindowAsync(window, hide);
        }
    }

    public static void ShowAgain(IReadOnlyCollection<int> pids)
    {
        const int show = 5;
        foreach (var window in Of(pids, visibleOnly: false))
            if (RemovePropW(window, Mark) != 0) ShowWindowAsync(window, show);
    }

    public static List<IntPtr> Of(IReadOnlyCollection<int> pids, bool visibleOnly = true)
    {
        var found = new List<IntPtr>();
        EnumWindows((window, _) =>
        {
            GetWindowThreadProcessId(window, out var pid);
            if ((!visibleOnly || IsWindowVisible(window)) && pids.Contains(pid)) found.Add(window);
            return true;
        }, 0);
        return found;
    }

    public static bool IsHidden(IntPtr window) => GetWindowDisplayAffinity(window, out var affinity) && affinity == Native.ExcludeFromCapture;

    public static void AskToClose(IEnumerable<IntPtr> windows)
    {
        const uint close = 0x10;
        foreach (var window in windows) PostMessageW(window, close, 0, 0);
    }

    public static bool CanReadMemory(int pid)
    {
        const uint readMemory = 0x10;
        var process = OpenProcess(readMemory, false, pid);
        if (process == 0) return false;
        CloseHandle(process);
        return true;
    }
}
// by_claude
