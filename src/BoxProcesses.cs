// by_claude
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>The private account's processes, seen by the service.</summary>
internal static class BoxProcesses
{
    [DllImport("ntdll")] private static extern int NtSuspendProcess(SafeProcessHandle process);
    [DllImport("ntdll")] private static extern int NtResumeProcess(SafeProcessHandle process);
    [DllImport("kernel32", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, int flags, [Out] char[] path, ref int size);
    private const int Terminate = 0x1, QueryLimited = 0x1000, ReadAccessList = 0x20000, Synchronize = 0x100000;

    /// <summary>
    /// Copies of one program, or everything. Only the private account's; the user may have the same program open outside.
    /// Whose process it is comes first, because .NET needs most of a second to give up on the modules of some system processes.
    /// </summary>
    public static HashSet<int> Running(SecurityIdentifier account, string? exe = null)
    {
        var ids = new HashSet<int>();
        foreach (var process in exe is null ? Process.GetProcesses() : Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)))
            using (process)
            {
                try
                {
                    using var open = OpenProcess(QueryLimited | ReadAccessList | Synchronize, false, process.Id);
                    if (open.IsInvalid || Native.WaitForSingleObject(open, 0) == 0 || !Native.IsOpenTo(open, account)) continue;
                    // For one program its own word counts: a copy that Sandboxie keeps in the box has another path on the disk.
                    var wanted = exe is null ? !PathOf(open).StartsWith(Sandbox.Folder + @"\", StringComparison.OrdinalIgnoreCase)
                        : string.Equals(process.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase);
                    if (wanted) ids.Add(process.Id);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }
            }
        return ids;
    }

    /// <summary>
    /// Ends what is left of the private account. Windows starts some helpers for private apps (dllhost.exe) outside the box, where
    /// Sandboxie does not end them.
    /// </summary>
    public static void End(SecurityIdentifier account)
    {
        foreach (var pid in Running(account))
        {
            using var open = OpenProcess(Terminate | ReadAccessList, false, pid);
            if (!open.IsInvalid && Native.IsOpenTo(open, account)) Native.TerminateProcess(open, 1); // looked at again: the number may belong to another process by now
        }
    }

    /// <summary>Empty when Windows cannot tell.</summary>
    private static string PathOf(SafeProcessHandle process)
    {
        var path = new char[32768];
        var size = path.Length;
        return QueryFullProcessImageNameW(process, 0, path, ref size) ? new string(path, 0, size) : "";
    }

    public static void Suspend(int pid) => Each(pid, NtSuspendProcess);
    public static void Resume(int pid) => Each(pid, NtResumeProcess);

    private static void Each(int pid, Func<SafeProcessHandle, int> act)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            act(process.SafeHandle);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { } // it has just closed
    }
}
// by_claude
