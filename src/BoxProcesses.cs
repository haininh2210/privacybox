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

    /// <summary>Copies of one program, or everything. Only the private account's; the user may have the same program open outside.</summary>
    public static HashSet<int> Running(SecurityIdentifier account, string? exe = null)
    {
        var ids = new HashSet<int>();
        foreach (var process in exe is null ? Process.GetProcesses() : Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)))
            using (process)
            {
                try
                {
                    var file = process.MainModule?.FileName ?? "";
                    var wanted = exe is null ? !file.StartsWith(Sandbox.Folder + @"\", StringComparison.OrdinalIgnoreCase) : file.Equals(exe, StringComparison.OrdinalIgnoreCase);
                    if (wanted && Native.IsOpenTo(process.SafeHandle, account)) ids.Add(process.Id);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }
            }
        return ids;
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
