// by_claude
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

/// <summary>What the separate copies of this program do in the elevated test. Each prints when it did it and how it went.</summary>
internal static class Roles
{
    [DllImport("kernel32", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32", SetLastError = true)] private static extern bool ReadProcessMemory(SafeProcessHandle process, IntPtr address, byte[] data, IntPtr size, out IntPtr read);
    [DllImport("kernel32", SetLastError = true)] private static extern bool DuplicateHandle(SafeProcessHandle from, IntPtr handle, IntPtr to, out SafeProcessHandle copy, int access, bool inherit, int options);

    public static int Run(string role, string target)
    {
        var time = DateTime.UtcNow;
        try
        {
            switch (role)
            {
                case "wait": // the private app: ends by itself if the test dies
                    Console.WriteLine("ready");
                    Thread.Sleep(TimeSpan.FromSeconds(int.Parse(target)));
                    return 0;
                case "read":
                    using (var file = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        time = DateTime.UtcNow;
                        if (file.ReadByte() < 0) throw new IOException("empty");
                    }
                    break;
                case "list":
                    foreach (var item in new DirectoryInfo(target).EnumerateFileSystemInfos("*", SearchOption.AllDirectories)) _ = (item.Attributes, item.LastWriteTime);
                    break;
                case "query": // like Task Manager: asks for the right to read memory, and does not use it
                    using (var process = Open(int.Parse(target), 0x410)) Native.Check(Native.GetExitCodeProcess(process, out _));
                    break;
                case "memory":
                    using (var process = Open(int.Parse(target), 0x410)) time = ReadSome(process);
                    break;
                case "handles": // the known way around auditing of memory reads: the app's own handle to itself has all rights
                    const int sameAccess = 2;
                    using (var process = Open(int.Parse(target), 0x40))
                    {
                        time = DateTime.UtcNow;
                        Native.Check(DuplicateHandle(process, -1, -1, out var copy, 0, false, sameAccess));
                        using (copy) ReadSome(copy);
                    }
                    break;
                default: return 64;
            }
            Console.WriteLine($"{time:O}|ok");
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception)
        {
            Console.WriteLine($"{time:O}|{e.Message}");
            return 1;
        }
    }

    private static SafeProcessHandle Open(int pid, int access)
    {
        var process = OpenProcess(access, false, pid);
        Native.Check(!process.IsInvalid);
        return process;
    }

    /// <summary>Windows loads this library at the same address in every process.</summary>
    private static DateTime ReadSome(SafeProcessHandle process)
    {
        var time = DateTime.UtcNow;
        Native.Check(ReadProcessMemory(process, NativeLibrary.Load("kernel32.dll"), new byte[16], 16, out _));
        return time;
    }
}
// by_claude
