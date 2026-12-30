// by_claude
using System.Diagnostics;
using System.Reflection;
using System.Security.Principal;
internal static class SidTest
{
    [System.Runtime.InteropServices.DllImport("advapi32")] private static extern bool GetKernelObjectSecurity(IntPtr h, int i, byte[] b, int n, out int r);
    private static void Main()
    {
        using var me = WindowsIdentity.GetCurrent();
        Console.WriteLine("LogonSid: " + PrivacyBox.Native.LogonSid(me.AccessToken).Value);
        var id = PrivacyBox.Native.LogonSid(me.AccessToken);
        Console.WriteLine("SignIn, account that does not exist, not SYSTEM: error " + PrivacyBox.Native.SignIn("no-such-user-pb", "x\0".ToCharArray(), id, out _));
        PrivacyBox.Native.Check(PrivacyBox.Native.DuplicateTokenEx(me.AccessToken, 0xF01FF, IntPtr.Zero, 2, 1, out var copy));
        PrivacyBox.Native.SetDefaultAccess(copy, me.User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        using var started = PrivacyBox.Native.StartProcess(copy, "C:\\Windows\\System32\\PING.EXE -n 4 127.0.0.1", IntPtr.Zero, "C:\\Windows", false);
        var sd = new byte[4096]; GetKernelObjectSecurity(started.DangerousGetHandle(), 4, sd, sd.Length, out _);
        Console.WriteLine("access list: " + new System.Security.AccessControl.RawSecurityDescriptor(sd, 0).GetSddlForm(System.Security.AccessControl.AccessControlSections.Access));
        PrivacyBox.Native.WaitForSingleObject(started, 6000);
        const string exe = @"C:\Windows\System32\PING.EXE";
        const BindingFlags f = BindingFlags.NonPublic | BindingFlags.Static;
        var copies = typeof(PrivacyBox.BoxProcesses).GetMethod("Running")!;
        var wait = typeof(PrivacyBox.AppLauncher).GetMethod("WaitUntilRunning", f)!;
        foreach (var n in new[] { 8, 2 })
        {
            var before = copies.Invoke(null, [me.User, exe]);
            using var p = Process.Start(new ProcessStartInfo(exe, $"-n {n} 127.0.0.1") { RedirectStandardOutput = true })!;
            Console.WriteLine($"runs {n - 1} s: " + wait.Invoke(null, [p.SafeHandle, exe, before, me.User]));
        }
        var idle = copies.Invoke(null, [me.User, exe]);
        using (var bad = Process.Start(new ProcessStartInfo(exe, "-n 1 no-such-host.invalid") { RedirectStandardOutput = true })!)
            Console.WriteLine("ends at once with an error: " + wait.Invoke(null, [bad.SafeHandle, exe, idle, me.User]));
        var none = copies.Invoke(null, [me.User, exe]);
        using var again = Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 2 127.0.0.1 >nul & ping -n 8 127.0.0.1 >nul"))!;
        Console.WriteLine("closes, then opens again: " + wait.Invoke(null, [again.SafeHandle, exe, none, me.User]));
        again.WaitForExit();
        using var quick = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 5"))!;
        Console.WriteLine("never appears: " + wait.Invoke(null, [quick.SafeHandle, exe, copies.Invoke(null, [me.User, exe]), me.User]));
    }
}
// by_claude
