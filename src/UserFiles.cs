// by_claude
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace PrivacyBox;

internal static class UserFiles
{
    private static int _stuck;

    /// <summary>
    /// Opens a file with the user's rights. Another program can make opening its file wait for as long as it likes, and the
    /// service must go on locking and pausing, so it gives up after ten seconds.
    /// </summary>
    public static FileStream OpenRead(SafeAccessTokenHandle user, string path, FileShare share)
    {
        if (Volatile.Read(ref _stuck) >= 20) throw new IOException("Too many files are blocked by other programs. Restart the computer.");
        var open = Task.Run(() => WindowsIdentity.RunImpersonated(user, () => new FileStream(path, FileMode.Open, FileAccess.Read, share)));
        try
        {
            if (open.Wait(TimeSpan.FromSeconds(10))) return open.Result;
        }
        catch (AggregateException e) when (e.InnerException is { } reason) { throw new IOException(reason.Message, reason); }
        Interlocked.Increment(ref _stuck);
        open.ContinueWith(late =>
        {
            Interlocked.Decrement(ref _stuck);
            if (late.IsCompletedSuccessfully) late.Result.Dispose();
            else _ = late.Exception;
        }, TaskScheduler.Default);
        throw new IOException($"Another program is blocking {Path.GetFileName(path)}.");
    }
}
// by_claude
