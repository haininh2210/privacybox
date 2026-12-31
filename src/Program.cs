// by_claude
using System.ServiceProcess;

namespace PrivacyBox;

/// <summary>
/// One program, these roles:
///   (nothing)             the management window
///   open ID               opens one listed app, for a shortcut
///   add-files PATHS       adds files to the vault, for Explorer's "Send to" menu
///   files                 the private files window, run by the service inside the sandbox
///   setup                 installs or updates everything; asks for administrator rights
///   lock                  closes private apps and locks the vault, for install.ps1
///   restart-service       restarts a service that no longer answers; asks for administrator rights
///   service               runs as SYSTEM, asks for the password and starts the apps
///   prompt ANSWER QUESTION  password window, run by the service as SYSTEM on a desktop of its own
///   hide-windows PIDS     run by the service in the user's session when private apps are paused
///   watch MINUTES SID     run by the service in the user's session, ends when private apps are not used any more
///   close-windows PIDS    run by the service in the user's session before private apps are ended
///   show-windows PIDS     the same when they are resumed
/// </summary>
internal static class Program
{
    public const string PipeName = "PrivacyBox.Requests";

    [STAThread]
    private static int Main(string[] args)
    {
        switch (args)
        {
            case ["service"]:
                ServiceBase.Run(new BoxService());
                return 0;
            case ["prompt", var answer, var question]:
                return PasswordPrompt.Run(answer, question);
            case ["restore-desktop"]:
                return PasswordPrompt.ShowUserDesktop() ? 0 : 1;
            case ["hide-windows", var pids]:
                BoxWindows.Hide([.. pids.Split(',').Select(int.Parse)]);
                return 0;
            case ["watch", var minutes, var account]:
                return BoxWindows.WaitUntilUnused(TimeSpan.FromMinutes(int.Parse(minutes)), new System.Security.Principal.SecurityIdentifier(account));
            case ["close-windows", var pids]:
                BoxWindows.AskToClose(BoxWindows.Of([.. pids.Split(',').Select(int.Parse)]));
                return 0;
            case ["show-windows", var pids]:
                BoxWindows.ShowAgain([.. pids.Split(',').Select(int.Parse)]);
                return 0;
            case ["add-files", .. var chosen]:
                ApplicationConfiguration.Initialize();
                return chosen.Length == 0 ? 0 : FileAdder.Run(chosen);
            case ["files"]:
                ApplicationConfiguration.Initialize();
                Application.Run(new FilesForm(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));
                return 0;
            case ["setup"]:
                ApplicationConfiguration.Initialize();
                return Setup.Run();
            case ["lock"]:
                Setup.CloseApps();
                return 0;
            case ["restart-service"]:
                ApplicationConfiguration.Initialize();
                return Setup.Restart();
            case ["open", var id]:
                ApplicationConfiguration.Initialize();
                var reply = ServiceClient.Send(new Request("open", id));
                if (reply.Status == "ERROR") MessageBox.Show(reply.Message, "PrivacyBox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return reply.Status == "ERROR" ? 1 : 0;
            case []:
                return ShowWindow();
            default:
                return 64;
        }
    }

    /// <summary>A second start only brings the first window back.</summary>
    private static int ShowWindow()
    {
        using var show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\PrivacyBox.Show", out var first);
        if (!first)
        {
            show.Set();
            return 0;
        }
        ApplicationConfiguration.Initialize();
        using var form = new MainForm();
        var wait = ThreadPool.RegisterWaitForSingleObject(show, (_, _) =>
        {
            try { form.BeginInvoke(form.BringBack); } catch (InvalidOperationException) { }
        }, null, Timeout.Infinite, executeOnlyOnce: false);
        Application.Run(form);
        wait.Unregister(null);
        return 0;
    }
}
// by_claude
