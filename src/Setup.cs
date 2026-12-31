// by_claude
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;

namespace PrivacyBox;

/// <summary>Reads and writes Sandboxie's settings with its own tool.</summary>
internal static class Sandbox
{
    public static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandboxie-Plus");
    public static bool Installed => File.Exists(Path.Combine(Folder, "Start.exe")) && File.Exists(Path.Combine(Folder, "SbieIni.exe"));

    public static string? Get(string section, string name) => Installed ? Run("SbieIni.exe", "query", section, name).Output.Trim() : null;
    public static int Set(string section, string name, string value, string? password = null) =>
        password is null ? Run("SbieIni.exe", "set", section, name, value).Code : Run("SbieIni.exe", "set", "/passwd:" + password, section, name, value).Code;

    public static (int Code, string Output) Run(string tool, params string[] arguments)
    {
        var info = new ProcessStartInfo(Path.Combine(Folder, tool), arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardInput = true };
        using var process = Process.Start(info)!;
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        if (!process.WaitForExit(15_000)) { process.Kill(); return (-1, ""); }
        return (process.ExitCode, output.Result);
    }
}

/// <summary>Installs or updates: the account, the program in Program Files, the data folder, the sandbox and the service.</summary>
internal static class Setup
{
    public static readonly string ProgramFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PrivacyBox");
    // Inside Program Files, so no ordinary program can create the folder first and keep control of it.
    public static readonly string DataFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PrivacyBoxData");
    private const string Service = "PrivacyBox";

    public static bool ServiceInstalled
    {
        get
        {
            var services = ServiceController.GetServices();
            try { return services.Any(s => s.ServiceName == Service); }
            finally { foreach (var s in services) s.Dispose(); }
        }
    }

    /// <summary>Starts the installer, or the restart of the service, with administrator rights and waits for it. False when the user refused.</summary>
    public static bool Launch(string task = "setup")
    {
        if (RiskySettings() is { Length: > 0 } risky)
        {
            MessageBox.Show("Nothing was changed: these environment variables can inject code into PrivacyBox: " + string.Join(", ", risky) + ". If you did not set them yourself, delete them in Windows Environment Variables.",
                "PrivacyBox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }
        CloseApps();
        try
        {
            using var process = Process.Start(new ProcessStartInfo(task == "setup" ? Environment.ProcessPath! : Path.Combine(ProgramFolder, "PrivacyBox.exe"), task) { UseShellExecute = true, Verb = "runas" });
            process?.WaitForExit();
            return process?.ExitCode == 0;
        }
        catch (Win32Exception) { return false; }
    }

    /// <summary>
    /// Before Windows asks for administrator rights: that question freezes private apps, and then they can no longer save.
    /// A service that does not answer in time is not waited for.
    /// </summary>
    public static void CloseApps()
    {
        if (ServiceInstalled) Task.Run(() => ServiceClient.Send(new Request("lock"), 3000)).Wait(TimeSpan.FromSeconds(30));
    }

    /// <summary>User settings that make .NET load other code into a program, the installer with its administrator rights included.</summary>
    public static string[] RiskySettings()
    {
        using var user = Registry.CurrentUser.OpenSubKey("Environment");
        return [.. (user?.GetValueNames() ?? []).Where(n => n.StartsWith("CORECLR_", StringComparison.OrdinalIgnoreCase) || n.StartsWith("COR_", StringComparison.OrdinalIgnoreCase)
            || n.StartsWith("DOTNET_STARTUP", StringComparison.OrdinalIgnoreCase) || n.StartsWith("DOTNET_ROOT", StringComparison.OrdinalIgnoreCase))];
    }

    /// <summary>Asks or tells on top of every other window, where it cannot be missed, and keeps the answer in the log.</summary>
    private static DialogResult Say(string text, MessageBoxButtons buttons, MessageBoxIcon icon)
    {
        using var top = new Form { TopMost = true, ShowInTaskbar = true, Text = "PrivacyBox", StartPosition = FormStartPosition.CenterScreen, FormBorderStyle = FormBorderStyle.None, Size = new Size(1, 1), Opacity = 0 };
        top.Show();
        top.Activate();
        Log("showed: " + text.ReplaceLineEndings(" "));
        var answer = MessageBox.Show(top, text, "PrivacyBox", buttons, icon, buttons == MessageBoxButtons.YesNo ? MessageBoxDefaultButton.Button2 : MessageBoxDefaultButton.Button1);
        Log("answer: " + answer);
        return answer;
    }

    private static void Log(string text)
    {
        try { File.AppendAllText(Path.Combine(ProgramFolder, "setup-log.txt"), $"{DateTime.Now:s} {text}{Environment.NewLine}"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public static int Run()
    {
        if (!Environment.IsPrivilegedProcess) return Launch() ? 0 : 1;
        var copied = false;
        try
        {
            if (!Sandbox.Installed) throw new InvalidOperationException("Sandboxie-Plus is not installed. Install it from sandboxie-plus.com, then run this again.");
            if (!AccountExists()) CreateAccount(Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)) + "aA1!"); // replaced when the vault is made
            JoinUsers();
            CopyProgram();
            copied = true;
            Log("done: CopyProgram");
            if (!MakeFolders()) return 1;
            Log("done: MakeFolders");
            SetUpSandbox();
            Log("done: SetUpSandbox");
            AccessWatch.EnablePolicy();
            Log("done: EnablePolicy");
            StartService();
            Log("done: StartService");
            MakeShortcuts();
            Log("done: MakeShortcuts");
            Say("PrivacyBox is installed.", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        catch (Exception e)
        {
            Log(e.ToString());
            if (!copied && ServiceInstalled) // the old version is still complete
                try { StartService(); } catch (Exception again) { Log("the old version did not start: " + again.Message); }
            Say("Installation did not finish: " + e.Message, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    /// <summary>For a service that no longer answers. Private apps are closed and the vault is locked.</summary>
    public static int Restart()
    {
        if (!Environment.IsPrivilegedProcess) return Launch("restart-service") ? 0 : 1;
        try
        {
            StopService();
            StartService();
            Log("done: Restart");
            return 0;
        }
        catch (Exception e)
        {
            Log(e.ToString());
            Say("The service was not restarted: " + e.Message, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct ServiceState { public int Type, State, Accepts, ExitCode, OwnExitCode, CheckPoint, WaitHint, ProcessId, Flags; }
    [DllImport("advapi32", SetLastError = true)] private static extern bool QueryServiceStatusEx(SafeHandle service, int level, out ServiceState state, int size, out int needed);

    /// <summary>One that does not stop by itself is ended. That locks the vault as well, because its disk is tied to the service's process.</summary>
    private static void StopService()
    {
        if (!ServiceInstalled) return;
        using var service = new ServiceController(Service);
        if (service.Status == ServiceControllerStatus.Stopped) return;
        try { if (service.Status != ServiceControllerStatus.StopPending) service.Stop(); }
        catch (InvalidOperationException e) { Log("the service did not take the stop: " + (e.InnerException ?? e).Message); }
        try
        {
            service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(115)); // the service itself asks Windows for 110
            return;
        }
        catch (System.ServiceProcess.TimeoutException) { Log("the service does not stop, so it is ended"); }
        Native.Check(QueryServiceStatusEx(service.ServiceHandle, 0, out var state, Marshal.SizeOf<ServiceState>(), out _));
        if (state.ProcessId != 0)
        {
            Process.EnterDebugMode(); // administrators may not end a SYSTEM process without it
            try
            {
                using var process = Process.GetProcessById(state.ProcessId);
                process.Kill();
            }
            catch (ArgumentException) { } // it has just stopped
        }
        service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
        Sandbox.Run("Start.exe", $"/box:{AppLauncher.Box}", "/silent", "/terminate");
        if (AccountExists()) BoxProcesses.End((SecurityIdentifier)new NTAccount(Environment.MachineName, AppLauncher.Account).Translate(typeof(SecurityIdentifier)));
    }

    private static bool AccountExists()
    {
        try { _ = new NTAccount(Environment.MachineName, AppLauncher.Account).Translate(typeof(SecurityIdentifier)); return true; }
        catch (IdentityNotMappedException) { return false; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo { public string Name, Password; public int Age, Privilege; public string? Home, Comment; public int Flags; public string? Script; }
    [DllImport("netapi32", CharSet = CharSet.Unicode)] private static extern int NetUserAdd(string? server, int level, ref UserInfo info, out int badField);
    [DllImport("netapi32", CharSet = CharSet.Unicode)] private static extern int NetLocalGroupAddMembers(string? server, string group, int level, ref IntPtr sid, int count);

    private static void CreateAccount(string password)
    {
        const int ordinaryUser = 1, script = 1, normal = 0x200, neverExpires = 0x10000;
        var info = new UserInfo { Name = AppLauncher.Account, Password = password, Privilege = ordinaryUser, Comment = "Private apps (PrivacyBox)", Flags = script | normal | neverExpires };
        var error = NetUserAdd(null, 1, ref info, out _);
        if (error != 0) throw new InvalidOperationException($"Could not create the account (code {error}).");
    }

    /// <summary>Done on every run, so an install that stopped half way is repaired by the next one.</summary>
    private static void JoinUsers()
    {
        const int alreadyMember = 1378;
        var sid = (SecurityIdentifier)new NTAccount(Environment.MachineName, AppLauncher.Account).Translate(typeof(SecurityIdentifier));
        var users = ((NTAccount)new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Translate(typeof(NTAccount))).Value.Split('\\')[^1];
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var pointer = pinned.AddrOfPinnedObject();
            var error = NetLocalGroupAddMembers(null, users, 0, ref pointer, 1);
            if (error is not (0 or alreadyMember)) throw new InvalidOperationException($"Could not add the account to the Users group (code {error}).");
        }
        finally { pinned.Free(); }
    }

    private static void CopyProgram()
    {
        StopService();
        // Program Files: ordinary programs, the worker included, cannot replace anything here.
        Directory.CreateDirectory(Path.Combine(ProgramFolder, "apps"));
        var target = Path.Combine(ProgramFolder, "PrivacyBox.exe");
        if (!string.Equals(target, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
        {
            // A management window opened from the old copy keeps that file in use; a file in use can still be renamed.
            foreach (var old in Directory.GetFiles(ProgramFolder, "PrivacyBox.exe.old*"))
                try { File.Delete(old); } catch (UnauthorizedAccessException) { } // that window is still open; the next update removes it
            // Copied first, so that a full disk leaves the old version as it was.
            File.Copy(Environment.ProcessPath!, target + ".new", overwrite: true);
            if (File.Exists(target)) File.Move(target, target + ".old-" + Guid.NewGuid().ToString("N"));
            File.Move(target + ".new", target);
            // Left by the first version, which was not a single file.
            foreach (var name in new[] { "PrivacyBox.dll", "PrivacyBox.deps.json", "PrivacyBox.runtimeconfig.json", "System.ServiceProcess.ServiceController.dll" })
                try { File.Delete(Path.Combine(ProgramFolder, name)); } catch (UnauthorizedAccessException) { } // still open somewhere; harmless
        }
        var list = Path.Combine(ProgramFolder, "apps.json");
        if (!File.Exists(list)) File.WriteAllText(list, "{}");
    }

    /// <summary>False when the user keeps old, unencrypted data; there is no way to run with both.</summary>
    private static bool MakeFolders()
    {
        Vault.MakeFolder(Vault.Folder, withAccount: false);
        Vault.MakeFolder(DataFolder, withAccount: true);
        var old = new DirectoryInfo(Path.Combine(DataFolder, AppLauncher.Box));
        if (!old.Exists || old.Attributes.HasFlag(FileAttributes.ReparsePoint)) return true;
        if (Say("Private apps now keep their data in an encrypted vault.\n\nThe old data in PrivacyBox is not encrypted and cannot be moved. Delete it for good? You will have to sign in to the private apps again.\n\nApps and data outside PrivacyBox are not touched.",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            Say("Nothing was deleted. PrivacyBox stays off until you run Tools > Update or repair again.", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return false;
        }
        Sandbox.Run("Start.exe", $"/box:{AppLauncher.Box}", "/silent", "/terminate");
        for (var i = 0; ; i++)
        {
            try
            {
                DeleteAll(old);
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && i < 10) { Thread.Sleep(500); }
        }
    }

    /// <summary>Sandboxie marks its folders read-only, and Windows refuses to delete those. Links are removed, not followed.</summary>
    internal static void DeleteAll(DirectoryInfo folder)
    {
        var all = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var item in folder.EnumerateFileSystemInfos("*", all).Prepend(folder))
            if (item.Attributes.HasFlag(FileAttributes.ReadOnly)) item.Attributes &= ~FileAttributes.ReadOnly;
        folder.Delete(recursive: true);
    }

    private static void SetUpSandbox()
    {
        (string, string, string)[] wanted =
        [
            (AppLauncher.Box, "Enabled", "y"), (AppLauncher.Box, "ConfigLevel", "10"), (AppLauncher.Box, "CoverBoxedWindows", "y"),
            (AppLauncher.Box, "BorderColor", "#00ffff,off,6"), // no coloured frame around private apps
            (AppLauncher.Box, "FileRootPath", @"\??\" + DataFolder + @"\%SANDBOX%"), ("GlobalSettings", "EditAdminOnly", "y"),
        ];
        var password = CurrentSandboxPassword();
        foreach (var (section, name, value) in wanted)
            if (Sandbox.Get(section, name) != value && Sandbox.Set(section, name, value, password) != 0)
                throw new InvalidOperationException($"Sandboxie did not accept the setting {name}.");
        if (SandboxPassword.Load() is not { } own || !SandboxPassword.Matches(own))
        {
            // Saved first: a password that is set but not kept would lock everyone out.
            var next = SandboxPassword.New();
            SandboxPassword.Save(next);
            Sandbox.Set("GlobalSettings", "EditPassword", SandboxPassword.Stored(next), password);
            if (!SandboxPassword.Matches(next) || Sandbox.Set("GlobalSettings", "EditAdminOnly", "y", next) != 0) throw new InvalidOperationException("Sandboxie did not accept the new settings password.");
        }
        Sandbox.Run("Start.exe", "/reload");
    }

    /// <summary>Null when the settings have no password. One the user set is asked for once, and then replaced by our own.</summary>
    private static string? CurrentSandboxPassword()
    {
        if (string.IsNullOrEmpty(Sandbox.Get("GlobalSettings", "EditPassword"))) return null;
        if (SandboxPassword.Load() is { } own && SandboxPassword.Matches(own)) return own;
        Log("asks for the Sandboxie password");
        using var form = new Form { Text = "PrivacyBox", Icon = Ui.AppIcon, TopMost = true, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterScreen, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Font = new Font("Segoe UI", 10) };
        var rows = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Padding = new Padding(16) };
        Label Line(string text) => new() { Text = text, AutoSize = true, MaximumSize = new Size(420, 0), Margin = new Padding(0, 0, 0, 8) };
        var box = new TextBox { UseSystemPasswordChar = true, Width = 420, MaxLength = 64 };
        var problem = Line("");
        problem.ForeColor = Color.Firebrick;
        var ok = new Button { Text = "Continue", AutoSize = true, MinimumSize = new Size(90, 32) };
        rows.Controls.AddRange([Line("Type the Sandboxie settings password one last time (the one you set in Sandboxie-Plus, not your PrivacyBox password)."),
            Line("From now on PrivacyBox makes and keeps that password itself, and you only need your PrivacyBox password."), box, problem, ok]);
        form.Controls.Add(rows);
        form.AcceptButton = ok;
        ok.Click += (_, _) =>
        {
            if (SandboxPassword.Matches(box.Text)) form.DialogResult = DialogResult.OK;
            else problem.Text = "This is not the Sandboxie settings password.";
        };
        return form.ShowDialog() == DialogResult.OK ? box.Text : throw new InvalidOperationException("The Sandboxie password was not given.");
    }

    private static void StartService()
    {
        if (!ServiceInstalled)
        {
            var sc = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"),
                ["create", Service, "binPath=", $"\"{Path.Combine(ProgramFolder, "PrivacyBox.exe")}\" service", "start=", "auto", "DisplayName=", "PrivacyBox"]) { UseShellExecute = false, CreateNoWindow = true };
            using var create = Process.Start(sc)!;
            create.WaitForExit();
            if (create.ExitCode != 0) throw new InvalidOperationException($"Could not create the service (code {create.ExitCode}).");
        }
        // Closes .NET's debugging entry point in the service and the password window it starts.
        using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Service, writable: true)!)
            key.SetValue("Environment", new[] { "DOTNET_EnableDiagnostics=0" }, RegistryValueKind.MultiString);
        using var service = new ServiceController(Service);
        service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
    }

    private static void MakeShortcuts()
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        foreach (var folder in new[] { Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.CommonPrograms })
        {
            var link = shell.CreateShortcut(Path.Combine(Environment.GetFolderPath(folder), "PrivacyBox.lnk"));
            link.TargetPath = Path.Combine(ProgramFolder, "PrivacyBox.exe");
            link.WorkingDirectory = ProgramFolder;
            link.Save();
        }
    }
}
// by_claude
