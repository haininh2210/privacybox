// by_claude
using System.Diagnostics;

namespace PrivacyBox;

/// <summary>The management window. It runs with the user's ordinary rights and only sends requests; the service decides.</summary>
internal sealed class MainForm : Form
{
    private readonly ListView _apps = new() { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, Font = new Font("Segoe UI", 11) };
    private readonly ImageList _icons = new() { ImageSize = new Size(32, 32), ColorDepth = ColorDepth.Depth32Bit };
    private readonly Label _status = new() { AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(2, 0, 0, 0) };
    private readonly LinkLabel _alertLine = new() { AutoSize = true, Visible = false, LinkColor = Color.Firebrick, ActiveLinkColor = Color.Firebrick, VisitedLinkColor = Color.Firebrick, Margin = new Padding(2, 6, 0, 0) };
    private readonly Label _hint = new() { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, ForeColor = Color.DimGray, Font = new Font("Segoe UI", 11) };
    private readonly Button _unlock, _open, _add, _remove, _files, _pause, _lock, _settings, _setup;
    private readonly ContextMenuStrip _trayMenu = new();
    private readonly NotifyIcon _tray;
    private readonly System.Windows.Forms.Timer _refresh = new() { Interval = 3000 };
    private AppState[] _known = [];
    private readonly ContextMenuStrip _filesMenu = new(), _settingsMenu = new();
    private bool _installed, _busy, _quit, _paused, _unlocked, _hasVault;
    private int _autoPause;
    private string _whenWindowsLocks = "", _whenUacShows = "";
    private int _newAlerts;
    private bool _balloonDue;
    private string? _newestAlert;
    private long _nextBalloon;
    private AlertsForm? _alerts;

    public MainForm()
    {
        Text = "PrivacyBox";
        Font = new Font("Segoe UI", 10);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(760, 500);
        MinimumSize = new Size(640, 540);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.White;
        Icon = SystemIcons.Shield;

        _apps.SmallImageList = _icons;
        _apps.Columns.Add("App", 250);
        _apps.Columns.Add("Status", 110);
        _apps.Columns.Add("Screen capture", 180);
        _apps.DoubleClick += (_, _) => OpenSelected();
        _apps.SelectedIndexChanged += (_, _) => UpdateButtons();

        _unlock = Command("Unlock", () => Send(new Request("unlock")));
        _open = Command("Open", OpenSelected);
        _add = Command("Add app...", AddApp);
        _remove = Command("Remove from list", RemoveSelected);
        _files = Command("Private files...", ShowFilesMenu);
        _pause = Command("Pause", () => Send(new Request("pause")));
        _lock = Command("Lock now", LockAll);
        _settings = Command("Settings...", ShowSettingsMenu);
        _setup = Command("Install", InstallOrUpdate);

        var side = new FlowLayoutPanel { Dock = DockStyle.Right, FlowDirection = FlowDirection.TopDown, WrapContents = false, Width = 190, Padding = new Padding(10, 8, 10, 8), BackColor = Color.FromArgb(246, 247, 249) };
        side.Controls.AddRange([_unlock, _open, _add, _remove, _files, _pause, _lock, _settings, _setup]);
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Padding = new Padding(14, 12, 14, 10) };
        top.Controls.AddRange([new Label { Text = "PrivacyBox", AutoSize = true, Font = new Font("Segoe UI Semibold", 16) }, _status, _alertLine]);
        _alertLine.LinkClicked += (_, _) => ShowAlerts();
        var center = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 0, 8, 10) };
        center.Controls.AddRange([_apps, _hint]);
        Controls.AddRange([center, side, top]);

        _tray = new NotifyIcon { Icon = SystemIcons.Shield, Text = "PrivacyBox", Visible = true, ContextMenuStrip = _trayMenu };
        _tray.DoubleClick += (_, _) => BringBack();
        _tray.BalloonTipClicked += (_, _) => ShowAlerts();
        _trayMenu.Items.Add("PrivacyBox");
        _trayMenu.Opening += (_, _) => FillTrayMenu();

        AllowDrop = true;
        DragEnter += (_, e) => e.Effect = _installed && !_busy && e.Data?.GetDataPresent(DataFormats.FileDrop) == true ? DragDropEffects.Copy : DragDropEffects.None;
        // Later, so that Explorer is not kept waiting while the password is typed.
        DragDrop += (_, e) => { if (e.Data?.GetData(DataFormats.FileDrop) is string[] dropped) BeginInvoke(() => AddFiles(dropped)); };
        FileAdder.AddToSendTo();

        _refresh.Tick += (_, _) => RefreshList(); // also in the tray, whose menu depends on it
        Shown += (_, _) => { RefreshList(); _refresh.Start(); };
        FormClosing += (_, e) =>
        {
            if (_quit || e.CloseReason != CloseReason.UserClosing) return;
            e.Cancel = true; // stays in the tray, where the lock is one click away
            Hide();
        };
    }

    public void BringBack()
    {
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
        RefreshList();
    }

    private static Button Command(string text, Action run)
    {
        var button = new Button { Text = text, Width = 168, Height = 36, Margin = new Padding(0, 0, 0, 8), FlatStyle = FlatStyle.System };
        button.Click += (_, _) => run();
        return button;
    }

    private AppState? Selected => _apps.SelectedItems is [ListViewItem item] ? _known.FirstOrDefault(a => a.Id == item.Name) : null;

    /// <summary>While locked or paused, only what still makes sense is there.</summary>
    private void UpdateButtons()
    {
        var ready = _installed && !_busy;
        _unlock.Text = !_hasVault ? "Create vault" : _paused ? "Resume" : "Unlock";
        _unlock.Visible = _installed && !_unlocked;
        _open.Visible = _add.Visible = _remove.Visible = _files.Visible = _pause.Visible = _installed && _unlocked;
        _lock.Visible = _installed && (_unlocked || _paused);
        _settings.Visible = _installed;
        _setup.Visible = !_installed;
        _open.Enabled = _remove.Enabled = ready && Selected is not null;
        _unlock.Enabled = _add.Enabled = _files.Enabled = _pause.Enabled = _lock.Enabled = _settings.Enabled = ready;
        _setup.Enabled = !_busy;
    }

    private async void RefreshList()
    {
        if (_busy) return;
        // The service answers one request at a time, so a short wait is enough and never holds the window.
        var (installed, reply) = await Task.Run(() => Setup.ServiceInstalled ? (true, ServiceClient.Send(new Request("list"), 1000)) : (false, Reply.Ok));
        if (IsDisposed || _busy) return;
        _installed = installed;
        if (reply.Status == "OK")
        {
            _paused = reply.Paused;
            _unlocked = reply.Unlocked;
            _hasVault = reply.Encrypted != "none";
            _autoPause = reply.AutoPauseMinutes;
            _whenWindowsLocks = reply.WhenWindowsLocks;
            _whenUacShows = reply.WhenUacShows;
            NoteAlerts(reply.NewAlerts, reply.NewestAlert);
            Show(reply.Apps ?? []);
        }
        _status.Text = !installed ? "Not installed. Click Install to start."
            : reply.Status != "OK" ? "The service is not responding yet."
            : !_hasVault ? "Create the vault to begin. You choose one password, and it opens everything here."
            : _paused ? (reply.Message.Length > 0 ? reply.Message : "Paused.") + " Private apps are frozen and hidden."
            : !_unlocked ? "Locked. Everything in the vault is encrypted."
            : (_autoPause == 0 ? "Unlocked until you pause or lock." : $"Unlocked. Pauses after {_autoPause} min without use.") + "\nDrop files or folders here to add them to the vault.";
        if (reply.GuardProblem.Length > 0) _status.Text += "\nNot watching for other programs. See Settings > Self-check.";
        _hint.Text = !installed ? "" : !_hasVault ? "No vault yet" : _paused ? "Paused" : !_unlocked ? "Locked" : "No apps yet. Click Add app to choose an .exe file.";
        _apps.Visible = _unlocked && _known.Length > 0;
        _hint.Visible = !_apps.Visible;
        UpdateButtons();
    }

    private void Show(AppState[] apps)
    {
        var selected = Selected?.Id;
        var sameApps = apps.Select(a => (a.Id, a.Name)).SequenceEqual(_known.Select(a => (a.Id, a.Name)));
        _known = apps;
        _apps.BeginUpdate();
        if (!sameApps || _apps.Items.Count != apps.Length)
        {
            _apps.Items.Clear();
            _icons.Images.Clear();
            foreach (var app in apps)
            {
                using var icon = AppCatalog.LoadIcon(app.Id, app.Exe);
                _icons.Images.Add(app.Id, icon ?? SystemIcons.Application.ToBitmap());
                _apps.Items.Add(new ListViewItem([app.Name, "", ""], app.Id) { Name = app.Id, Selected = app.Id == selected, ToolTipText = app.Exe, UseItemStyleForSubItems = false });
            }
        }
        foreach (var app in apps)
        {
            var item = _apps.Items[app.Id]!;
            var windows = BoxWindows.Of(app.Pids);
            var (text, color) = windows.Count > 0
                ? windows.All(BoxWindows.IsHidden) ? ("Hidden", Color.SeaGreen) : ("CAN BE CAPTURED", Color.Firebrick)
                : app.CannotHide ? ("Cannot be hidden", Color.Firebrick) : ("Will be hidden", Color.DimGray);
            Put(item.SubItems[1], app.Pids.Length == 0 ? "Closed" : _paused ? "Paused" : "Running", app.Pids.Length > 0 ? Color.SeaGreen : Color.DimGray);
            Put(item.SubItems[2], text, color);
        }
        _apps.EndUpdate();
    }

    private static void Put(ListViewItem.ListViewSubItem cell, string text, Color color)
    {
        if (cell.Text != text) cell.Text = text;
        if (cell.ForeColor != color) cell.ForeColor = color;
    }

    private void OpenSelected()
    {
        if (Selected is { } app) Open(app);
    }

    private void Open(AppState app) => Send(new Request("open", app.Id));

    private void RemoveSelected()
    {
        if (Selected is { } app) Send(new Request("remove", app.Id), $"Removed {app.Name} from the list.");
    }

    private void AddApp()
    {
        using var pick = new OpenFileDialog { Title = "Choose an app to protect", Filter = "Apps (*.exe)|*.exe", CheckFileExists = true };
        if (pick.ShowDialog(this) != DialogResult.OK) return;
        var folder = Path.GetDirectoryName(pick.FileName)!;
        string[] shared = [.. new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.MyDocuments }.Select(Environment.GetFolderPath),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), Path.GetPathRoot(folder)!];
        // In Downloads and the like, the neighbours are not part of the app.
        var whole = !shared.Contains(folder, StringComparer.OrdinalIgnoreCase);
        Send(new Request("add", pick.FileName, whole), "Added {0}. The app's old data was not moved over, so you need to sign in again in PrivacyBox.");
    }

    private void ShowSettingsMenu()
    {
        _settingsMenu.Items.Clear();
        var pause = new ToolStripMenuItem("Pause automatically");
        foreach (var minutes in new[] { 1, 5, 10, 15, 30, 60, 0 })
            pause.DropDownItems.Add(new ToolStripMenuItem(minutes == 0 ? "Never" : $"After {minutes} min without use", null, (_, _) => Send(new Request("auto-pause", minutes.ToString()))) { Checked = minutes == _autoPause });
        _settingsMenu.Items.Add(pause);
        var locks = new ToolStripMenuItem("When Windows locks");
        foreach (var (what, label) in new[] { (Options.Lock, "Lock everything"), (Options.Pause, "Only pause"), (Options.Nothing, "Do nothing") })
            locks.DropDownItems.Add(new ToolStripMenuItem(label, null, (_, _) => Send(new Request("when-windows-locks", what))) { Checked = what == _whenWindowsLocks });
        _settingsMenu.Items.Add(locks);
        var asks = new ToolStripMenuItem("When Windows asks for administrator rights");
        foreach (var (what, label) in new[] { (Options.Pause, "Pause"), (Options.Lock, "Lock everything"), (Options.Warn, "Only warn") })
            asks.DropDownItems.Add(new ToolStripMenuItem(label, null, (_, _) => Send(new Request("when-uac-shows", what))) { Checked = what == _whenUacShows });
        _settingsMenu.Items.Add(asks);
        _settingsMenu.Items.Add("Alerts...", null, (_, _) => ShowAlerts());
        _settingsMenu.Items.Add("Change password...", null, (_, _) => Send(new Request("password"), "{0}"));
        _settingsMenu.Items.Add("Show Sandboxie password...", null, (_, _) => Send(new Request("sandbox-password")));
        _settingsMenu.Items.Add(new ToolStripSeparator());
        _settingsMenu.Items.Add("Self-check", null, (_, _) => Check());
        _settingsMenu.Items.Add("Update / repair", null, (_, _) => InstallOrUpdate());
        _settingsMenu.Show(_settings, new Point(0, _settings.Height));
    }

    /// <summary>The red line, and a balloon for each newest alert, also when a program has marked it as seen: at most one every 30 seconds, a later one waits.</summary>
    private void NoteAlerts(int count, string newestId)
    {
        var isNew = newestId.Length > 0 && newestId != _newestAlert && (_newestAlert is not null || count > 0);
        _newestAlert = newestId;
        if (isNew || count > _newAlerts)
        {
            _balloonDue = true;
            _alerts?.Reload();
        }
        _newAlerts = count;
        _alertLine.Visible = count > 0;
        _alertLine.Text = count == 1 ? "1 new alert. Click to see it." : $"{count} new alerts. Click to see them.";
        if (!_balloonDue || Environment.TickCount64 < _nextBalloon) return;
        _balloonDue = false;
        _nextBalloon = Environment.TickCount64 + 30_000;
        var newest = AlertLog.Load().FirstOrDefault()?.Event;
        var what = newest is null ? "There is a new alert" : AlertsForm.What(newest.Kind) + (newest.Program.Length > 0 ? ": " + AlertsForm.ProgramName(newest.Program) : "");
        _tray.BalloonTipTitle = "PrivacyBox";
        _tray.BalloonTipText = what + ".\nClick to see the alerts.";
        _tray.BalloonTipIcon = ToolTipIcon.Warning;
        _tray.ShowBalloonTip(10_000);
    }

    private void ShowAlerts()
    {
        BringBack();
        if (_alerts is { } open)
        {
            open.Activate();
            open.ShowNewest();
            return;
        }
        using var window = new AlertsForm(SendForAlerts);
        _alerts = window;
        window.ShowDialog(this);
        _alerts = null;
    }

    /// <summary>The alerts window shows errors itself, so that they appear on top of it.</summary>
    private Task<Reply> SendForAlerts(Request request) =>
        _busy ? Task.FromResult(Reply.Error("PrivacyBox is busy with something else. Try again in a moment.")) : SendAsync(request, "", tellError: false);

    private void ShowFilesMenu()
    {
        _filesMenu.Items.Clear();
        _filesMenu.Items.Add("Open private files", null, (_, _) => Send(new Request("files")));
        _filesMenu.Items.Add("Add files...", null, (_, _) => AddFiles());
        _filesMenu.Items.Add("Take files out...", null, (_, _) => Send(new Request("export"), "{0}"));
        _filesMenu.Show(_files, new Point(0, _files.Height));
    }

    private void AddFiles()
    {
        using var pick = new OpenFileDialog { Title = "Choose files to add to the vault", Filter = "All files (*.*)|*.*", CheckFileExists = true, Multiselect = true };
        if (pick.ShowDialog(this) == DialogResult.OK) AddFiles(pick.FileNames);
    }

    private async void AddFiles(string[] chosen)
    {
        if (await SendAsync(new Request("import", Files: chosen), "") is { Status: "OK" } reply) FileAdder.OfferToDelete(this, chosen, reply);
    }

    private async void LockAll()
    {
        if (_known.Any(a => a.Pids.Length > 0) && MessageBox.Show(this, "Close all private apps and lock?", Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        await SendAsync(new Request("lock"), "");
    }

    private async void Send(Request request, string done = "") => await SendAsync(request, done);

    private async Task<Reply> SendAsync(Request request, string done, bool tellError = true)
    {
        if (_busy) return Reply.Cancelled;
        _busy = true;
        UseWaitCursor = true;
        UpdateButtons();
        _status.Text = request.Verb switch { "lock" => "Closing apps...", "import" => "Adding files...", "add" => "Adding the app. A large app can take a few minutes...", _ => "Waiting..." };
        var reply = await Task.Run(() => ServiceClient.Send(request));
        _busy = false;
        UseWaitCursor = false;
        if (reply.Status == "ERROR" && tellError) MessageBox.Show(this, reply.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        else if (reply.Status == "OK" && done.Length > 0) MessageBox.Show(this, string.Format(done, reply.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        RefreshList();
        return reply;
    }

    private async void Check()
    {
        _busy = true;
        UpdateButtons();
        _status.Text = "Checking...";
        var lines = await Task.Run(SelfCheck.Run);
        _busy = false;
        RefreshList();
        using var form = new Form { Text = "Self-check", ClientSize = new Size(720, 380), StartPosition = FormStartPosition.CenterParent, Font = Font, BackColor = Color.White, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false };
        var list = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(16) };
        foreach (var line in lines)
        {
            var (mark, color) = line.Result switch { CheckResult.Pass => ("✔", Color.SeaGreen), CheckResult.Fail => ("✘", Color.Firebrick), _ => ("•", Color.DimGray) };
            list.Controls.Add(new Label { Text = $"{mark}  {line.Text}", ForeColor = color, AutoSize = true, MaximumSize = new Size(660, 0), Margin = new Padding(0, 0, 0, 8), UseMnemonic = false });
        }
        form.Controls.Add(list);
        form.ShowDialog(this);
    }

    private async void InstallOrUpdate()
    {
        if (_known.Any(a => a.Pids.Length > 0))
        {
            if (MessageBox.Show(this, "Updating closes all private apps. Continue?", Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            await SendAsync(new Request("lock"), "");
        }
        _busy = true;
        UpdateButtons();
        _status.Text = "Installing...";
        var done = await Task.Run(Setup.Launch);
        _busy = false;
        var installed = Path.Combine(Setup.ProgramFolder, "PrivacyBox.exe");
        if (done && !string.Equals(installed, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
        {
            // From here on the protected copy is the one to use, not the file this was installed from.
            MessageBox.Show(this, "From now on, open PrivacyBox with the shortcut on the desktop.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            _quit = true;
            Close();
            return;
        }
        RefreshList();
    }

    private void FillTrayMenu()
    {
        _trayMenu.Items.Clear();
        _trayMenu.Items.Add("Open PrivacyBox window", null, (_, _) => BringBack());
        if (_newAlerts > 0) _trayMenu.Items.Add($"Alerts ({_newAlerts})...", null, (_, _) => ShowAlerts());
        _trayMenu.Items.Add(new ToolStripSeparator());
        if (_installed && !_unlocked) _trayMenu.Items.Add(!_hasVault ? "Create vault" : _paused ? "Resume" : "Unlock", null, (_, _) => Send(new Request("unlock")));
        if (_unlocked)
        {
            foreach (var app in _known) _trayMenu.Items.Add("Open " + app.Name.Replace("&", "&&"), null, (_, _) => Open(app));
            _trayMenu.Items.Add("Pause", null, (_, _) => Send(new Request("pause")));
        }
        if (_unlocked || _paused) _trayMenu.Items.Add("Lock now", null, (_, _) => LockAll());
        _trayMenu.Items.Add(new ToolStripSeparator());
        _trayMenu.Items.Add("Exit", null, (_, _) => { _quit = true; Close(); });
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _tray.Dispose();
            _trayMenu.Dispose();
            _filesMenu.Dispose();
            _settingsMenu.Dispose();
            _refresh.Dispose();
            _icons.Dispose();
        }
        base.Dispose(disposing);
    }
}
// by_claude
