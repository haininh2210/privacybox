// by_claude
using System.Diagnostics;

namespace PrivacyBox;

/// <summary>The management window. It runs with the user's ordinary rights and only sends requests; the service decides.</summary>
internal sealed class MainForm : Form
{
    private readonly ListView _apps = Ui.List();
    private readonly ImageList _icons = new() { ImageSize = new Size(24, 24), ColorDepth = ColorDepth.Depth32Bit };
    private readonly Panel _banner = new() { Dock = DockStyle.Top, Height = 32, BackColor = Ui.Notice, Visible = false };
    private readonly LinkLabel _alertLine = new() { AutoSize = true, Visible = false, LinkColor = Ui.Bad, ActiveLinkColor = Ui.Bad, VisitedLinkColor = Ui.Bad, Margin = new Padding(0, 0, 16, 0) };
    private readonly LinkLabel _guardLine = new() { AutoSize = true, Visible = false, LinkColor = Ui.Bad, ActiveLinkColor = Ui.Bad, VisitedLinkColor = Ui.Bad, Text = "Not watching for other programs. Run the self-check.", Margin = new Padding(0, 0, 16, 0) };
    private readonly LinkLabel _serviceLine = new() { AutoSize = true, Visible = false, LinkColor = Ui.Bad, ActiveLinkColor = Ui.Bad, VisitedLinkColor = Ui.Bad, Text = "The service is not responding. Click to restart it." };
    // Shown instead of the list while there is nothing to list.
    private readonly TableLayoutPanel _state = new() { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6 };
    private readonly PictureBox _picture = new() { SizeMode = PictureBoxSizeMode.AutoSize, Anchor = AnchorStyles.None };
    private readonly Label _hint = new() { AutoSize = true, Anchor = AnchorStyles.None, Font = new Font("Segoe UI Semibold", 13), Margin = new Padding(0, 10, 0, 2) };
    private readonly Label _explain = new() { AutoSize = true, Anchor = AnchorStyles.None, ForeColor = Ui.Muted, TextAlign = ContentAlignment.MiddleCenter, UseMnemonic = false };
    private readonly Button _action = Ui.Button("");
    private readonly ToolStripStatusLabel _status = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft }, _count = Pane(), _pauseTime = Pane(), _vault = Pane();
    private readonly ToolStrip _toolbar;
    private readonly ToolStripButton _unlock, _pause, _lock, _open, _add, _remove, _alertsButton, _settings;
    private readonly ToolStripDropDownButton _files;
    private readonly ToolStripMenuItem _fileMenu = new("&File"), _appMenu = new("&App"), _toolsMenu = new("&Tools"), _helpMenu = new("&Help");
    private readonly ContextMenuStrip _trayMenu = new(), _listMenu = new();
    private readonly NotifyIcon _tray;
    private readonly System.Windows.Forms.Timer _refresh = new() { Interval = 3000 };
    private AppState[] _known = [];
    private bool _installed, _loaded, _busy, _servicing, _quit, _paused, _unlocked, _hasVault;
    private int _autoPause;
    private string _whenWindowsLocks = "", _whenUacShows = "", _whyPaused = "", _shownPicture = "";
    private int _newAlerts;
    private bool _balloonDue, _guardProblem;
    private string? _newestAlert;
    private long _nextBalloon, _silentSince;
    private AlertsForm? _alerts;

    public MainForm()
    {
        Text = "PrivacyBox";
        Font = new Font("Segoe UI", 9);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(760, 480);
        MinimumSize = new Size(680, 420);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Ui.Page;
        Icon = Ui.AppIcon;

        _apps.SmallImageList = _icons;
        _apps.Columns.Add("App", 300);
        _apps.Columns.Add("Status", 120);
        _apps.Columns.Add("Screen capture", 180);
        _apps.ItemActivate += (_, _) => OpenSelected();
        _apps.SelectedIndexChanged += (_, _) => UpdateButtons();
        _apps.SizeChanged += (_, _) => { if (_apps.IsHandleCreated) _apps.BeginInvoke(() => Ui.FitColumns(_apps, scale: false)); };
        _apps.ContextMenuStrip = _listMenu;
        _listMenu.Renderer = _trayMenu.Renderer = Ui.Renderer;
        _listMenu.Items.Add(""); // an empty menu would not open
        _listMenu.Opening += (_, e) => { e.Cancel = Selected is null; FillListMenu(); };

        var icon = LogicalToDeviceUnits(24);
        _toolbar = Ui.Toolbar(icon);
        _unlock = Ui.Item<ToolStripButton>("Unlock", Ui.Unlock, icon, Unlock);
        _pause = Ui.Item<ToolStripButton>("Pause", Ui.Pause, icon, Pause);
        _lock = Ui.Item<ToolStripButton>("Lock", Ui.Lock, icon, LockAll);
        _open = Ui.Item<ToolStripButton>("Open", Ui.Open, icon, OpenSelected);
        _add = Ui.Item<ToolStripButton>("Add app", Ui.Add, icon, AddApp);
        _remove = Ui.Item<ToolStripButton>("Remove", Ui.Remove, icon, RemoveSelected);
        _files = Ui.Item<ToolStripDropDownButton>("Private files", Ui.Files, icon);
        _files.DropDownItems.AddRange([.. FileCommands()]);
        _alertsButton = Ui.Item<ToolStripButton>("Alerts", Ui.Alerts, icon, ShowAlerts);
        _settings = Ui.Item<ToolStripButton>("Settings", Ui.Settings, icon, ShowSettings);
        _alertsButton.Alignment = _settings.Alignment = ToolStripItemAlignment.Right;
        _toolbar.Items.AddRange([_unlock, _pause, _lock, new ToolStripSeparator(), _open, _add, _remove, new ToolStripSeparator(), _files, _settings, _alertsButton]);

        var menu = new MenuStrip { Dock = DockStyle.Top, Renderer = Ui.Renderer, BackColor = Ui.Page, Padding = new Padding(4, 2, 0, 2) };
        menu.Items.AddRange([_fileMenu, _appMenu, _toolsMenu, _helpMenu]);
        foreach (var part in new[] { _fileMenu, _appMenu, _toolsMenu }) part.DropDownOpening += (_, _) => FillMenus();
        _helpMenu.DropDownItems.Add("&About PrivacyBox", null, (_, _) => Ui.About(this));
        MainMenuStrip = menu;
        FillMenus();

        var lines = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Padding = new Padding(12, 8, 0, 0) };
        lines.Controls.AddRange([_alertLine, _guardLine, _serviceLine]);
        _banner.Controls.Add(lines);
        _alertLine.LinkClicked += (_, _) => ShowAlerts();
        _guardLine.LinkClicked += (_, _) => Check();
        _serviceLine.LinkClicked += (_, _) => RestartService();

        _state.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
        for (var i = 0; i < 4; i++) _state.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _state.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
        _action.Anchor = AnchorStyles.None;
        _action.Margin = new Padding(0, 16, 0, 0);
        _action.Visible = false;
        _action.Click += (_, _) => { if (!_installed) InstallOrUpdate(); else if (_unlocked) AddApp(); else Unlock(); };
        _state.Controls.Add(_picture, 0, 1);
        _state.Controls.Add(_hint, 0, 2);
        _state.Controls.Add(_explain, 0, 3);
        _state.Controls.Add(_action, 0, 4);

        var center = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 4, 0, 0) };
        center.Controls.AddRange([_apps, _state]);
        var bottom = new StatusStrip { Renderer = Ui.Renderer, BackColor = Ui.Bar, ShowItemToolTips = true };
        bottom.Items.AddRange([_status, _count, _pauseTime, _vault]);
        Controls.AddRange([center, _banner, _toolbar, menu, bottom]);

        _tray = new NotifyIcon { Icon = Ui.AppIcon, Text = "PrivacyBox", Visible = true, ContextMenuStrip = _trayMenu };
        _tray.DoubleClick += (_, _) => BringBack();
        _tray.BalloonTipClicked += (_, _) => ShowAlerts();
        _trayMenu.Items.Add("PrivacyBox");
        _trayMenu.Opening += (_, _) => FillTrayMenu();

        UpdateButtons();
        AllowDrop = true;
        DragEnter += (_, e) => e.Effect = _installed && Idle && e.Data?.GetDataPresent(DataFormats.FileDrop) == true ? DragDropEffects.Copy : DragDropEffects.None;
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

    private static ToolStripStatusLabel Pane() => new() { BorderSides = ToolStripStatusLabelBorderSides.Left, BorderStyle = Border3DStyle.Etched, Padding = new Padding(6, 0, 6, 0) };

    private AppState? Selected => _apps.SelectedItems is [ListViewItem item] ? _known.FirstOrDefault(a => a.Id == item.Name) : null;

    /// <summary>The buttons stay where they are; what makes no sense now is grey.</summary>
    private void UpdateButtons()
    {
        var ready = _installed && _loaded && Idle;
        _unlock.Text = UnlockText;
        _unlock.Visible = !_unlocked;
        _pause.Visible = _unlocked;
        _open.Enabled = _remove.Enabled = ready && _unlocked && Selected is not null;
        _add.Enabled = _files.Enabled = _pause.Enabled = ready && _unlocked;
        _lock.Enabled = ready && (_unlocked || _paused);
        _unlock.Enabled = _settings.Enabled = _alertsButton.Enabled = ready;
        _action.Enabled = Idle;
    }

    private bool Idle => !_busy && !_servicing;

    private string UnlockText => !_hasVault ? "Create vault" : _paused ? "Resume" : "Unlock";

    private static ToolStripMenuItem Entry(string text, Action run, bool enabled = true, Keys keys = Keys.None)
    {
        var item = new ToolStripMenuItem(text, null, (_, _) => run()) { Enabled = enabled };
        if (keys != Keys.None) item.ShortcutKeys = keys;
        return item;
    }

    private ToolStripMenuItem[] FileCommands() =>
        [Entry("Open private files", () => Send(new Request("files"))), Entry("Add files...", AddFiles), Entry("Take files out...", () => Send(new Request("export"), "{0}"))];

    private void FillMenus()
    {
        var ready = _installed && _loaded && Idle;
        var open = ready && _unlocked;
        void Fill(ToolStripMenuItem menu, params ToolStripItem[] items)
        {
            menu.DropDownItems.Clear();
            menu.DropDownItems.AddRange(items);
        }
        var files = FileCommands();
        foreach (var item in files) item.Enabled = open;
        Fill(_fileMenu, [_unlocked ? Entry("Pause", Pause, ready) : Entry(UnlockText, Unlock, ready), Entry("Lock", LockAll, ready && (_unlocked || _paused)),
            new ToolStripSeparator(), .. files, new ToolStripSeparator(), Entry("Exit", Exit)]);
        Fill(_appMenu, Entry("Open", OpenSelected, open && Selected is not null), new ToolStripSeparator(), Entry("Add app...", AddApp, open), Entry("Remove from list", RemoveSelected, open && Selected is not null));
        Fill(_toolsMenu, Entry("Alerts...", ShowAlerts, ready), Entry("Self-check...", Check, Idle), Entry("Update or repair...", InstallOrUpdate, Idle),
            Entry("Restart service...", RestartService, _installed && !_servicing), new ToolStripSeparator(),
            Entry("Change password...", () => Send(new Request("password"), "{0}"), ready && _hasVault), Entry("Show Sandboxie password...", () => Send(new Request("sandbox-password")), ready),
            new ToolStripSeparator(), Entry("Settings...", ShowSettings, ready));
    }

    private void FillListMenu()
    {
        _listMenu.Items.Clear();
        _listMenu.Items.AddRange([Entry("Open", OpenSelected, _open.Enabled), Entry("Remove from list", RemoveSelected, _remove.Enabled)]);
    }

    private void Unlock() => Send(new Request("unlock"));

    private void Pause() => Send(new Request("pause"));

    private void Exit()
    {
        _quit = true;
        Close();
    }

    private async void RefreshList()
    {
        if (!Idle) return;
        // The service answers one request at a time, so a short wait is enough and never holds the window.
        var (installed, reply) = await Task.Run(() => Setup.ServiceInstalled ? (true, ServiceClient.Send(new Request("list"), 1000)) : (false, Reply.Ok));
        if (IsDisposed || !Idle) return;
        Display(installed, reply);
    }

    private void Display(bool installed, Reply reply)
    {
        _installed = installed;
        var answered = reply.Status == "OK";
        if (answered)
        {
            _loaded = true;
            _paused = reply.Paused;
            _whyPaused = reply.Message;
            _unlocked = reply.Unlocked;
            _hasVault = reply.Encrypted != "none";
            _autoPause = reply.AutoPauseMinutes;
            _whenWindowsLocks = reply.WhenWindowsLocks;
            _whenUacShows = reply.WhenUacShows;
            _guardProblem = reply.GuardProblem.Length > 0;
            NoteAlerts(reply.NewAlerts, reply.NewestAlert);
            Show(reply.Apps ?? []);
        }
        if (answered || !installed) _silentSince = 0;
        else if (_silentSince == 0) _silentSince = Environment.TickCount64;
        // Not at once: files that are being added from Explorer keep the service busy as well.
        var silent = _silentSince != 0 && Environment.TickCount64 - _silentSince >= 60_000;
        _serviceLine.Visible = silent;
        _guardLine.Visible = _guardProblem && !silent;
        _banner.Visible = _newAlerts > 0 || _guardProblem || silent;
        _status.Text = !installed ? "Not installed" : !answered ? "The service is not responding yet" : _unlocked ? "Ready. Drop files here to add them to the vault." : _paused ? "Paused" : _hasVault ? "Locked" : "Ready";
        var running = _known.Count(a => a.Pids.Length > 0);
        _count.Text = $"{_known.Length} {(_known.Length == 1 ? "app" : "apps")}, {running} running";
        _pauseTime.Text = _autoPause == 0 ? "Auto-pause off" : $"Auto-pause: {_autoPause} min";
        _vault.Text = !_hasVault ? "No vault" : _unlocked || _paused ? "Vault open" : "Vault locked";
        _count.Visible = _pauseTime.Visible = _vault.Visible = installed && answered;

        var (picture, title, text, action) = !installed ? (Ui.Settings, "PrivacyBox is not set up yet", "Setup needs administrator rights and takes about a minute.", "Install...")
            : !_loaded ? (Ui.Unknown, "Waiting for the PrivacyBox service", "This can take a moment after Windows starts.", "")
            : !_hasVault ? (Ui.Lock, "Create your vault", "The vault keeps private apps and files encrypted. One password opens all of it.", "Create vault...")
            : _paused ? (Ui.Pause, "Paused", (_whyPaused.Length > 0 ? _whyPaused + "\n" : "") + "Private apps are hidden and frozen. They continue where they were.", "Resume...")
            : !_unlocked ? (Ui.Lock, "Locked", "Private apps are closed and their data is encrypted.", "Unlock...")
            : (Ui.Apps, "No private apps yet", "Choose the .exe file of an app that is already on this computer.", "Add app...");
        if (_shownPicture != picture)
        {
            _shownPicture = picture;
            var old = _picture.Image;
            _picture.Image = Ui.Glyph(picture, LogicalToDeviceUnits(48), Ui.Accent);
            old?.Dispose();
        }
        _hint.Text = title;
        _explain.Text = text;
        _action.Text = action;
        _action.Visible = action.Length > 0;
        _apps.Visible = _unlocked && _known.Length > 0;
        _state.Visible = !_apps.Visible;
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
                ? windows.All(BoxWindows.IsHidden) ? ("Blocked", Ui.Good) : ("Not blocked", Ui.Bad)
                : app.CannotHide ? ("Cannot be blocked", Ui.Bad) : ("Blocked when open", Ui.Muted);
            Put(item.SubItems[1], app.Pids.Length == 0 ? "Closed" : _paused ? "Paused" : "Running", app.Pids.Length > 0 ? SystemColors.WindowText : Ui.Muted);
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

    private async void ShowSettings()
    {
        using var form = new SettingsForm(_autoPause, _whenWindowsLocks, _whenUacShows);
        if (form.ShowDialog(this) != DialogResult.OK) return;
        var changes = form.Changes;
        for (var i = 0; i < changes.Length; i++)
        {
            var busy = _busy; // something was started from the tray meanwhile
            if ((await SendAsync(changes[i], "")).Status == "OK") continue;
            var left = changes.Length - i;
            if (busy || left > 1) Ui.Tell(this, (left == 1 ? "1 change was not saved." : $"{left} changes were not saved.") + (busy ? " PrivacyBox was busy with something else." : ""), warning: true);
            return;
        }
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
        Idle ? SendAsync(request, "", tellError: false) : Task.FromResult(Reply.Error("PrivacyBox is busy with something else. Try again in a moment."));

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
        if (_known.Any(a => a.Pids.Length > 0) && !Ui.Ask(this, "Lock PrivacyBox?", "All private apps will be closed.", "Lock", enterIsYes: true)) return;
        await SendAsync(new Request("lock"), "");
    }

    private async void Send(Request request, string done = "") => await SendAsync(request, done);

    private async Task<Reply> SendAsync(Request request, string done, bool tellError = true)
    {
        if (!Idle) return Reply.Cancelled;
        _busy = true;
        UseWaitCursor = true;
        UpdateButtons();
        _status.Text = request.Verb switch { "lock" => "Closing apps...", "import" => "Adding files...", "add" => "Adding the app. A large app can take a few minutes...", _ => "Waiting..." };
        var reply = await Task.Run(() => ServiceClient.Send(request));
        _busy = false;
        UseWaitCursor = false;
        if (reply.Status == "ERROR" && tellError && !_servicing) Ui.Tell(this, reply.Message, warning: true);
        else if (reply.Status == "OK" && done.Length > 0) Ui.Tell(this, string.Format(done, reply.Message));
        RefreshList();
        return reply;
    }

    private async void Check()
    {
        if (!Idle) return;
        _busy = true;
        UpdateButtons();
        _status.Text = "Checking...";
        var lines = await Task.Run(SelfCheck.Run);
        _busy = false;
        RefreshList();
        using var form = new Form { Text = "Self-check", ClientSize = new Size(640, 400), MinimumSize = new Size(480, 300), StartPosition = FormStartPosition.CenterParent, Font = Font, Icon = Icon, BackColor = Ui.Page, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false };
        using var marks = new ImageList { ImageSize = LogicalToDeviceUnits(new Size(16, 16)), ColorDepth = ColorDepth.Depth32Bit };
        var list = Ui.List();
        list.SmallImageList = marks;
        list.ShowItemToolTips = true;
        list.Columns.Add("Result", 100);
        list.Columns.Add("Check", 400);
        foreach (var line in lines)
        {
            var (name, glyph, color) = line.Result switch { CheckResult.Pass => ("Passed", Ui.Pass, Ui.Good), CheckResult.Fail => ("Failed", Ui.Fail, Ui.Bad), _ => ("Not tested", Ui.Unknown, Ui.Muted) };
            if (!marks.Images.ContainsKey(name)) marks.Images.Add(name, Ui.Glyph(glyph, marks.ImageSize.Width, color));
            list.Items.Add(new ListViewItem([name, line.Text], name) { ForeColor = line.Result == CheckResult.Fail ? Ui.Bad : SystemColors.WindowText, ToolTipText = line.Text });
        }
        var failed = lines.Count(l => l.Result == CheckResult.Fail);
        var summary = new Label { Dock = DockStyle.Top, Height = LogicalToDeviceUnits(40), Padding = new Padding(12, 0, 0, 0), TextAlign = ContentAlignment.MiddleLeft, Font = new Font("Segoe UI Semibold", 10), ForeColor = failed > 0 ? Ui.Bad : Ui.Accent,
            Text = failed == 0 ? "No problems found" : failed == 1 ? "1 problem found" : $"{failed} problems found" };
        var close = Ui.Button("Close");
        close.DialogResult = DialogResult.Cancel;
        form.CancelButton = close;
        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8, 0, 0, 0) };
        body.Controls.Add(list);
        form.Controls.AddRange([body, summary, Ui.Footer(close)]);
        form.Load += (_, _) => Ui.FitColumns(list, scale: true);
        form.ShowDialog(this);
    }

    private async void InstallOrUpdate()
    {
        if (_known.Any(a => a.Pids.Length > 0))
        {
            if (!Ui.Ask(this, "Update PrivacyBox?", "All private apps will be closed.", "Update")) return;
        }
        if (!Idle) return;
        _servicing = true;
        UpdateButtons();
        _status.Text = "Installing...";
        var done = await Task.Run(() => Setup.Launch());
        _servicing = false;
        var installed = Path.Combine(Setup.ProgramFolder, "PrivacyBox.exe");
        if (done && !string.Equals(installed, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
        {
            // From here on the protected copy is the one to use, not the file this was installed from.
            Ui.Tell(this, "From now on, open PrivacyBox with the shortcut on the desktop.");
            _quit = true;
            Close();
            return;
        }
        RefreshList();
    }

    /// <summary>Possible while a request is waiting for an answer, because that is what a service that hangs looks like.</summary>
    private async void RestartService()
    {
        if (_servicing || !Ui.Ask(this, "Restart the PrivacyBox service?", "All private apps will be closed and the vault will be locked. Windows asks for administrator rights.\n\nIf files are being added right now, wait for that instead. A stuck service can take two minutes.", "Restart")) return;
        _servicing = true;
        UpdateButtons();
        _status.Text = "Restarting the service...";
        await Task.Run(() => Setup.Launch("restart-service"));
        _servicing = false;
        _silentSince = 0;
        UpdateButtons();
        RefreshList();
    }

    private void FillTrayMenu()
    {
        _trayMenu.Items.Clear();
        _trayMenu.Items.Add("Open PrivacyBox window", null, (_, _) => BringBack());
        if (_newAlerts > 0) _trayMenu.Items.Add($"Alerts ({_newAlerts})...", null, (_, _) => ShowAlerts());
        _trayMenu.Items.Add(new ToolStripSeparator());
        if (_installed && !_unlocked) _trayMenu.Items.Add(UnlockText, null, (_, _) => Unlock());
        if (_unlocked)
        {
            foreach (var app in _known) _trayMenu.Items.Add("Open " + app.Name.Replace("&", "&&"), null, (_, _) => Open(app));
            _trayMenu.Items.Add("Pause", null, (_, _) => Pause());
        }
        if (_unlocked || _paused) _trayMenu.Items.Add("Lock", null, (_, _) => LockAll());
        _trayMenu.Items.Add(new ToolStripSeparator());
        _trayMenu.Items.Add("Exit", null, (_, _) => Exit());
    }

    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        Ui.FitColumns(_apps, scale: true);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _tray.Dispose();
            _trayMenu.Dispose();
            _listMenu.Dispose();
            _refresh.Dispose();
            _icons.Dispose();
        }
        base.Dispose(disposing);
    }
}
// by_claude
