// by_claude
namespace PrivacyBox;

/// <summary>Shows what the guard saw and which programs are trusted. Changes are only asked for; the service makes them.</summary>
internal sealed class AlertsForm : Form
{
    private readonly Func<Request, Task<Reply>> _send;
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill };
    private readonly ListView _alerts = NewList(), _trusted = NewList();
    private readonly TextBox _details = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None, BackColor = Color.White, Dock = DockStyle.Fill };
    private readonly Panel _below = new() { Dock = DockStyle.Bottom, Height = 230, Padding = new Padding(10, 10, 4, 4) };
    private readonly Label _noAlerts = Hint("No alerts."), _noTrusted = Hint("No trusted programs.");
    private readonly Label _note = new() { AutoSize = true, ForeColor = Color.SeaGreen, Margin = new Padding(8, 9, 0, 0), UseMnemonic = false };
    private readonly Button _trust, _untrust;
    private readonly ToolTip _paths = new();
    private AlertEntry[] _entries = [];
    private TrustedProgram[] _programs = [];
    private bool _waiting;

    public AlertsForm(Func<Request, Task<Reply>> send)
    {
        _send = send;
        Text = "Alerts";
        Font = new Font("Segoe UI", 10);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1040, 620);
        MinimumSize = new Size(900, 540);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;
        Icon = SystemIcons.Shield;
        ShowInTaskbar = false;
        MinimizeBox = false;

        _alerts.Columns.Add("Time", 120);
        _alerts.Columns.Add("What happened", 245);
        _alerts.Columns.Add("Program", 140);
        _alerts.Columns.Add("Publisher", 170);
        _alerts.Columns.Add("What PrivacyBox did", 200);
        _alerts.SelectedIndexChanged += (_, _) => ShowSelected();
        _trusted.Columns.Add("Program", 170);
        _trusted.Columns.Add("Publisher", 170);
        _trusted.Columns.Add("Trusted", 160);
        _trusted.Columns.Add("Full path", 300);
        _trusted.SelectedIndexChanged += (_, _) => UpdateButtons();
        foreach (var list in new[] { _alerts, _trusted })
        {
            // Afterwards: resizing a column while the list is being resized can leave a scroll bar behind.
            list.SizeChanged += (_, _) => { if (list.IsHandleCreated) list.BeginInvoke(() => Stretch(list)); };
            // Over any column: the list's own tips only appear over the first one.
            list.MouseMove += (_, e) =>
            {
                var path = list.HitTest(e.Location).Item?.Tag as string ?? "";
                if (_paths.GetToolTip(list) != path) _paths.SetToolTip(list, path);
            };
        }

        _trust = Command("Trust this program...", Trust);
        _untrust = Command("Stop trusting", Untrust);

        _below.Controls.Add(_details);
        var alertBar = Bar();
        alertBar.Controls.AddRange([_trust, _note]);
        var alertPage = Page("Alerts");
        alertPage.Controls.AddRange([_alerts, _noAlerts, _below, alertBar]);

        var explain = new Label
        {
            Dock = DockStyle.Top, Height = 52, Padding = new Padding(8, 8, 8, 0), ForeColor = Color.DimGray,
            Text = "A signed program stays trusted after updates from the same publisher. A program without a signature is trusted only as the exact file it was, so trust it again after an update.",
        };
        var trustedBar = Bar();
        trustedBar.Controls.Add(_untrust);
        var trustedPage = Page("Trusted programs");
        trustedPage.Controls.AddRange([_trusted, _noTrusted, explain, trustedBar]);

        _tabs.TabPages.AddRange([alertPage, trustedPage]);
        Controls.Add(_tabs);
        Shown += (_, _) => ShowNewest();
        Activated += (_, _) => Reload();
    }

    /// <summary>Puts the newest alert up and tells the service that the alerts have been seen.</summary>
    public async void ShowNewest()
    {
        _tabs.SelectedIndex = 0;
        Reload();
        if (_alerts.Items.Count > 0)
        {
            _alerts.Items[0].Selected = true;
            _alerts.Items[0].EnsureVisible();
        }
        await Ask(new Request("alerts-seen"));
    }

    /// <summary>Reads both lists again, keeping what is selected.</summary>
    public void Reload()
    {
        var entries = AlertLog.Load();
        if (!entries.Select(a => a.Id).SequenceEqual(_entries.Select(a => a.Id)))
        {
            _entries = entries;
            Fill(_alerts, entries.Select(a => new ListViewItem(
                [Local(a.Event.Time).ToString("g"), What(a.Event.Kind), ProgramName(a.Event.Program), Signer(a.Event), a.Action]) { Name = a.Id, Tag = a.Event.Program }));
            if (_alerts.SelectedItems.Count == 0 && _alerts.Items.Count > 0) _alerts.Items[0].Selected = true;
        }
        var programs = TrustedPrograms.Load();
        if (!programs.SequenceEqual(_programs))
        {
            _programs = programs;
            Fill(_trusted, programs.Select(p => new ListViewItem(
                [Path.GetFileName(p.Path), p.Publisher.Length > 0 ? p.Publisher : "not signed", p.Publisher.Length > 0 ? "Also after updates" : "This exact file only", p.Path])
                { Name = p.Path, Tag = p.Path }));
        }
        _alerts.Visible = _below.Visible = _entries.Length > 0;
        _noAlerts.Visible = _entries.Length == 0;
        _trusted.Visible = _programs.Length > 0;
        _noTrusted.Visible = _programs.Length == 0;
        ShowSelected();
    }

    public static string What(GuardKind kind) => kind switch
    {
        GuardKind.UacPrompt => "Windows asked for administrator rights",
        GuardKind.ApprovedElevation => "Got administrator rights",
        GuardKind.SilentElevation => "Administrator rights, no question seen",
        GuardKind.AlreadyElevated => "Already had administrator rights",
        GuardKind.DataTouched => "Opened private data",
        _ => "Something else was noticed",
    };

    public static string ProgramName(string program) => program.Length == 0 ? "not known" : Path.GetFileName(program);

    private static string Advice(GuardKind kind)
    {
        const string unknown = "If you do not recognise the program: lock the vault, end unknown sessions in Telegram on your phone (Settings > Devices), and check the computer before opening the vault again.";
        return kind switch
        {
            GuardKind.UacPrompt => "Windows asked whether a program may change this computer. This is normal when you install or update something. If you did not start anything yourself, answer No to that question.",
            GuardKind.ApprovedElevation => "After Windows asked, a program got administrator rights. With them it can reach anything on this computer, an open vault included. If you meant to start it, there is nothing to do. If you do not recognise the program: lock the vault and check the computer before opening the vault again.",
            GuardKind.SilentElevation => "A program has administrator rights, and PrivacyBox did not see Windows ask for them. Some installers, updaters and scheduled tasks do this normally.\r\n" + unknown,
            GuardKind.AlreadyElevated => "This program had administrator rights before the vault was opened. Many tools that start with Windows do. If you do not recognise the program: lock the vault and check the computer before opening the vault again.",
            GuardKind.DataTouched => "A program that is not one of your private apps opened private files or a private app's memory. Antivirus, backup and search tools can do this normally.\r\n" + unknown,
            _ => unknown,
        };
    }

    private static string Signer(GuardEvent e) => e.Publisher.Length > 0 ? e.Publisher : e.Program.Length > 0 ? "not signed" : "not known";

    private static DateTime Local(DateTime time) => time.Kind == DateTimeKind.Utc ? time.ToLocalTime() : time;

    private static ListView NewList() => new() { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None };

    private static Label Hint(string text) => new() { Text = text, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, ForeColor = Color.DimGray, Font = new Font("Segoe UI", 11), Visible = false };

    private static TabPage Page(string title) => new(title) { BackColor = Color.White };

    private static FlowLayoutPanel Bar() => new() { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(8, 4, 8, 6) };

    private static Button Command(string text, Action run)
    {
        var button = new Button { Text = text, AutoSize = true, MinimumSize = new Size(70, 32), Margin = new Padding(2), FlatStyle = FlatStyle.System };
        button.Click += (_, _) => run();
        return button;
    }

    /// <summary>The last column takes what is left, so that long texts are not cut while there is room.</summary>
    private static void Stretch(ListView list)
    {
        var rest = list.Width - SystemInformation.GetVerticalScrollBarWidthForDpi(list.DeviceDpi) - list.Columns.Cast<ColumnHeader>().SkipLast(1).Sum(c => c.Width);
        list.Columns[^1].Width = Math.Max(list.LogicalToDeviceUnits(150), rest - 4);
    }

    private static void Fill(ListView list, IEnumerable<ListViewItem> items)
    {
        var selected = list.SelectedItems is [ListViewItem item] ? item.Name : null;
        list.BeginUpdate();
        list.Items.Clear();
        foreach (var next in items)
        {
            list.Items.Add(next);
            if (next.Name == selected) next.Selected = true;
        }
        list.EndUpdate();
    }

    private AlertEntry? Selected => _alerts.SelectedItems is [ListViewItem item] ? _entries.FirstOrDefault(a => a.Id == item.Name) : null;

    private void ShowSelected()
    {
        var text = "";
        if (Selected is { } alert)
        {
            var e = alert.Event;
            string[] lines =
            [
                What(e.Kind), "", Advice(e.Kind), "",
                "Program: " + (e.Program.Length > 0 ? e.Program : "not known"),
                "Publisher: " + Signer(e),
                $"Time: {Local(e.Time):G}" + (e.Pid > 0 ? $"    Process ID: {e.Pid}" : ""),
                "What PrivacyBox did: " + alert.Action,
                e.Detail.Length > 0 ? "Noticed: " + e.Detail : "",
            ];
            text = string.Join("\r\n", lines).TrimEnd();
        }
        if (_details.Text != text) _details.Text = text;
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        _trust.Enabled = !_waiting && Selected is { Event.Program.Length: > 0 };
        _untrust.Enabled = !_waiting && _trusted.SelectedItems.Count == 1;
    }

    /// <summary>Null when the window was closed while waiting.</summary>
    private async Task<Reply?> Ask(Request request)
    {
        _waiting = true;
        UpdateButtons();
        var reply = await _send(request);
        if (IsDisposed) return null;
        _waiting = false;
        Reload();
        return reply;
    }

    private async void Trust()
    {
        if (Selected?.Event.Program is not { Length: > 0 } program) return;
        await Change(new Request("trust", program), $"PrivacyBox now trusts {Path.GetFileName(program)}.");
    }

    private async void Untrust()
    {
        if (_trusted.SelectedItems is not [ListViewItem item]) return;
        await Change(new Request("untrust", item.Name), "");
    }

    private async Task Change(Request request, string done)
    {
        _note.Text = "";
        var reply = await Ask(request);
        if (reply?.Status == "OK") _note.Text = done;
        else if (reply?.Status == "ERROR") MessageBox.Show(this, reply.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        // Column widths are not scaled with the rest of the window.
        foreach (var list in new[] { _alerts, _trusted })
        {
            foreach (ColumnHeader column in list.Columns) column.Width = LogicalToDeviceUnits(column.Width);
            Stretch(list);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _paths.Dispose();
        base.Dispose(disposing);
    }
}
// by_claude
