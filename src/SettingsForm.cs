// by_claude
namespace PrivacyBox;

/// <summary>The settings as they are now. What was changed is only asked for; the service confirms and saves it.</summary>
internal sealed class SettingsForm : Form
{
    private sealed record Choice(string Value, string Label) { public override string ToString() => Label; }

    private readonly ComboBox _autoPause = Box(), _windowsLocks = Box(), _uacShows = Box();
    private readonly string[] _before;

    public SettingsForm(int autoPause, string whenWindowsLocks, string whenUacShows)
    {
        Text = "Settings";
        Font = new Font("Segoe UI", 9);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Ui.Page;
        Icon = Ui.AppIcon;
        ClientSize = new Size(500, 252);

        int[] minutes = [1, 5, 10, 15, 30, 60, 0];
        if (!minutes.Contains(autoPause)) minutes = [autoPause, .. minutes];
        Fill(_autoPause, autoPause.ToString(), [.. minutes.Select(m => new Choice(m.ToString(), m == 0 ? "Never" : m == 1 ? "After 1 minute" : $"After {m} minutes"))]);
        Fill(_windowsLocks, whenWindowsLocks, [new(Options.Lock, "Lock everything"), new(Options.Pause, "Pause"), new(Options.Nothing, "Do nothing")]);
        Fill(_uacShows, whenUacShows, [new(Options.Pause, "Pause"), new(Options.Lock, "Lock everything"), new(Options.Warn, "Only warn")]);
        _before = Values;

        var rows = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(16, 14, 16, 0) };
        rows.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        rows.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        void Row(string label, ComboBox box)
        {
            box.AccessibleName = label;
            rows.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 0, 8, 0) });
            rows.Controls.Add(box);
        }
        var title = new Label { Text = "Automatic protection", AutoSize = true, Font = new Font("Segoe UI Semibold", 10), ForeColor = Ui.Accent, Margin = new Padding(0, 0, 0, 8) };
        rows.Controls.Add(title);
        rows.SetColumnSpan(title, 2);
        Row("Pause when private apps are not used:", _autoPause);
        Row("When Windows is locked:", _windowsLocks);
        Row("When Windows asks for administrator rights:", _uacShows);
        var note = new Label { Text = "Pause hides and freezes the apps. Lock closes them and the encrypted vault.\nYou confirm each change on the PrivacyBox secure screen.", AutoSize = true, ForeColor = Ui.Muted, Margin = new Padding(0, 10, 0, 0) };
        rows.Controls.Add(note);
        rows.SetColumnSpan(note, 2);

        var ok = Ui.Button("OK");
        ok.DialogResult = DialogResult.OK;
        var cancel = Ui.Button("Cancel");
        cancel.DialogResult = DialogResult.Cancel;
        Controls.AddRange([rows, Ui.Footer(ok, cancel)]);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private string[] Values => [.. new[] { _autoPause, _windowsLocks, _uacShows }.Select(b => (b.SelectedItem as Choice)?.Value ?? "")];

    public Request[] Changes => [.. new[] { "auto-pause", "when-windows-locks", "when-uac-shows" }.Zip(Values, _before).Where(c => c.Second != c.Third).Select(c => new Request(c.First, c.Second))];

    private static ComboBox Box() => new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 180, Margin = new Padding(0, 4, 0, 4) };

    private static void Fill(ComboBox box, string now, Choice[] choices)
    {
        box.Items.AddRange(choices);
        box.SelectedItem = choices.FirstOrDefault(c => c.Value == now);
    }
}
// by_claude
