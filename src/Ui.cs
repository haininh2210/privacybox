// by_claude
using System.Drawing.Text;

namespace PrivacyBox;

/// <summary>The look all windows share: colours, icons, lists, button bars and message windows.</summary>
internal static class Ui
{
    // With a Windows contrast theme everything is in the user's own colours, or texts could vanish.
    public static readonly Color Page = SystemColors.Window, Accent = Pick(Color.FromArgb(31, 78, 121), SystemColors.WindowText), Muted = Pick(Color.FromArgb(96, 96, 96), SystemColors.WindowText),
        Line = Pick(Color.FromArgb(217, 217, 217), SystemColors.WindowText), Bar = Pick(Color.FromArgb(243, 243, 243), SystemColors.Window), Good = Pick(Color.FromArgb(16, 124, 16), SystemColors.WindowText),
        Bad = Pick(Color.FromArgb(178, 34, 34), SystemColors.WindowText), Notice = Pick(Color.FromArgb(255, 244, 206), SystemColors.Window);

    public static readonly Icon AppIcon = LoadIcon();
    public static readonly ToolStripRenderer Renderer = new ToolStripProfessionalRenderer(new Flat()) { RoundedEdges = false };

    public const string Lock = "\uE72E", Unlock = "\uE785", Pause = "\uE769", Open = "\uE8A7", Add = "\uE710", Remove = "\uE738", Files = "\uE8B7", Alerts = "\uE7BA", Settings = "\uE713",
        Up = "\uE74A", Refresh = "\uE72C", TakeOut = "\uE898", Delete = "\uE74D", Documents = "\uE8A5", Downloads = "\uE896", Pass = "\uE73E", Fail = "\uE711", Unknown = "\uE946", Apps = "\uE71D";

    private static Color Pick(Color usual, Color contrast) => SystemInformation.HighContrast ? contrast : usual;

    private static Icon LoadIcon()
    {
        using var stored = typeof(Ui).Assembly.GetManifestResourceStream("PrivacyBox.ico");
        return stored is null ? SystemIcons.Shield : new Icon(stored);
    }

    public static string Version => typeof(Ui).Assembly.GetName().Version?.ToString(2) ?? "";

    /// <summary>A picture from the icon font that comes with Windows 10 and 11.</summary>
    public static Bitmap Glyph(string code, int size, Color color)
    {
        var picture = new Bitmap(size, size);
        using var g = Graphics.FromImage(picture);
        g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
        using var font = new Font("Segoe MDL2 Assets", size, GraphicsUnit.Pixel);
        using var brush = new SolidBrush(color);
        using var format = new StringFormat(StringFormat.GenericTypographic) { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoClip | StringFormatFlags.NoWrap };
        g.DrawString(code, font, brush, new RectangleF(0, 0, size, size), format);
        return picture;
    }

    public static ListView List() => new() { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None };

    /// <summary>Column widths are not scaled with the rest of a window. The last column takes what is left.</summary>
    public static void FitColumns(ListView list, bool scale)
    {
        if (scale) foreach (ColumnHeader column in list.Columns) column.Width = list.LogicalToDeviceUnits(column.Width);
        var rest = list.Width - SystemInformation.GetVerticalScrollBarWidthForDpi(list.DeviceDpi) - list.Columns.Cast<ColumnHeader>().SkipLast(1).Sum(c => c.Width);
        list.Columns[^1].Width = Math.Max(list.LogicalToDeviceUnits(120), rest - 4);
    }

    public static Button Button(string text, Action? run = null)
    {
        var button = new Button { Text = text, AutoSize = true, MinimumSize = new Size(88, 28), Margin = new Padding(8, 0, 0, 0), FlatStyle = FlatStyle.System };
        if (run is not null) button.Click += (_, _) => run();
        return button;
    }

    /// <summary>The grey bar at the bottom of a dialog. The buttons stand at the right, in the order given.</summary>
    public static FlowLayoutPanel Footer(params Button[] buttons)
    {
        var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = false, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(12, 11, 12, 11), BackColor = Bar };
        bar.Paint += (_, e) => { using var pen = new Pen(Line); e.Graphics.DrawLine(pen, 0, 0, bar.Width, 0); };
        bar.Resize += (_, _) => bar.Invalidate();
        for (var i = buttons.Length - 1; i >= 0; i--)
        {
            buttons[i].TabIndex = i;
            bar.Controls.Add(buttons[i]);
        }
        return bar;
    }

    public static ToolStrip Toolbar(int iconSize) => new()
    {
        Dock = DockStyle.Top, GripStyle = ToolStripGripStyle.Hidden, Renderer = Renderer, BackColor = Bar, Padding = new Padding(6, 4, 6, 4), ImageScalingSize = new Size(iconSize, iconSize), CanOverflow = true, TabStop = true,
    };

    public static T Item<T>(string text, string glyph, int size, Action? run = null, bool below = true) where T : ToolStripItem, new()
    {
        var item = new T
        {
            Text = text, Image = Glyph(glyph, size, Accent), ImageScaling = ToolStripItemImageScaling.None, DisplayStyle = ToolStripItemDisplayStyle.ImageAndText,
            TextImageRelation = below ? TextImageRelation.ImageAboveText : TextImageRelation.ImageBeforeText, Padding = below ? new Padding(6, 3, 6, 2) : new Padding(3, 2, 3, 2), Margin = new Padding(1, 0, 1, 0),
        };
        if (run is not null) item.Click += (_, _) => run();
        return item;
    }

    /// <summary>Asks with a button that says what will happen. Enter answers no, unless yes is the safe answer.</summary>
    public static bool Ask(IWin32Window? owner, string question, string details, string action, TaskDialogIcon? icon = null, string cancel = "Cancel", bool enterIsYes = false)
    {
        var yes = new TaskDialogButton(action);
        var no = new TaskDialogButton(cancel);
        return Show(owner, new TaskDialogPage { Heading = question, Text = details, Icon = icon ?? TaskDialogIcon.None, Buttons = { yes, no }, DefaultButton = enterIsYes ? yes : no }) == yes;
    }

    public static void Tell(IWin32Window? owner, string text, bool warning = false) =>
        Show(owner, new TaskDialogPage { Text = text, Icon = warning ? TaskDialogIcon.Warning : TaskDialogIcon.Information, Buttons = { TaskDialogButton.OK } });

    public static void About(IWin32Window owner)
    {
        using var large = new Icon(AppIcon, 32, 32);
        Show(owner, new TaskDialogPage
        {
            Heading = $"PrivacyBox {Version}", Icon = new TaskDialogIcon(large), Buttons = { TaskDialogButton.OK },
            Text = "Keeps personal apps and files out of reach of the other programs on this computer.\n\nUses Sandboxie-Plus and BitLocker.\n\nCopyright © 2026 PrivacyBox",
        });
    }

    private static TaskDialogButton Show(IWin32Window? owner, TaskDialogPage page)
    {
        page.Caption = "PrivacyBox";
        page.AllowCancel = true; // Esc and the close button work in every message
        if (owner is null) return TaskDialog.ShowDialog(page);
        // A window in the tray or minimised has no useful place on the screen.
        var beside = owner is Form { Visible: true, WindowState: not FormWindowState.Minimized };
        return TaskDialog.ShowDialog(owner, page, beside ? TaskDialogStartupLocation.CenterOwner : TaskDialogStartupLocation.CenterScreen);
    }

    private sealed class Flat : ProfessionalColorTable
    {
        private static readonly Color Over = Pick(Color.FromArgb(229, 241, 251), SystemColors.Window), Down = Pick(Color.FromArgb(204, 228, 247), SystemColors.Window), Edge = Pick(Color.FromArgb(153, 209, 255), SystemColors.Highlight);
        public Flat() => UseSystemColors = false;
        public override Color ToolStripGradientBegin => Bar;
        public override Color ToolStripGradientMiddle => Bar;
        public override Color ToolStripGradientEnd => Bar;
        public override Color ToolStripBorder => Line;
        public override Color MenuStripGradientBegin => Page;
        public override Color MenuStripGradientEnd => Page;
        public override Color StatusStripGradientBegin => Bar;
        public override Color StatusStripGradientEnd => Bar;
        public override Color ToolStripDropDownBackground => Page;
        public override Color ImageMarginGradientBegin => Page;
        public override Color ImageMarginGradientMiddle => Page;
        public override Color ImageMarginGradientEnd => Page;
        public override Color MenuBorder => Line;
        public override Color MenuItemBorder => Edge;
        public override Color MenuItemSelected => Over;
        public override Color MenuItemSelectedGradientBegin => Over;
        public override Color MenuItemSelectedGradientEnd => Over;
        public override Color MenuItemPressedGradientBegin => Down;
        public override Color MenuItemPressedGradientMiddle => Down;
        public override Color MenuItemPressedGradientEnd => Down;
        public override Color ButtonSelectedBorder => Edge;
        public override Color ButtonSelectedGradientBegin => Over;
        public override Color ButtonSelectedGradientMiddle => Over;
        public override Color ButtonSelectedGradientEnd => Over;
        public override Color ButtonPressedBorder => Edge;
        public override Color ButtonPressedGradientBegin => Down;
        public override Color ButtonPressedGradientMiddle => Down;
        public override Color ButtonPressedGradientEnd => Down;
        public override Color SeparatorDark => Line;
        public override Color SeparatorLight => Bar;
    }
}
// by_claude
