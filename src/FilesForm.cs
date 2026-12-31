// by_claude
using System.ComponentModel;
using System.Diagnostics;

namespace PrivacyBox;

/// <summary>
/// Shows the private files. It runs inside the sandbox with the private account, so what it opens stays in there.
/// Pictures and texts are shown here, because the private account often has no program for them.
/// </summary>
internal sealed class FilesForm : Form
{
    private readonly string _profile, _documents, _downloads, _takeOutFolder;
    private readonly ListView _list = Ui.List();
    private readonly ImageList _icons = new() { ImageSize = new Size(20, 20), ColorDepth = ColorDepth.Depth32Bit };
    private readonly Label _where = new() { Dock = DockStyle.Top, Height = 28, Padding = new Padding(10, 0, 0, 0), TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ui.Muted, UseMnemonic = false };
    private readonly ToolStripStatusLabel _count = new();
    private readonly ToolStripButton _open, _takeOut, _delete, _up;
    private string _folder;

    public FilesForm(string profile)
    {
        _profile = profile;
        _documents = Path.Combine(_profile, "Documents");
        _downloads = Path.Combine(_profile, "Downloads");
        _takeOutFolder = Path.Combine(_documents, PrivateFiles.TakeOutName);
        _folder = _documents;
        Text = "Private files";
        Font = new Font("Segoe UI", 9);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(820, 480);
        MinimumSize = new Size(700, 300);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Ui.Page;
        Icon = Ui.AppIcon;
        _icons.Images.Add("folder", SystemIcons.GetStockIcon(StockIconId.Folder));
        _icons.Images.Add("file", SystemIcons.GetStockIcon(StockIconId.DocumentNoAssociation));
        _list.MultiSelect = true;
        _list.SmallImageList = _icons;
        _list.Columns.Add("Name", 460);
        _list.Columns.Add("Size", 110, HorizontalAlignment.Right);
        _list.Columns.Add("Date modified", 170);
        _list.ItemActivate += (_, _) => OpenSelected();
        _list.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Delete && _delete!.Enabled) DeleteSelected();
            else if (e.KeyCode == Keys.Back && _up!.Enabled) _up.PerformClick();
        };
        _list.SelectedIndexChanged += (_, _) => UpdateButtons();

        var icon = LogicalToDeviceUnits(16);
        ToolStripButton Command(string text, string glyph, Action run) => Ui.Item<ToolStripButton>(text, glyph, icon, run, below: false);
        _up = Command("Up", Ui.Up, () => Go(Path.GetDirectoryName(_folder)!));
        _open = Command("Open", Ui.Open, OpenSelected);
        _takeOut = Command("Move to Take out", Ui.TakeOut, () => OnSelected(MoveToTakeOut));
        _delete = Command("Delete", Ui.Delete, DeleteSelected);
        var bar = Ui.Toolbar(icon);
        bar.Items.AddRange([Command("Documents", Ui.Documents, () => Go(_documents)), Command("Downloads", Ui.Downloads, () => Go(_downloads)), new ToolStripSeparator(), _up, Command("Refresh", Ui.Refresh, () => Go(_folder)),
            new ToolStripSeparator(), _open, _takeOut, _delete]);
        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 0, 0) };
        body.Controls.Add(_list);
        var bottom = new StatusStrip { Renderer = Ui.Renderer, BackColor = Ui.Bar };
        bottom.Items.Add(_count);
        Controls.AddRange([body, _where, bar, bottom]);
        Load += (_, _) => Ui.FitColumns(_list, scale: true);
        _list.SizeChanged += (_, _) => { if (_list.IsHandleCreated) _list.BeginInvoke(() => Ui.FitColumns(_list, scale: false)); };
        Shown += (_, _) => Go(_documents);
        Activated += (_, _) => Go(_folder);
    }

    private void Go(string folder)
    {
        var selected = _list.SelectedItems.Cast<ListViewItem>().Select(i => i.Name).ToHashSet();
        try
        {
            Directory.CreateDirectory(folder);
            var items = new DirectoryInfo(folder).EnumerateFileSystemInfos().Where(i => !i.Attributes.HasFlag(FileAttributes.Hidden))
                .OrderBy(i => i is FileInfo).ThenBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase)
                .Select(i => new ListViewItem([i.Name, i is FileInfo f ? InWords(f.Length) : "", i.LastWriteTime.ToString("g")], i is FileInfo ? "file" : "folder") { Name = i.FullName, Selected = folder == _folder && selected.Contains(i.FullName) })
                .ToArray();
            _folder = folder;
            _list.BeginUpdate();
            _list.Items.Clear();
            _list.Items.AddRange(items);
            _list.EndUpdate();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Tell(e.Message); }
        _where.Text = Path.GetRelativePath(_profile, _folder) + (_folder == _takeOutFolder ? ": use \"Take files out\" in the PrivacyBox window to move these files out of the vault" : "");
        _count.Text = _list.Items.Count == 1 ? "1 item" : $"{_list.Items.Count} items";
        UpdateButtons();
    }

    private static string InWords(long bytes) => bytes < 1024 ? $"{bytes} B" : bytes < 1 << 20 ? $"{bytes / 1024.0:0.#} KB" : bytes < 1 << 30 ? $"{bytes / 1048576.0:0.#} MB" : $"{bytes / 1073741824.0:0.##} GB";

    private void UpdateButtons()
    {
        var any = _list.SelectedItems.Count > 0;
        _open.Enabled = _list.SelectedItems.Count == 1;
        _delete.Enabled = any;
        _takeOut.Enabled = any && !_folder.StartsWith(_takeOutFolder, StringComparison.OrdinalIgnoreCase) && _list.SelectedItems.Cast<ListViewItem>().All(i => i.Name != _takeOutFolder);
        _up.Enabled = _folder != _documents && _folder != _downloads;
    }

    private void Tell(string text) => Ui.Tell(this, text, warning: true);

    private void OnSelected(Action<string> act)
    {
        try { foreach (var path in _list.SelectedItems.Cast<ListViewItem>().Select(i => i.Name).ToArray()) act(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Tell(e.Message); }
        Go(_folder);
    }

    private void MoveToTakeOut(string path)
    {
        Directory.CreateDirectory(_takeOutFolder);
        var target = Path.Combine(_takeOutFolder, Path.GetFileName(path));
        for (var i = 2; Path.Exists(target); i++) target = Path.Combine(_takeOutFolder, $"{Path.GetFileNameWithoutExtension(path)} ({i}){Path.GetExtension(path)}");
        if (Directory.Exists(path)) Directory.Move(path, target);
        else File.Move(path, target);
    }

    private void DeleteSelected()
    {
        if (!Ui.Ask(this, _list.SelectedItems.Count == 1 ? "Delete this item?" : $"Delete {_list.SelectedItems.Count} items?", "There is no Recycle Bin here, so this cannot be undone.", "Delete", TaskDialogIcon.Warning)) return;
        OnSelected(path =>
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
            else File.Delete(path);
        });
    }

    private void OpenSelected()
    {
        if (_list.SelectedItems is not [ListViewItem item]) return;
        var path = item.Name;
        try
        {
            if (Directory.Exists(path)) Go(path);
            else if (Path.GetExtension(path).ToLowerInvariant() is ".jpg" or ".jpeg" or ".png" or ".gif" or ".bmp" or ".ico" or ".tif" or ".tiff")
            {
                using var file = new MemoryStream(File.ReadAllBytes(path)); // not kept open, so it can still be moved
                using var picture = Image.FromStream(file);
                Preview(path, new PictureBox { Image = new Bitmap(picture), SizeMode = PictureBoxSizeMode.Zoom });
            }
            else if (Path.GetExtension(path).ToLowerInvariant() is ".txt" or ".log" or ".md" or ".csv" or ".json" or ".xml" or ".ini" && new FileInfo(path).Length < 5 << 20)
                Preview(path, new TextBox { Text = File.ReadAllText(path).ReplaceLineEndings(), Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = true, BackColor = Ui.Page });
            else
                using (Process.Start(new ProcessStartInfo(path) { UseShellExecute = true })) { }
        }
        catch (Win32Exception e) { Tell($"No program here can open this file ({e.Message}). Add one in PrivacyBox, or move the file to Take out."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or OutOfMemoryException) { Tell(e.Message); }
    }

    private void Preview(string path, Control content)
    {
        content.Dock = DockStyle.Fill;
        var window = new Form { Text = Path.GetFileName(path), ClientSize = new Size(900, 640), StartPosition = FormStartPosition.CenterParent, Icon = Icon, Font = Font, BackColor = Ui.Page };
        window.Controls.Add(content);
        window.FormClosed += (_, _) => { (content as PictureBox)?.Image?.Dispose(); window.Dispose(); };
        window.Show(this);
        if (content is TextBox text) text.Select(0, 0);
    }
}
// by_claude
