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
    private readonly ListView _list = new() { View = View.Details, FullRowSelect = true, HideSelection = false, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None };
    private readonly ImageList _icons = new() { ImageSize = new Size(20, 20), ColorDepth = ColorDepth.Depth32Bit };
    private readonly Label _where = new() { AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(4, 4, 0, 6), UseMnemonic = false };
    private readonly Button _open, _takeOut, _delete, _up;
    private string _folder;

    public FilesForm(string profile)
    {
        _profile = profile;
        _documents = Path.Combine(_profile, "Documents");
        _downloads = Path.Combine(_profile, "Downloads");
        _takeOutFolder = Path.Combine(_documents, PrivateFiles.TakeOutName);
        _folder = _documents;
        Text = "Private files";
        Font = new Font("Segoe UI", 10);
        ClientSize = new Size(820, 480);
        MinimumSize = new Size(700, 300);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.White;
        Icon = SystemIcons.Shield;
        _icons.Images.Add("folder", SystemIcons.GetStockIcon(StockIconId.Folder));
        _icons.Images.Add("file", SystemIcons.GetStockIcon(StockIconId.DocumentNoAssociation));
        _list.SmallImageList = _icons;
        _list.Columns.Add("Name", 460);
        _list.Columns.Add("Size", 110, HorizontalAlignment.Right);
        _list.Columns.Add("Changed", 170);
        _list.DoubleClick += (_, _) => OpenSelected();
        _list.SelectedIndexChanged += (_, _) => UpdateButtons();

        _up = Command("Up", () => Go(Path.GetDirectoryName(_folder)!));
        _open = Command("Open", OpenSelected);
        _takeOut = Command("Move to Take out", () => OnSelected(MoveToTakeOut));
        _delete = Command("Delete", DeleteSelected);
        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8, 8, 8, 0) };
        bar.Controls.AddRange([Command("Documents", () => Go(_documents)), Command("Downloads", () => Go(_downloads)), _up, _open, _takeOut, _delete, Command("Refresh", () => Go(_folder))]);
        bar.SetFlowBreak(bar.Controls[^1], true);
        bar.Controls.Add(_where);
        Controls.AddRange([_list, bar]);
        Shown += (_, _) => Go(_documents);
        Activated += (_, _) => Go(_folder);
    }

    private static Button Command(string text, Action run)
    {
        var button = new Button { Text = text, AutoSize = true, MinimumSize = new Size(70, 32), Margin = new Padding(2), FlatStyle = FlatStyle.System };
        button.Click += (_, _) => run();
        return button;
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

    private void Tell(string text) => MessageBox.Show(this, text, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);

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
        if (MessageBox.Show(this, $"Delete {_list.SelectedItems.Count} item(s) for good? There is no Recycle Bin here.", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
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
                Preview(path, new TextBox { Text = File.ReadAllText(path).ReplaceLineEndings(), Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = true, BackColor = Color.White });
            else
                using (Process.Start(new ProcessStartInfo(path) { UseShellExecute = true })) { }
        }
        catch (Win32Exception e) { Tell($"No program here can open this file ({e.Message}). Add one in PrivacyBox, or move the file to Take out."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or OutOfMemoryException) { Tell(e.Message); }
    }

    private void Preview(string path, Control content)
    {
        content.Dock = DockStyle.Fill;
        var window = new Form { Text = Path.GetFileName(path), ClientSize = new Size(900, 640), StartPosition = FormStartPosition.CenterParent, Icon = Icon, Font = Font, BackColor = Color.White };
        window.Controls.Add(content);
        window.FormClosed += (_, _) => { (content as PictureBox)?.Image?.Dispose(); window.Dispose(); };
        window.Show(this);
        if (content is TextBox text) text.Select(0, 0);
    }
}
// by_claude
