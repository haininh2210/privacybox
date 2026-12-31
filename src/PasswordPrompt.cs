// by_claude
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PrivacyBox;

/// <summary>Asks for the password, asks for a new one, asks for both, only shows text, or asks for a click.</summary>
internal enum PromptKind { Password, New, Change, Show, Confirm }

/// <summary>What the password window shows. Sent as Base64 on one line.</summary>
internal sealed record PromptText(string Title, string[] Details, string Button, PromptKind Kind = PromptKind.Password)
{
    [JsonIgnore] public TimeSpan CloseAfter => TimeSpan.FromSeconds(Kind == PromptKind.Show ? 900 : Kind == PromptKind.Password ? 90 : Kind == PromptKind.Confirm ? 60 : 240);
    public string Encode() => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(this));
    public static PromptText Decode(string text) => JsonSerializer.Deserialize<PromptText>(Convert.FromBase64String(text))!;
}

/// <summary>
/// Password window on a separate desktop, like the UAC one. Only SYSTEM may open that desktop, so
/// ordinary programs cannot see it, type into it, cover it or listen to its keys.
/// </summary>
internal static class PasswordPrompt
{
    public const int Entered = 0, Cancelled = 1;
    private const int DesktopAll = 0x1FF, SwitchRight = 0x100;

    public static int Run(string pipeHandle, string questionHandle)
    {
        PromptText text;
        using (var question = new StreamReader(new AnonymousPipeClientStream(PipeDirection.In, questionHandle))) text = PromptText.Decode(question.ReadLine()!);
        using var pipe = new AnonymousPipeClientStream(PipeDirection.Out, pipeHandle);
        var desktop = CreatePrivateDesktop("PrivacyBox-" + Guid.NewGuid().ToString("N"));

        string? password = null;
        Exception? failure = null;
        // A thread can only move to another desktop before it owns a window, hence a new thread.
        var thread = new Thread(() =>
        {
            try
            {
                Native.Check(Native.SetThreadDesktop(desktop));
                ApplicationConfiguration.Initialize();
                password = Ask(text, desktop);
            }
            catch (Exception e) { failure = e; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        try
        {
            thread.Start();
            thread.Join();
        }
        finally
        {
            ShowUserDesktop();
            Native.CloseDesktop(desktop);
        }
        if (failure is not null) return 2;
        if (string.IsNullOrEmpty(password)) return Cancelled;
        pipe.Write(Encoding.Unicode.GetBytes(password));
        return Entered;
    }

    /// <summary>The access list is explicit: without one a desktop takes the window station's, which lets the signed-in user in.</summary>
    internal static IntPtr CreatePrivateDesktop(string name)
    {
        var descriptor = new RawSecurityDescriptor("D:P(A;;GA;;;SY)");
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var security = new Native.SecurityAttributes { Size = Marshal.SizeOf<Native.SecurityAttributes>(), Descriptor = pinned.AddrOfPinnedObject() };
            var desktop = Native.CreateDesktop(name, IntPtr.Zero, IntPtr.Zero, 0, DesktopAll, ref security);
            Native.Check(desktop != IntPtr.Zero);
            return desktop;
        }
        finally
        {
            pinned.Free();
        }
    }

    /// <summary>Keeps trying for a while: nothing can be switched while Windows shows its own secure screen.</summary>
    public static bool ShowUserDesktop()
    {
        for (var i = 0; i < 600; i++)
        {
            var user = Native.OpenDesktop("default", 0, false, SwitchRight);
            if (user != IntPtr.Zero)
            {
                var ok = Native.SwitchDesktop(user);
                Native.CloseDesktop(user);
                if (ok) return true;
            }
            Thread.Sleep(300);
        }
        return false;
    }

    /// <summary>Returns what was typed; for a password change, the old and the new one with a zero between them.</summary>
    private static string? Ask(PromptText text, IntPtr desktop)
    {
        using var form = new Form
        {
            Text = "PrivacyBox", FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
            StartPosition = FormStartPosition.CenterScreen, AutoScaleMode = AutoScaleMode.Dpi, Font = new Font("Segoe UI", 9),
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, BackColor = Ui.Page, Icon = Ui.AppIcon,
        };
        var rows = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Margin = Padding.Empty };
        Label Line(string line, Font? font = null, Color? color = null) => new() { Text = line, ForeColor = color ?? SystemColors.WindowText, AutoSize = true, MaximumSize = new Size(460, 0), Margin = new Padding(0, 0, 0, 8), UseMnemonic = false, UseCompatibleTextRendering = true, Font = font };
        TextBox Field() => new() { UseSystemPasswordChar = true, Width = 460, MaxLength = 127, Margin = new Padding(0, 0, 0, 10) };
        rows.Controls.Add(Line(text.Title, new Font("Segoe UI", 12), Ui.Accent));
        foreach (var detail in text.Details) rows.Controls.Add(Line(detail, text.Kind == PromptKind.Show && detail == text.Details[1] ? new Font("Consolas", 10.5f, FontStyle.Bold) : null));
        var box = Field();
        TextBox next = Field(), again = Field();
        var choosesNew = text.Kind is PromptKind.New or PromptKind.Change;
        if (text.Kind is PromptKind.Password or PromptKind.Change) rows.Controls.AddRange([Line(choosesNew ? "Current password:" : "PrivacyBox password:"), box]);
        if (choosesNew) rows.Controls.AddRange([Line("New password (at least 8 characters):"), next, Line("Type the new password again:"), again]);
        var problem = Line("");
        problem.ForeColor = Ui.Bad;
        rows.Controls.Add(problem);
        var ok = Ui.Button(text.Button);
        var cancel = Ui.Button("Cancel");
        cancel.DialogResult = DialogResult.Cancel;
        var buttons = text.Kind == PromptKind.Show ? Ui.Footer(ok) : Ui.Footer(ok, cancel);
        buttons.Dock = DockStyle.Fill;
        buttons.Margin = Padding.Empty;
        using var large = new Icon(Ui.AppIcon, form.LogicalToDeviceUnits(32), form.LogicalToDeviceUnits(32));
        var body = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Padding = new Padding(16, 16, 20, 8), Margin = Padding.Empty };
        body.Controls.Add(new PictureBox { Image = large.ToBitmap(), SizeMode = PictureBoxSizeMode.AutoSize, Margin = new Padding(0, 0, 14, 0) });
        body.Controls.Add(rows);
        var window = new TableLayoutPanel { AutoSize = true, ColumnCount = 1, Margin = Padding.Empty };
        window.Controls.Add(body);
        window.Controls.Add(buttons);
        form.Controls.Add(window);
        ok.Click += (_, _) =>
        {
            problem.Text = !choosesNew ? "" : next.TextLength < 8 ? "The new password must have at least 8 characters." : next.Text != again.Text ? "The two new passwords do not match." : "";
            if (problem.Text.Length == 0) form.DialogResult = DialogResult.OK;
        };
        if (text.Kind is not (PromptKind.Show or PromptKind.Confirm)) form.AcceptButton = ok; // a stray Enter must not answer these
        form.CancelButton = cancel;
        // Any program may switch the screen back to the user's desktop, where a copy of this window could be waiting.
        using var guard = new System.Windows.Forms.Timer { Interval = 100 }; // started once this window is on screen
        guard.Tick += (_, _) =>
        {
            if (!Native.InputDesktopName().Equals("Default", StringComparison.OrdinalIgnoreCase)) return;
            foreach (var field in new[] { box, next, again }) field.Clear();
            problem.Text = "A program just switched the screen away. If you just typed your password into another window, change your password.";
            Native.SwitchDesktop(desktop);
        };
        form.HandleCreated += (_, _) => Native.SetWindowDisplayAffinity(form.Handle, Native.ExcludeFromCapture);
        // Not at once: a program could make this window appear just where the user is about to click.
        using var ready = new System.Windows.Forms.Timer { Interval = 1500 };
        ready.Tick += (_, _) => { ready.Stop(); ok.Enabled = true; };
        ok.Enabled = text.Kind != PromptKind.Confirm;
        form.Shown += (_, _) =>
        {
            if (!ok.Enabled) ready.Start();
            Native.Check(Native.SwitchDesktop(desktop));
            guard.Start();
            form.Activate();
            (text.Kind == PromptKind.New ? next : text.Kind == PromptKind.Confirm ? cancel : (Control)box).Focus();
        };
        using var timer = new System.Windows.Forms.Timer { Interval = (int)text.CloseAfter.TotalMilliseconds, Enabled = true };
        timer.Tick += (_, _) => form.DialogResult = DialogResult.Cancel;
        if (form.ShowDialog() != DialogResult.OK) return null;
        return text.Kind switch
        {
            PromptKind.Show or PromptKind.Confirm => "yes",
            PromptKind.New => next.Text,
            PromptKind.Change => box.TextLength == 0 ? null : box.Text + "\0" + next.Text,
            _ => box.Text,
        };
    }
}
// by_claude
