using Microsoft.Win32;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Forms;

namespace FlashClip;

internal static class Program
{
    [STAThread]
    public static void Main()
    {
        using var singleInstance = new Mutex(true, "Local\\FlashClip.Receiver", out var first);
        if (!first) return;
        ApplicationConfiguration.Initialize();
        try
        {
            using var tray = new Tray();
            Application.Run(tray);
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, "FlashClip could not start", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}

internal sealed class Tray : ApplicationContext
{
    private readonly Control dispatcher = new();
    private readonly State state;
    private readonly Receiver receiver;
    private readonly ClipboardBridge clipboard;
    private readonly NotifyIcon icon;
    private readonly ContextMenuStrip menu = new();
    private readonly ToolStripMenuItem status = new() { Enabled = false };
    private readonly ToolStripMenuItem phone = new() { Enabled = false };
    private readonly ToolStripMenuItem latency = new() { Enabled = false };
    private readonly ToolStripMenuItem enabled = new("Enable clipboard transfers");
    private readonly ToolStripMenuItem startup = new("Start with Windows");
    private readonly ToolStripMenuItem pair = new("Pair phone…");
    private readonly ToolStripMenuItem revoke = new("Revoke paired phone…");
    private readonly System.Windows.Forms.Timer sweep = new() { Interval = 60_000 };
    private TransferReport? last;
    private bool exiting;
    private Form? pairingDialog;
    private const string RunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public Tray()
    {
        _ = dispatcher.Handle;
        state = new State(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FlashClip"));
        clipboard = new ClipboardBridge(dispatcher);
        try { receiver = new Receiver(state, clipboard.Publish); }
        catch { state.Dispose(); dispatcher.Dispose(); throw; }
        enabled.Click += (_, _) => Act(() => state.Configure(!state.Current.Enabled, state.Current.LimitMiB));
        startup.Click += (_, _) => Act(ToggleStartup);
        pair.Click += (_, _) => Act(ShowPairing);
        revoke.Click += (_, _) => Act(Revoke);
        var limit = new ToolStripMenuItem("Batch size limit…", null, (_, _) => Act(ShowLimit));
        var exit = new ToolStripMenuItem("Exit", null, async (_, _) => await Shutdown());
        menu.Items.AddRange([status, phone, latency, new ToolStripSeparator(), pair, revoke, enabled, limit, startup,
            new ToolStripSeparator(), exit]);
        icon = new NotifyIcon { Icon = SystemIcons.Application, Text = "FlashClip", ContextMenuStrip = menu, Visible = true };
        icon.DoubleClick += (_, _) => { if (state.Current.Peer is null) Act(ShowPairing); };
        state.Changed += () => Dispatch(() =>
        {
            if (state.Current.Peer is not null) pairingDialog?.Close();
            RefreshStatus();
        });
        receiver.ConnectionChanged += () => Dispatch(RefreshStatus);
        receiver.Transferred += report => Dispatch(() => { last = report; RefreshStatus(); });
        sweep.Tick += (_, _) => clipboard.Sweep(state.Staging);
        sweep.Start();
        RefreshStatus();
    }

    private void Dispatch(Action action)
    {
        if (exiting || dispatcher.IsDisposed) return;
        try { dispatcher.BeginInvoke(action); }
        catch (InvalidOperationException) when (exiting || dispatcher.IsDisposed) { }
    }

    private void RefreshStatus()
    {
        var config = state.Current;
        status.Text = receiver.Connected ? "Connected" : "Waiting for phone";
        if (!config.Enabled) status.Text += " · transfers paused";
        icon.Text = "FlashClip · " + status.Text;
        phone.Text = config.Peer is null ? "No paired phone" : "Phone: " + config.Peer.Name;
        latency.Text = last switch
        {
            { ShareMs: int ms } => $"Last share → clipboard confirmation: {ms} ms",
            { ReceiverMs: var ms } => $"Last receiver time: {ms:F0} ms",
            _ => "No transfers yet"
        };
        enabled.Checked = config.Enabled;
        pair.Enabled = config.Peer is null;
        revoke.Enabled = config.Peer is not null;
        using var run = Registry.CurrentUser.OpenSubKey(RunPath);
        startup.Checked = run?.GetValue("FlashClip") is string;
    }

    private void ToggleStartup()
    {
        using var run = Registry.CurrentUser.CreateSubKey(RunPath);
        if (startup.Checked) run.DeleteValue("FlashClip", false);
        else run.SetValue("FlashClip", "\"" + Application.ExecutablePath + "\"");
        RefreshStatus();
    }

    private void Revoke()
    {
        if (MessageBox.Show("Revoke access for the paired phone?", "FlashClip", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) != DialogResult.Yes) return;
        state.Revoke();
        receiver.Disconnect();
        last = null;
        RefreshStatus();
    }

    private void ShowPairing()
    {
        if (pairingDialog is not null || state.Current.Peer is not null) return;
        using var window = Dialog("Pair a phone", 411, 157);
        pairingDialog = window;
        var instruction = new Label
        {
            Text = "Open FlashClip on your phone on the same Wi-Fi.\nEnter this one-time code within five minutes.",
            AutoSize = true, Location = new Point(15, 15)
        };
        var box = new TextBox
        {
            Text = state.Invite(), ReadOnly = true, Font = new Font(FontFamily.GenericMonospace, 13),
            Location = new Point(15, 65), Width = 378
        };
        var close = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(315, 111) };
        window.CancelButton = close;
        window.Controls.AddRange([instruction, box, close]);
        using var expiry = new System.Windows.Forms.Timer { Interval = 5 * 60 * 1000 };
        expiry.Tick += (_, _) => window.Close();
        expiry.Start();
        try { window.ShowDialog(); }
        finally { pairingDialog = null; state.CancelInvite(); }
    }

    private void ShowLimit()
    {
        using var window = Dialog("Batch size limit", 300, 111);
        var label = new Label { Text = "Maximum total MiB per share", AutoSize = true, Location = new Point(13, 17) };
        var input = new NumericUpDown
        {
            Minimum = 1, Maximum = 2048, Value = state.Current.LimitMiB, Width = 76, Location = new Point(206, 14)
        };
        var save = new Button { Text = "Save", DialogResult = DialogResult.OK, Location = new Point(207, 62) };
        window.AcceptButton = save;
        window.Controls.AddRange([label, input, save]);
        if (window.ShowDialog() == DialogResult.OK) state.Configure(state.Current.Enabled, (int)input.Value);
    }

    private static Form Dialog(string title, int width, int height) => new()
    {
        Text = "FlashClip · " + title, ClientSize = new Size(width, height), FormBorderStyle = FormBorderStyle.FixedDialog,
        StartPosition = FormStartPosition.CenterScreen, MaximizeBox = false, MinimizeBox = false, TopMost = true,
        AutoScaleMode = AutoScaleMode.Dpi
    };

    private static void Act(Action action)
    {
        try { action(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException)
        { MessageBox.Show(error.Message, "FlashClip", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private async Task Shutdown()
    {
        if (exiting) return;
        exiting = true;
        icon.Visible = false;
        sweep.Stop();
        try { await receiver.DisposeAsync(); }
        finally { ExitThread(); }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            icon.Dispose();
            menu.Dispose();
            sweep.Dispose();
            dispatcher.Dispose();
            state.Dispose();
        }
        base.Dispose(disposing);
    }
}

