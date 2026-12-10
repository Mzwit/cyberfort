using System.Diagnostics;
using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Notification-area icon, its menu, notifications, and the status window.</summary>
internal sealed class TrayContext : ApplicationContext
{
    private readonly NotifyIcon _icon;
    private string? _lastIncident;
    private string? _lastWifi;
    private bool? _lastFirewallOn;
    private HashSet<string>? _lastPrivacy;
    private readonly ToolStripMenuItem _header = new() { Enabled = false };
    private readonly ToolStripMenuItem _quick, _full, _licence, _buy;
    private readonly System.Windows.Forms.Timer _timer = new();
    private readonly EventWaitHandle _openEvent;
    private readonly RegisteredWaitHandle _openWait;
    private readonly SynchronizationContext _ui;
    private MainForm? _form;
    private JsonObject _status = new() { ["ok"] = false, ["offline"] = true };
    public JsonObject Status => _status;
    private TrayState _state = TrayState.Offline;
    private long? _lastDetections;
    private DateOnly _lastReminder;
    private bool _busy;

    public TrayContext(bool showWindow)
    {
        _ui = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        _quick = new ToolStripMenuItem("Quick scan", null, async (_, _) => await ScanAsync(false));
        _full = new ToolStripMenuItem("Full scan", null, async (_, _) => await ScanAsync(true));
        _licence = new ToolStripMenuItem("Enter licence key…", null, (_, _) => ShowLicence());
        _buy = new ToolStripMenuItem("Buy a licence", null, (_, _) => OpenUrl(_status.Str("buy_url")));
        var menu = new ContextMenuStrip();
        menu.Items.AddRange([
            _header, new ToolStripSeparator(),
            new ToolStripMenuItem("Open CYBERFORT", null, (_, _) => ShowWindow()) { Font = new Font(SystemFonts.MenuFont!, FontStyle.Bold) },
            _quick, _full, new ToolStripMenuItem("Check for updates", null, async (_, _) => await AgentClient.UpdateNowAsync()),
            new ToolStripSeparator(), _licence, _buy,
            new ToolStripSeparator(), new ToolStripMenuItem("Hide icon until next sign-in", null, (_, _) => ExitThread()),
        ]);
        _icon = new NotifyIcon { Icon = Icons.TrayIcon(_state), Text = "CYBERFORT", Visible = true, ContextMenuStrip = menu };
        _icon.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowWindow(); };
        _icon.BalloonTipClicked += (_, _) => ShowWindow();

        _openEvent = new EventWaitHandle(false, EventResetMode.AutoReset, AgentClient.OpenEventName);
        _openWait = ThreadPool.RegisterWaitForSingleObject(_openEvent, (_, _) => _ui.Post(_ => ShowWindow(), null), null, -1, false);

        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Interval = 2000;
        _timer.Start();
        if (showWindow) ShowWindow();
    }

    /// <summary>Game, movie and work profile: a full-screen game, video or presentation is in front.</summary>
    private string? _profile;
    private DateTime _profileSentAt;

    private async Task UpdateProfileAsync()
    {
        var reason = UserState.Busy();
        if (reason == _profile && (reason is null || DateTime.UtcNow - _profileSentAt < TimeSpan.FromMinutes(1))) return;
        _profile = reason;
        _profileSentAt = DateTime.UtcNow;
        await AgentClient.SendAsync(new { cmd = "profile_busy", busy = reason is not null, reason });
    }

    private bool Quiet => _profile is not null && (_status["settings"]?["quiet_when_busy"]?.GetValue<bool>() ?? true);

    public async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            _status = await AgentClient.StatusAsync();
            await UpdateProfileAsync();
            Apply();
        }
        finally
        {
            _busy = false;
            _timer.Interval = _form is { Visible: true } ? 1500 : 5000;
        }
    }

    private void Apply()
    {
        var s = _status;
        var offline = !s.Bool("ok");
        var state = s.Str("state");
        var days = s.Long("days_left");
        _state = offline ? TrayState.Offline
            : !s.Bool("protected") ? TrayState.Unprotected
            : state == "trial" && days is <= 3 ? TrayState.Attention
            : TrayState.Protected;
        var old = _icon.Icon;
        _icon.Icon = Icons.TrayIcon(_state);
        old?.Dispose();
        var headline = Headline(s);
        _icon.Text = ("CYBERFORT: " + headline)[..Math.Min(63, ("CYBERFORT: " + headline).Length)];
        _header.Text = headline;
        var canScan = !offline && s.Bool("protected") && !s.Bool("scan_running");
        _quick.Enabled = _full.Enabled = canScan;
        _licence.Enabled = !offline;
        _buy.Visible = !string.IsNullOrEmpty(s.Str("buy_url")) && state != "licensed" && state != "managed";
        if (_form is { Visible: true }) _form.Render(s, _state);
        if (Prefs.Notifications) Notify(s, days);
    }

    public static string Headline(JsonObject s)
    {
        if (!s.Bool("ok")) return s.Str("message") ?? "Service not running";
        var days = s.Long("days_left");
        return s.Str("state") switch
        {
            "expired" => "Trial ended: protection is off",
            "trial" => days == 1 ? "Free trial: 1 day left" : $"Free trial: {days} days left",
            "licensed" => days is <= 14 ? $"Protected (licence ends in {days} days)" : "You're protected",
            _ => "You're protected",
        };
    }

    private void Notify(JsonObject s, long? days)
    {
        var count = s.Long("detection_count");
        if (count is not null && _lastDetections is not null && count > _lastDetections
            && s["recent_detections"] is JsonArray { Count: > 0 } arr && arr[0] is JsonObject d)
        {
            var quarantined = d.Str("action") == "quarantined";
            _icon.ShowBalloonTip(8000, quarantined ? "Threat quarantined" : "Threat found",
                $"{d.Str("threat_name")}\n{Path.GetFileName(d.Str("path"))}", ToolTipIcon.Warning);
        }
        if (count is not null) _lastDetections = count;

        var incident = (s["ransomware"] as JsonObject)?["incident"] as JsonObject;
        var incidentId = incident?.Str("id");
        if (incidentId is not null && _lastIncident is not null && incidentId != _lastIncident)
            _icon.ShowBalloonTip(15000, "Possible ransomware attack",
                $"{incident!.Long("files")} files were changed in a way that looks like ransomware. Open CYBERFORT to restore them.", ToolTipIcon.Error);
        _lastIncident = incidentId ?? "";

        var net = s["network"] as JsonObject;
        var wifi = (net?["wifi"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
        var wifiKey = wifi is null ? "" : $"{wifi.Str("ssid")}|{wifi.Str("rating")}";
        if (wifi is not null && _lastWifi is not null && wifiKey != _lastWifi && wifi.Str("rating") == "unsafe" && !Quiet)
            _icon.ShowBalloonTip(10000, $"Unsafe Wi-Fi: {wifi.Str("ssid")}", wifi.Str("advice") ?? "", ToolTipIcon.Warning);
        if (net is not null) _lastWifi = wifiKey;
        var fwOn = net?["firewall_on"]?.GetValue<bool>();
        if (fwOn == false && _lastFirewallOn == true && !Quiet)
            _icon.ShowBalloonTip(10000, "Windows Firewall was turned off", "Open CYBERFORT > Firewall & Wi-Fi to turn it back on.", ToolTipIcon.Warning);
        if (fwOn is not null) _lastFirewallOn = fwOn;

        if ((s["privacy"] as JsonObject)?["in_use"] is JsonArray using_)
        {
            var now = using_.OfType<JsonObject>().ToList();
            var keys = now.Select(a => $"{a.Str("capability")}|{a.Str("app")}").ToHashSet();
            if (_lastPrivacy is not null && PrivacyPrefs.Notify && !Quiet)
                foreach (var a in now.Where(a => !_lastPrivacy.Contains($"{a.Str("capability")}|{a.Str("app")}")))
                    _icon.ShowBalloonTip(6000, $"{a.Str("name")} is using your {PrivacyPage.Device(a).ToLowerInvariant()}",
                        "If you didn't start this, open CYBERFORT > Webcam & mic.", ToolTipIcon.Info);
            _lastPrivacy = keys;
        }

        var today = DateOnly.FromDateTime(DateTime.Now);
        if (_lastReminder == today || !s.Bool("ok") || Quiet) return;
        if (s.Str("state") == "expired")
        {
            _lastReminder = today;
            _icon.ShowBalloonTip(10000, "Your CYBERFORT trial has ended",
                "Real-time protection and updates are paused. Enter a licence key to turn them back on.", ToolTipIcon.Warning);
        }
        else if (s.Str("state") == "trial" && days is <= 3)
        {
            _lastReminder = today;
            _icon.ShowBalloonTip(8000, "Your free trial ends soon",
                days <= 1 ? "Your trial ends within a day. Buy a licence to stay protected." : $"{days} days left. Buy a licence to stay protected.",
                ToolTipIcon.Info);
        }
    }

    public void ShowWindow()
    {
        if (_form is null || _form.IsDisposed)
        {
            _form = new MainForm(this);
            _form.FormClosed += (_, _) => _form = null;
        }
        _form.Render(_status, _state);
        _form.Show();
        if (_form.WindowState == FormWindowState.Minimized) _form.WindowState = FormWindowState.Normal;
        _form.Activate();
        _timer.Interval = 500;
    }

    /// <summary>Saves a PNG of every page (screenshots for docs and CI), using live data from the service.</summary>
    public async Task CaptureAsync(string dir)
    {
        Directory.CreateDirectory(dir);
        await RefreshAsync();
        ShowWindow();
        var form = _form!;
        var i = 0;
        foreach (var (name, page) in form.AllPages)
        {
            form.Show(page);
            try { await page.OnShownAsync(); } catch (Exception e) when (e is IOException or InvalidOperationException) { }
            await RefreshAsync();
            for (var k = 0; k < 10; k++) { Application.DoEvents(); await Task.Delay(100); }
            using var bmp = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bmp, new Rectangle(Point.Empty, form.Size));
            var file = Path.Combine(dir, $"{++i:00}-{new string(name.Where(char.IsLetter).ToArray()).ToLowerInvariant()}.png");
            bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png);
        }
        // Regression check for the handle leak: re-render every page many times and report handle growth.
        var before = GuiHandles();
        for (var round = 0; round < 200; round++)
            foreach (var (_, page) in form.AllPages) page.Render(_status);
        Application.DoEvents();
        var after = GuiHandles();
        File.WriteAllText(Path.Combine(dir, "handles.txt"), $"{before} {after}");
        _icon.Visible = false;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetGuiResources(IntPtr process, uint flags);

    /// <summary>USER objects (window handles) held by this process.</summary>
    private static uint GuiHandles() => GetGuiResources(Process.GetCurrentProcess().Handle, 1);

    public async Task ScanAsync(bool full)
    {
        var r = await AgentClient.ScanAsync(full);
        if (_form is { Visible: true })
        {
            if (!r.Bool("ok"))
                MessageBox.Show(_form, r.Str("message") ?? "Couldn't start the scan.", "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        else
            _icon.ShowBalloonTip(4000, r.Bool("ok") ? "Scan started" : "Couldn't start the scan",
                r.Str("message") ?? "", r.Bool("ok") ? ToolTipIcon.Info : ToolTipIcon.Warning);
        await RefreshAsync();
    }

    public void ShowLicence()
    {
        using var dlg = new LicenceForm(_status.Str("buy_url"));
        if (dlg.ShowDialog(_form) == DialogResult.OK) _ = RefreshAsync();
    }

    public static void OpenUrl(string? url)
    {
        if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) return;
        Process.Start(new ProcessStartInfo(u.ToString()) { UseShellExecute = true });
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _openWait.Unregister(null);
            _openEvent.Dispose();
            _timer.Dispose();
            _icon.Visible = false;
            _icon.Dispose();
            _form?.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>Whether Windows reports a full-screen app in front (SHQueryUserNotificationState).</summary>
internal static partial class UserState
{
    public static string? Busy()
    {
        if (SHQueryUserNotificationState(out var state) != 0) return null;
        return state switch
        {
            2 => "full-screen app",   // QUNS_BUSY
            3 => "game",              // QUNS_RUNNING_D3D_FULL_SCREEN
            4 => "presentation",      // QUNS_PRESENTATION_MODE
            _ => null,
        };
    }

    [System.Runtime.InteropServices.LibraryImport("shell32.dll")]
    private static partial int SHQueryUserNotificationState(out int state);
}
