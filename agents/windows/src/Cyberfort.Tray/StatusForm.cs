using System.Globalization;
using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>The main window: protection state, trial/licence, last scans, updates and recent threats.</summary>
internal sealed class StatusForm : Form
{
    private readonly TrayContext _tray;
    private readonly PictureBox _shield = new() { Size = new Size(64, 64), SizeMode = PictureBoxSizeMode.Zoom };
    private readonly Label _title = new() { AutoSize = true, Font = new Font("Segoe UI", 16f, FontStyle.Bold) };
    private readonly Label _subtitle = new() { AutoSize = true, Font = new Font("Segoe UI", 9.5f), ForeColor = Color.FromArgb(75, 85, 99), MaximumSize = new Size(430, 0) };
    private readonly TableLayoutPanel _facts = new() { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 6, 0, 6) };
    private readonly Button _quick = Btn("Quick scan"), _full = Btn("Full scan"), _licence = Btn("Enter licence key"), _buy = Btn("Buy a licence");
    private readonly ListView _threats = new()
    {
        View = View.Details, FullRowSelect = true, HeaderStyle = ColumnHeaderStyle.Nonclickable, Height = 150,
        Dock = DockStyle.Top, Font = new Font("Segoe UI", 9f),
    };
    private TrayState _lastState = (TrayState)(-1);

    public StatusForm(TrayContext tray)
    {
        _tray = tray;
        Text = "CYBERFORT";
        Font = new Font("Segoe UI", 9.5f);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(560, 520);
        BackColor = Color.White;
        using (var s = typeof(StatusForm).Assembly.GetManifestResourceStream("shield.ico"))
            if (s is not null) Icon = new Icon(s);

        var header = new TableLayoutPanel { ColumnCount = 2, Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(20, 20, 20, 10) };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 80));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var text = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Padding = new Padding(0, 6, 0, 0) };
        text.Controls.AddRange([_title, _subtitle]);
        header.Controls.Add(_shield, 0, 0);
        header.Controls.Add(text, 1, 0);

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(16, 4, 16, 8) };
        buttons.Controls.AddRange([_quick, _full, _licence, _buy]);
        _quick.Click += async (_, _) => await _tray.ScanAsync(false);
        _full.Click += async (_, _) => await _tray.ScanAsync(true);
        _licence.Click += (_, _) => _tray.ShowLicence();

        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var factsWrap = new Panel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(24, 0, 24, 0) };
        factsWrap.Controls.Add(_facts);

        _threats.Columns.Add("When", 110);
        _threats.Columns.Add("Threat", 190);
        _threats.Columns.Add("File", 150);
        _threats.Columns.Add("Action", 70);
        var threatsWrap = new Panel { Dock = DockStyle.Top, Height = 180, Padding = new Padding(24, 0, 24, 0) };
        var threatsLabel = new Label { Text = "Recent threats", Dock = DockStyle.Top, Height = 24, Font = new Font("Segoe UI", 10f, FontStyle.Bold) };
        threatsWrap.Controls.Add(_threats);
        threatsWrap.Controls.Add(threatsLabel);

        Controls.Add(threatsWrap);
        Controls.Add(factsWrap);
        Controls.Add(buttons);
        Controls.Add(header);
    }

    private static Button Btn(string text) => new()
    {
        Text = text, AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(4), FlatStyle = FlatStyle.System,
    };

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // Closing the window keeps the tray icon (and protection, which runs in the service) going.
        if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); }
        base.OnFormClosing(e);
    }

    private static string When(DateTimeOffset? d)
    {
        if (d is null) return "Never";
        var local = d.Value.ToLocalTime();
        var ago = DateTimeOffset.Now - local;
        return ago.TotalMinutes < 1 ? "Just now"
            : ago.TotalHours < 1 ? $"{(int)ago.TotalMinutes} min ago"
            : ago.TotalDays < 1 ? $"Today, {local:HH:mm}"
            : local.ToString("d MMM yyyy, HH:mm", CultureInfo.CurrentCulture);
    }

    public void Render(JsonObject s, TrayState state, string headline)
    {
        if (state != _lastState)
        {
            _shield.Image?.Dispose();
            _shield.Image = Icons.Shield(128, state);
            _lastState = state;
        }
        _title.Text = headline;
        _title.ForeColor = state == TrayState.Protected ? Color.FromArgb(17, 24, 39) : Icons.ColorOf(state);
        var offline = !s.Bool("ok");
        _subtitle.Text = offline
            ? "The protection service isn't responding. Restart your computer, or reinstall CYBERFORT if this continues."
            : s.Str("state") switch
            {
                "expired" => "Real-time protection, scans and updates are paused. Enter a licence key to turn them back on.",
                "trial" => "All protection features are on during your free trial.",
                _ => "Real-time protection is on and updates are installed automatically.",
            };

        _facts.SuspendLayout();
        _facts.Controls.Clear();
        void Fact(string k, string v)
        {
            _facts.Controls.Add(new Label { Text = k, AutoSize = true, ForeColor = Color.FromArgb(107, 114, 128), Margin = new Padding(0, 4, 0, 4) });
            _facts.Controls.Add(new Label { Text = v, AutoSize = true, Margin = new Padding(0, 4, 0, 4) });
        }
        if (!offline)
        {
            Fact("Real-time protection", s.Bool("realtime") ? "On" : "Off");
            Fact("Scan", s.Bool("scan_running") ? "Scanning now…" : $"Quick: {When(s.Date("last_quick_scan"))}   Full: {When(s.Date("last_full_scan"))}");
            var content = s["content"] as JsonObject;
            var updated = content?.Select(kv => kv.Value?.GetValue<long>() ?? 0).DefaultIfEmpty(0).Max() ?? 0;
            Fact("Protection updates", updated > 0 ? UpdateText(updated) : (s.Bool("registered") ? "Waiting for the first update" : "Connecting…"));
            Fact("Threats found", $"{s.Long("detection_count") ?? 0}  ({s.Long("quarantined") ?? 0} in quarantine)");
            var lic = s.Str("state") switch
            {
                "licensed" => $"Active, key …{s.Str("licence_hint")}" + (s.Date("licence_expires_at") is { } e ? $", until {e.ToLocalTime():d MMM yyyy}" : ""),
                "trial" => $"Free trial until {s.Date("trial_ends_at")?.ToLocalTime():d MMM yyyy}",
                "expired" => "No active licence",
                _ => "Managed by your organisation",
            };
            Fact("Licence", lic);
            Fact("Version", s.Str("agent_version") ?? "");
        }
        _facts.ResumeLayout();

        var canScan = !offline && s.Bool("protected") && !s.Bool("scan_running");
        _quick.Enabled = _full.Enabled = canScan;
        _licence.Enabled = !offline;
        _licence.Visible = s.Str("state") != "managed";
        _buy.Visible = !string.IsNullOrEmpty(s.Str("buy_url")) && s.Str("state") is "trial" or "expired";
        if (_buy.Tag is null) { _buy.Click += (_, _) => TrayContext.OpenUrl(s.Str("buy_url")); _buy.Tag = true; }

        _threats.BeginUpdate();
        _threats.Items.Clear();
        if (s["recent_detections"] is JsonArray arr)
            foreach (var n in arr.OfType<JsonObject>())
                _threats.Items.Add(new ListViewItem([When(n.Date("detected_at")), n.Str("threat_name") ?? "", Path.GetFileName(n.Str("path") ?? ""), n.Str("action") ?? ""])
                { ToolTipText = n.Str("path") });
        if (_threats.Items.Count == 0) _threats.Items.Add(new ListViewItem(["", "No threats found", "", ""]) { ForeColor = Color.Gray });
        _threats.EndUpdate();
    }

    /// <summary>Content versions are UTC timestamps (yyyyMMddHHmm) from the daily build.</summary>
    private static string UpdateText(long version) =>
        DateTime.TryParseExact(version.ToString(CultureInfo.InvariantCulture), "yyyyMMddHHmm", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t)
            ? $"Up to date ({When(new DateTimeOffset(t, TimeSpan.Zero))})"
            : $"Version {version}";
}
