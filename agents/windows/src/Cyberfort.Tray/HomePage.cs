using System.Globalization;
using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Overview: protection state, quick actions, trial banner and four status tiles.</summary>
internal sealed class HomePage : Page
{
    private readonly TrayContext _tray;
    private readonly Card _hero = new();
    private readonly PictureBox _shield = new() { Size = new Size(88, 88), SizeMode = PictureBoxSizeMode.Zoom, Margin = new Padding(0, 0, 18, 0) };
    private readonly Label _headline = Lbl("", Theme.H1);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 520);
    private readonly FlatButton _quick = new("Quick scan", primary: true), _full = new("Full scan");
    private readonly ProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, Height = 6, Width = 420, Visible = false, Margin = new Padding(0, 10, 0, 0) };
    private readonly Card _banner = new();
    private readonly Label _bannerTitle = Lbl("", Theme.H2), _bannerText = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly FlatButton _buy = new("Buy a licence", primary: true), _enter = new("Enter licence key");
    private readonly Card _connection = new();
    private readonly Label _connectionText = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly TableLayoutPanel _tiles = new() { ColumnCount = 2, RowCount = 2, AutoSize = true, Margin = new Padding(0), Padding = new Padding(0), BackColor = Theme.Page };
    private readonly Tile _rt = new(Theme.G.Shield, "Real-time protection"), _scan = new(Theme.G.Scan, "Last scan"),
        _updates = new(Theme.G.Sync, "Protection updates"), _threats = new(Theme.G.Bug, "Threats found");
    private TrayState _lastState = (TrayState)(-1);

    public override string Title => "Home";

    public HomePage(TrayContext tray, MainForm form)
    {
        _tray = tray;
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();

        var heroRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var heroText = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0, 6, 0, 0) };
        heroText.Controls.AddRange([_headline, _sub, Row(_quick, _full), _progress]);
        heroRow.Controls.AddRange([_shield, heroText]);
        _hero.Body.Controls.Add(heroRow);
        _quick.Click += async (_, _) => { await _tray.ScanAsync(false); form.Show(form.Scan); };
        _full.Click += async (_, _) => { await _tray.ScanAsync(true); form.Show(form.Scan); };

        _banner.Body.Controls.AddRange([_bannerTitle, _bannerText, Row(_buy, _enter)]);
        _buy.Click += (_, _) => TrayContext.OpenUrl(_tray.Status.Str("buy_url"));
        _enter.Click += (_, _) => _tray.ShowLicence();

        var retry = new FlatButton("Try again now");
        retry.Click += async (_, _) => { await AgentClient.UpdateNowAsync(); };
        _connection.Body.Controls.AddRange([_connectionText, Row(retry)]);
        _connection.Fill = Theme.AmberSoft;
        _connection.Stroke = Color.FromArgb(253, 230, 138);

        _tiles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        _tiles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        _tiles.Controls.Add(_rt, 0, 0);
        _tiles.Controls.Add(_scan, 1, 0);
        _tiles.Controls.Add(_updates, 0, 1);
        _tiles.Controls.Add(_threats, 1, 1);
        _rt.Click += (_, _) => form.ShowPage<SettingsPage>();
        _scan.Click += (_, _) => form.Show(form.Scan);
        _updates.Click += (_, _) => form.ShowPage<HelpPage>();
        _threats.Click += (_, _) => form.ShowPage<HistoryPage>();

        stack.Controls.AddRange([_hero, _banner, _connection, _tiles]);
        Controls.Add(stack);
        FitWidth(stack);
    }

    protected override void OnFit(int width)
    {
        _sub.MaximumSize = new Size(Math.Max(300, width - 180), 0);
        _bannerText.MaximumSize = _connectionText.MaximumSize = new Size(width - 48, 0);
        foreach (var t in new[] { _rt, _scan, _updates, _threats }) t.SetWidth((width - 14) / 2);
        _tiles.Width = width;
    }

    public override void Render(JsonObject s)
    {
        var offline = !s.Bool("ok");
        var state = s.Str("state");
        var tstate = offline ? TrayState.Offline : !s.Bool("protected") ? TrayState.Unprotected
            : state == "trial" && s.Long("days_left") is <= 3 ? TrayState.Attention : TrayState.Protected;
        if (tstate != _lastState)
        {
            _shield.Image?.Dispose();
            _shield.Image = Icons.Shield(176, tstate);
            _lastState = tstate;
        }
        _headline.Text = offline ? "Protection service isn't running"
            : state == "expired" ? "You're not protected"
            : !s.Bool("realtime") && s.Bool("realtime_policy") ? "Real-time protection is off"
            : "You're protected";
        _headline.ForeColor = offline || state == "expired" ? Theme.Red : !s.Bool("realtime") ? Theme.Amber : Theme.Text;
        var running = s.Bool("scan_running");
        var progress = s["scan_progress"] as JsonObject;
        _sub.Text = offline ? "Restart your computer. If this keeps happening, reinstall CYBERFORT from the website."
            : state == "expired" ? "Your free trial has ended. Real-time protection, scans and updates are paused until you enter a licence key."
            : running ? $"{Theme.ScanName(progress?.Str("type"))} in progress… {Short(progress?.Str("location"))}"
            : !s.Bool("realtime") && s.Bool("realtime_policy") ? "Turn it back on in Settings so new files are checked as they arrive."
            : "Real-time protection is on, and detection rules update automatically every day.";
        _quick.Enabled = _full.Enabled = !offline && s.Bool("protected") && !running;
        _progress.Visible = running;

        _banner.Visible = !offline && state is "trial" or "expired";
        if (_banner.Visible)
        {
            var days = s.Long("days_left") ?? 0;
            var expired = state == "expired";
            _banner.Fill = expired ? Theme.RedSoft : days <= 3 ? Theme.AmberSoft : Color.FromArgb(239, 246, 255);
            _banner.Stroke = expired ? Color.FromArgb(254, 202, 202) : days <= 3 ? Color.FromArgb(253, 230, 138) : Color.FromArgb(191, 219, 254);
            _bannerTitle.Text = expired ? "Your free trial has ended" : days == 1 ? "1 day left in your free trial" : $"{days} days left in your free trial";
            var ends = s.Date("trial_ends_at")?.ToLocalTime().ToString("d MMMM yyyy", CultureInfo.CurrentCulture);
            _bannerText.Text = expired
                ? "Buy a licence to turn protection back on. Your settings and quarantine are kept."
                : $"Everything is unlocked until {ends}. Buy a licence before then to stay protected without a break.";
            _buy.Visible = !string.IsNullOrEmpty(s.Str("buy_url"));
        }

        var err = s.Str("last_sync_error");
        _connection.Visible = !offline && err is not null;
        _connectionText.Text = err is null ? "" : $"{err} Protection keeps running with the rules you already have.";

        _rt.Set(s.Bool("realtime") ? "On" : "Off",
            s.Bool("realtime") ? "New and changed files are checked automatically." : state == "expired" ? "Paused: trial ended." : "Turned off in Settings.",
            s.Bool("realtime") ? Theme.Green : Theme.Red);

        if (running)
            _scan.Set("Scanning…", Short(progress?.Str("location")), Theme.Accent);
        else
        {
            var last = s["last_scan_result"] as JsonObject;
            var lastAt = new[] { s.Date("last_quick_scan"), s.Date("last_full_scan") }.Max();
            var threats = last?.Long("threats") ?? 0;
            _scan.Set(Theme.When(lastAt),
                last is null ? "No scan yet. Run a quick scan to check your PC." :
                $"{Theme.ScanName(last.Str("type"))}: {Theme.Number(last.Long("objects") ?? 0)} files checked, " +
                (threats == 0 ? "no threats." : $"{threats} threat{(threats == 1 ? "" : "s")} found."),
                threats > 0 ? Theme.Amber : Theme.Text);
        }

        var content = s["content"] as JsonObject;
        var updated = content?.Select(kv => kv.Value?.GetValue<long>() ?? 0).DefaultIfEmpty(0).Max() ?? 0;
        _updates.Set(updated > 0 ? "Up to date" : s.Bool("registered") ? "Downloading…" : "Connecting…",
            updated > 0 ? $"Rules from {Theme.When(ContentTime(updated))}. Checked {Theme.When(s.Date("last_update_check_at"))}."
                        : "The first rules download starts automatically.",
            updated > 0 ? Theme.Green : Theme.Muted);

        var count = s.Long("detection_count") ?? 0;
        var quarantined = s.Long("quarantined") ?? 0;
        _threats.Set(Theme.Number(count), count == 0 ? "Nothing found so far." : $"{quarantined} in quarantine. See History for details.",
            count == 0 ? Theme.Text : Theme.Amber);
    }

    private static string Short(string? path) =>
        string.IsNullOrEmpty(path) ? "" : path.Length <= 60 ? path : "…" + path[^58..];

    /// <summary>Content versions are UTC timestamps (yyyyMMddHHmm) from the daily build.</summary>
    public static DateTimeOffset? ContentTime(long version) =>
        DateTime.TryParseExact(version.ToString(CultureInfo.InvariantCulture), "yyyyMMddHHmm", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t)
            ? new DateTimeOffset(t, TimeSpan.Zero) : null;

    /// <summary>A clickable status tile: icon, caption, big value and a detail line.</summary>
    private sealed class Tile : Card
    {
        private readonly Label _value = new() { AutoSize = true, Font = Theme.Big, Margin = new Padding(0, 4, 0, 2) };
        private readonly Label _detail = new() { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0) };

        public Tile(string glyph, string caption)
        {
            Margin = new Padding(0, 0, 14, 14);
            Cursor = Cursors.Hand;
            var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
            head.Controls.Add(new Label { Text = glyph, Font = Theme.Glyph(13f), ForeColor = Theme.Accent, AutoSize = true, Margin = new Padding(0, 3, 8, 0) });
            head.Controls.Add(new Label { Text = caption, Font = Theme.Bold, ForeColor = Theme.Muted, AutoSize = true, Margin = new Padding(0, 2, 0, 0) });
            Body.Controls.AddRange([head, _value, _detail]);
            foreach (var c in new Control[] { Body, head, _value, _detail }) c.Click += (_, e) => OnClick(e);
            foreach (Control c in head.Controls) c.Click += (_, e) => OnClick(e);
        }

        public void SetWidth(int value)
        {
            MinimumSize = MaximumSize = new Size(value, 0);
            _detail.MaximumSize = new Size(value - 40, 0);
            Body.MaximumSize = new Size(value - 40, 0);
        }

        public void Set(string value, string detail, Color colour)
        {
            _value.Text = value;
            _value.ForeColor = colour;
            _detail.Text = detail;
        }
    }
}
