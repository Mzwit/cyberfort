using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>The CYBERFORT window: a sidebar with the app's pages and the selected page on the right.</summary>
internal sealed class MainForm : Form
{
    private readonly TrayContext _tray;
    private readonly Panel _host = new() { Dock = DockStyle.Fill, BackColor = Theme.Page, Padding = new Padding(28, 8, 18, 12) };
    private readonly Label _title = new() { Dock = DockStyle.Top, Height = 60, Font = Theme.H1, ForeColor = Theme.Text, Padding = new Padding(28, 20, 0, 0), BackColor = Theme.Page };
    private readonly Label _pill = new() { AutoSize = false, Height = 28, Dock = DockStyle.Top, TextAlign = ContentAlignment.MiddleCenter, Font = Theme.Bold };
    private readonly Label _version = new() { Dock = DockStyle.Top, Height = 24, ForeColor = Color.FromArgb(100, 116, 139), Font = Theme.Small, TextAlign = ContentAlignment.MiddleCenter };
    private readonly List<(NavButton Button, Page Page)> _pages = [];
    private Page? _current;
    private JsonObject _status = new();

    public IEnumerable<(string Name, Page Page)> AllPages => _pages.Select(p => (p.Page.Title, p.Page));

    public HomePage Home { get; }
    public ScanPage Scan { get; }

    public MainForm(TrayContext tray)
    {
        _tray = tray;
        Text = "CYBERFORT";
        Font = Theme.Body;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(1020, 680);
        MinimumSize = new Size(900, 600);
        BackColor = Theme.Page;
        AutoScaleMode = AutoScaleMode.Dpi;
        using (var s = typeof(MainForm).Assembly.GetManifestResourceStream("shield.ico"))
            if (s is not null) Icon = new Icon(s);

        var sidebar = new Panel { Dock = DockStyle.Left, Width = 230, BackColor = Theme.Sidebar };
        var brand = new Panel { Dock = DockStyle.Top, Height = 84, BackColor = Theme.Sidebar };
        var logo = new PictureBox { Image = Icons.Shield(64, TrayState.Protected), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(34, 34), Location = new Point(22, 26) };
        var name = new Label { Text = "CYBERFORT", ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 14f), AutoSize = true, Location = new Point(64, 22) };
        var tagline = new Label { Text = "Antivirus", ForeColor = Theme.SidebarText, Font = Theme.Small, AutoSize = true, Location = new Point(66, 48) };
        brand.Controls.AddRange([logo, name, tagline]);

        Home = new HomePage(_tray, this);
        Scan = new ScanPage(_tray);
        var nav = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Sidebar, Padding = new Padding(0, 8, 0, 0), AutoScroll = true };
        var footer = new Panel { Dock = DockStyle.Bottom, Height = 76, BackColor = Theme.Sidebar, Padding = new Padding(18, 10, 18, 8) };
        footer.Controls.Add(_version);
        footer.Controls.Add(_pill);

        Add(nav, Theme.G.Home, "Home", Home);
        Add(nav, Theme.G.Scan, "Scan", Scan);
        Add(nav, Theme.G.Lock, "Quarantine", new QuarantinePage());
        Add(nav, Theme.G.Bug, "Threat defence", new BehaviourPage());
        Add(nav, Theme.G.Folder, "Ransomware", new RansomwarePage());
        Add(nav, Theme.G.Key, "Safe banking", new SafeBankingPage());
        Add(nav, Theme.G.Globe, "Firewall & Wi-Fi", new NetworkPage());
        Add(nav, Theme.G.Camera, "Webcam & mic", new PrivacyPage());
        Add(nav, Theme.G.Sync, "Optimizer", new OptimizerPage());
        Add(nav, Theme.G.Warning, "Vulnerabilities", new VulnerabilitiesPage());
        Add(nav, Theme.G.History, "History", new HistoryPage());
        Add(nav, Theme.G.Settings, "Settings", new SettingsPage());
        Add(nav, Theme.G.Key, "Licence", new LicencePage(_tray));
        Add(nav, Theme.G.Help, "Help & about", new HelpPage());
        // Docked top-to-bottom in reverse so the first page sits at the top.
        foreach (var (b, _) in Enumerable.Reverse(_pages)) nav.Controls.Add(b);

        sidebar.Controls.Add(nav);
        sidebar.Controls.Add(footer);
        sidebar.Controls.Add(brand);

        var right = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Page };
        right.Controls.Add(_host);
        right.Controls.Add(_title);
        Controls.Add(right);
        Controls.Add(sidebar);
        Show(Home);
    }

    private void Add(Panel nav, string glyph, string text, Page page)
    {
        var b = new NavButton(glyph, text);
        b.Click += (_, _) => Show(page);
        _pages.Add((b, page));
    }

    public void Show(Page page)
    {
        if (_current == page) return;
        _host.SuspendLayout();
        _host.Controls.Clear();
        _host.Controls.Add(page);
        _host.ResumeLayout();
        _current = page;
        _title.Text = page.Title;
        foreach (var (b, p) in _pages) b.Active = p == page;
        page.Render(_status);
        _ = page.OnShownAsync();
    }

    public void ShowPage<T>() where T : Page
    {
        var p = _pages.Select(x => x.Page).OfType<T>().FirstOrDefault();
        if (p is not null) Show(p);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // Closing the window keeps the tray icon (and protection, which runs in the service) going.
        if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); }
        base.OnFormClosing(e);
    }

    public void Render(JsonObject s, TrayState state)
    {
        _status = s;
        var (text, fg, bg) = !s.Bool("ok") ? ("Service not running", Theme.Red, Theme.RedSoft)
            : s.Str("state") switch
            {
                "expired" => ("Not protected", Theme.Red, Theme.RedSoft),
                "trial" => ($"Free trial · {s.Long("days_left")} days left", state == TrayState.Attention ? Theme.Amber : Theme.Accent, Color.FromArgb(219, 234, 254)),
                _ => ("Protected", Theme.Green, Theme.GreenSoft),
            };
        _pill.Text = text;
        _pill.ForeColor = fg;
        _pill.BackColor = bg;
        _version.Text = s.Str("agent_version") is { } v ? $"Version {v}" : "";
        foreach (var (b, p) in _pages)
            if (p is QuarantinePage) b.Badge = (int)(s.Long("quarantined") ?? 0);
        _current?.Render(s);
    }
}
