using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Optimizer;

namespace Cyberfort.Tray;

/// <summary>One-click optimizer (junk files, startup programs), game/movie/work profiles and rescue scans.</summary>
internal sealed class OptimizerPage : Page
{
    private readonly ListView _junk = Lists.Make(("What", 260), ("Files", 90), ("Size", 110));
    private readonly Label _junkText = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly FlatButton _scanJunk = new("Find junk files"), _clean = new("Clean up", primary: true);
    private readonly ListView _startup = Lists.Make(("Program", 220), ("Starts", 90), ("For", 90), ("Command", 300));
    private readonly FlatButton _toggle = new("Turn off at startup");
    private readonly CheckBox _quiet = Check("Game, movie and work profile");
    private readonly CheckBox _battery = Check("Battery profile");
    private readonly Label _profileText = Lbl("", Theme.Small, Theme.Muted, 600);
    private readonly FlatButton _bootScan = new("Scan at next restart"), _offline = new("Restart into offline rescue scan…");
    private readonly Label _rescueText = Lbl("", Theme.Small, Theme.Muted, 640);
    private readonly System.Windows.Forms.Timer _poll = new() { Interval = 1500 };
    private JsonObject? _settings;
    private bool _loading;

    public override string Title => "Optimizer";

    public OptimizerPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();

        var junk = new Card();
        junk.Body.Controls.Add(Lbl("One-click optimizer", Theme.H2));
        junk.Body.Controls.Add(Lbl("Frees space by deleting temporary files, error reports and browser caches older than a day. Programs recreate these when needed; " +
            "your documents, downloads and passwords are never touched. Cleaning needs administrator approval.", Theme.Body, Theme.Muted, 640));
        junk.Body.Controls.AddRange([_junk, _junkText, Row(_scanJunk, _clean)]);

        var startup = new Card();
        startup.Body.Controls.Add(Lbl("Startup programs", Theme.H2));
        startup.Body.Controls.Add(Lbl("Programs that start when you sign in slow down start-up. Turning one off here is the same as in Task Manager and can be undone.",
            Theme.Body, Theme.Muted, 640));
        startup.Body.Controls.AddRange([_startup, Row(_toggle)]);

        var profiles = new Card();
        profiles.Body.Controls.Add(Lbl("Profiles", Theme.H2));
        profiles.Body.Controls.Add(_quiet);
        profiles.Body.Controls.Add(Lbl("While a game, film or presentation runs full screen, CYBERFORT holds back pop-ups (except threats) and postpones scheduled scans. Protection stays on.",
            Theme.Body, Theme.Muted, 600));
        profiles.Body.Controls.Add(_battery);
        profiles.Body.Controls.Add(Lbl("On battery, scheduled scans wait until the PC is plugged in again.", Theme.Body, Theme.Muted, 600));
        profiles.Body.Controls.Add(_profileText);

        var rescue = new Card();
        rescue.Body.Controls.Add(Lbl("Rescue scans", Theme.H2));
        rescue.Body.Controls.Add(Lbl("For malware that hides while Windows runs. \"Scan at next restart\" runs a full CYBERFORT scan as soon as Windows starts, before your programs do. " +
            "The offline rescue scan restarts the PC into Microsoft Defender Offline (built into Windows), which scans before Windows loads; it takes about 15 minutes.",
            Theme.Body, Theme.Muted, 640));
        rescue.Body.Controls.AddRange([Row(_bootScan, _offline), _rescueText]);

        stack.Controls.AddRange([junk, startup, profiles, rescue]);
        Controls.Add(stack);
        FitWidth(stack);

        _scanJunk.Click += async (_, _) => { await AgentClient.SendAsync(new { cmd = "junk_scan" }); _poll.Start(); };
        _clean.Click += async (_, _) =>
        {
            var ids = new JsonArray([.. _junk.Items.Cast<ListViewItem>().Where(i => i.Checked).Select(i => (JsonNode?)JsonValue.Create((string)i.Tag!))]);
            if (ids.Count == 0) return;
            var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "junk_clean", ["ids"] = ids });
            if (!r.Bool("ok")) MessageBox.Show(FindForm(), r.Str("message"), "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            _poll.Start();
        };
        _poll.Tick += async (_, _) => await LoadJunkAsync();
        _startup.SelectedIndexChanged += (_, _) => UpdateToggle();
        _toggle.Click += async (_, _) => await ToggleStartupAsync();
        _quiet.CheckedChanged += async (_, _) => await SaveProfileAsync();
        _battery.CheckedChanged += async (_, _) => await SaveProfileAsync();
        _bootScan.Click += async (_, _) =>
        {
            var pending = _status?["boot_scan_pending"]?.GetValue<bool>() == true;
            var r = await AgentClient.SendAsync(new { cmd = "rescue_boot_scan", cancel = pending });
            _rescueText.Text = r.Str("message") ?? "";
        };
        _offline.Click += async (_, _) =>
        {
            if (MessageBox.Show(FindForm(), "Your PC will restart straight away and scan for about 15 minutes before Windows loads.\n\nSave your work and close your programs first. Restart now?",
                    "CYBERFORT rescue scan", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "rescue_offline" });
            _rescueText.Text = r.Str("message") ?? "";
        };
        _toggle.Enabled = false;
        _junk.CheckBoxes = true;
        Disposed += (_, _) => _poll.Dispose();
    }

    private JsonObject? _status;

    private static CheckBox Check(string text) => new()
    {
        Text = text, AutoSize = true, Font = Theme.Bold, ForeColor = Theme.Text, Margin = new Padding(0, 8, 0, 2), Cursor = Cursors.Hand,
    };

    protected override void OnFit(int width)
    {
        _junk.Width = _startup.Width = width - 40;
        _junk.Height = 170;
        _startup.Height = 200;
    }

    public override async Task OnShownAsync()
    {
        await LoadJunkAsync();
        await LoadStartupAsync();
    }

    public override void Render(JsonObject s)
    {
        _status = s;
        _settings = s["settings"] as JsonObject;
        _loading = true;
        if (_settings is not null)
        {
            _quiet.Checked = _settings["quiet_when_busy"]?.GetValue<bool>() ?? true;
            _battery.Checked = _settings["postpone_on_battery"]?.GetValue<bool>() ?? true;
        }
        _loading = false;
        _profileText.Text = s.Str("profile") is { } p ? $"Active now: {p} detected, pop-ups and scheduled scans are on hold." : "";
        _profileText.ForeColor = Theme.Accent;
        _bootScan.Text = s.Bool("boot_scan_pending") ? "Cancel scan at restart" : "Scan at next restart";
    }

    private async Task SaveProfileAsync()
    {
        if (_loading || _settings is null) return;
        await AgentClient.SendAsync(new JsonObject { ["cmd"] = "settings_set", ["quiet_when_busy"] = _quiet.Checked, ["postpone_on_battery"] = _battery.Checked });
    }

    private async Task LoadJunkAsync()
    {
        var r = await AgentClient.SendAsync(new { cmd = "junk_status" });
        var running = r.Bool("running");
        if (!running) _poll.Stop();
        _scanJunk.Enabled = _clean.Enabled = !running && r.Bool("ok");
        var res = r["result"] as JsonObject;
        var items = (res?["items"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        _junk.BeginUpdate();
        _junk.Items.Clear();
        foreach (var i in items)
            _junk.Items.Add(new ListViewItem([i.Str("name") ?? "", Theme.Number(i.Long("files") ?? 0), Theme.Size(i.Long("bytes") ?? 0)])
            {
                Tag = i.Str("id"), Checked = (i.Long("bytes") ?? 0) > 0,
            });
        _junk.EndUpdate();
        _junk.Visible = items.Count > 0;
        var total = items.Sum(i => i.Long("bytes") ?? 0);
        _junkText.Text = running ? "Working…"
            : res is null ? "Click Find junk files to see how much space you can free."
            : (res["cleaned"] is JsonObject c ? $"Cleaned {Theme.Number(c.Long("files") ?? 0)} files and freed {Theme.Size(c.Long("bytes") ?? 0)}. " : "")
              + $"{Theme.Size(total)} can be freed now (files in use are skipped).";
        _clean.Visible = items.Count > 0 && total > 0;
    }

    private async Task LoadStartupAsync()
    {
        var all = new List<(StartupApp App, bool Service)>();
        try { all.AddRange(StartupApps.List(includePerUser: true).Where(a => a.PerUser).Select(a => (a, false))); }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
        var r = await AgentClient.SendAsync(new { cmd = "startup_list" });
        foreach (var i in (r["items"] as JsonArray)?.OfType<JsonObject>() ?? [])
            all.Add((new StartupApp(i.Str("name") ?? "", i.Str("command") ?? "", i.Str("location") ?? "", i.Bool("enabled"), false), true));
        _startup.BeginUpdate();
        _startup.Items.Clear();
        foreach (var (a, svc) in all.OrderBy(x => x.App.Name, StringComparer.CurrentCultureIgnoreCase))
            _startup.Items.Add(new ListViewItem([a.Name, a.Enabled ? "Yes" : "Turned off", a.PerUser ? "You" : "All users", a.Command])
            {
                Tag = (a, svc), ForeColor = a.Enabled ? Theme.Text : Theme.Muted, ToolTipText = a.Command,
            });
        _startup.EndUpdate();
        UpdateToggle();
    }

    private void UpdateToggle()
    {
        var sel = _startup.SelectedItems.Count == 1 ? ((StartupApp, bool)?)_startup.SelectedItems[0].Tag : null;
        _toggle.Enabled = sel is not null;
        _toggle.Text = sel is { } x && !x.Item1.Enabled ? "Turn on at startup" : "Turn off at startup";
    }

    private async Task ToggleStartupAsync()
    {
        if (_startup.SelectedItems.Count != 1 || _startup.SelectedItems[0].Tag is not ValueTuple<StartupApp, bool> t) return;
        var (a, svc) = t;
        if (!svc)
        {
            try { StartupApps.SetEnabled(a.Location, a.Name, !a.Enabled); }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                MessageBox.Show(FindForm(), e.Message, "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        else
        {
            var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "startup_set", ["location"] = a.Location, ["name"] = a.Name, ["enabled"] = !a.Enabled });
            if (!r.Bool("ok")) MessageBox.Show(FindForm(), r.Str("message"), "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        await LoadStartupAsync();
    }
}
