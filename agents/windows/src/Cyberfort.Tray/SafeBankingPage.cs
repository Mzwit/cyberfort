using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Safe banking (isolated browser) and the anti-tracker.</summary>
internal sealed class SafeBankingPage : Page
{
    private readonly TextBox _url = new() { Width = 420, Font = Theme.Body, PlaceholderText = "https://your-bank.example (optional)", Margin = new Padding(0, 6, 8, 6) };
    private readonly FlatButton _open = new("Open Safe Browser", primary: true);
    private readonly Label _safeText = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly Label _checks = Lbl("", Theme.Small, Theme.Muted, 640);
    private readonly CheckBox _tracker = new()
    {
        Text = "Block trackers", AutoSize = true, Font = Theme.Bold, ForeColor = Theme.Text, Margin = new Padding(0, 8, 0, 2), Cursor = Cursors.Hand,
    };
    private readonly Label _trackerText = Lbl("", Theme.Small, Theme.Muted, 600);
    private JsonObject? _status;
    private bool _loading;

    public override string Title => "Safe banking";

    public SafeBankingPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var safe = new Card();
        safe.Body.Controls.Add(Lbl("Safe Browser", Theme.H2));
        safe.Body.Controls.Add(Lbl("For banking, shopping and anything with a password or card number. CYBERFORT opens your browser on a separate Windows desktop " +
            "with a brand-new profile: keyloggers and screen-grabbers running on your normal desktop can't see it, no extensions run, and everything " +
            "(cookies, history, downloads list) is deleted when you close it.", Theme.Body, Theme.Muted, 640));
        safe.Body.Controls.Add(Row(_url, _open));
        safe.Body.Controls.AddRange([_checks, _safeText]);

        var trackers = new Card();
        trackers.Body.Controls.Add(Lbl("Anti-tracker", Theme.H2));
        trackers.Body.Controls.Add(_tracker);
        trackers.Body.Controls.Add(Lbl("Stops every browser and app on this PC from contacting known tracking and analytics servers, so they can't follow you from site to site. " +
            "Uses the EasyPrivacy list, updated daily.", Theme.Body, Theme.Muted, 600));
        trackers.Body.Controls.Add(_trackerText);

        stack.Controls.AddRange([safe, trackers]);
        Controls.Add(stack);
        FitWidth(stack);

        _open.Click += async (_, _) => await OpenAsync();
        _tracker.CheckedChanged += async (_, _) =>
        {
            if (_loading) return;
            var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "settings_set", ["anti_tracker"] = _tracker.Checked });
            if (!r.Bool("ok") && !r.Bool("elevated")) MessageBox.Show(FindForm(), r.Str("message"), "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        };
    }

    public override void Render(JsonObject s)
    {
        _status = s;
        var t = s["anti_tracker"] as JsonObject;
        _loading = true;
        _tracker.Checked = t?.Bool("enabled") ?? true;
        _loading = false;
        _trackerText.Text = t is null ? "" : !t.Bool("enabled") ? "Off." : t.Bool("active")
            ? (t.Long("blocked") is > 0 ? $"On: {Theme.Number(t.Long("blocked") ?? 0)} tracking servers blocked." : "On: waiting for the tracker list in the next daily update.")
            : "Paused: your trial or licence has ended, or the list hasn't downloaded yet.";
        _trackerText.ForeColor = t?.Bool("active") == true ? Theme.Green : Theme.Muted;

        var browser = SafeBrowser.FindBrowser();
        var notes = new List<string>();
        notes.Add(browser is null ? "No supported browser found: install Microsoft Edge or Google Chrome." : $"Browser: {Path.GetFileNameWithoutExtension(browser) switch { "msedge" => "Microsoft Edge", _ => "Google Chrome" }}.");
        notes.Add(s["web_protection"]?["active"]?.GetValue<bool>() == true ? "Web protection: on." : "Web protection is off: dangerous sites won't be blocked.");
        var wifi = (s["network"]?["wifi"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
        if (wifi?.Str("rating") is "unsafe" or "weak") notes.Add($"Warning: you're on {wifi.Str("rating")} Wi-Fi ({wifi.Str("ssid")}). Prefer a trusted network or mobile data for banking.");
        _checks.Text = string.Join("  ", notes);
        _checks.ForeColor = wifi?.Str("rating") is "unsafe" ? Theme.Red : Theme.Muted;
        _open.Enabled = browser is not null;
    }

    private async Task OpenAsync()
    {
        var wifi = (_status?["network"]?["wifi"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
        if (wifi?.Str("rating") == "unsafe" && MessageBox.Show(FindForm(),
                $"You're connected to {wifi.Str("ssid")}, which is not secure. Anyone nearby may see which sites you visit.\n\nOpen the Safe Browser anyway?",
                "CYBERFORT", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var url = _url.Text.Trim();
        if (url.Length > 0 && !url.Contains("://", StringComparison.Ordinal)) url = "https://" + url;
        if (url.Length > 0 && !(Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps))
        {
            _safeText.Text = "Only https:// addresses can be opened in the Safe Browser.";
            return;
        }
        _open.Enabled = false;
        _safeText.Text = "Safe Browser is open on its own desktop. Click \"Close and go back\" at the top of the screen to return.";
        var error = await SafeBrowser.RunAsync(url.Length > 0 ? url : null);
        _safeText.Text = error ?? "Safe Browser closed and its profile deleted.";
        _open.Enabled = true;
    }
}
