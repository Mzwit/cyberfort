using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>
/// Firewall and Wi-Fi advisor. CYBERFORT manages the built-in Windows Defender Firewall (turn it back on,
/// block chosen apps from the network) and rates the security of the Wi-Fi you're connected to.
/// </summary>
internal sealed class NetworkPage : Page
{
    private readonly Label _headIcon = Icon(Theme.G.Shield, Theme.Green, 30f);
    private readonly Label _head = Lbl("", Theme.Big);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly FlatButton _turnOn = new("Turn firewall on", primary: true);
    private readonly Label _profiles = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly ListView _apps = Lists.Make(("Blocked program", 520));
    private readonly Label _noApps = Lbl("No programs blocked. Block a program to stop it from using the internet or your network, for example an app that sends data you don't want it to.",
        Theme.Body, Theme.Muted, 640);
    private readonly FlatButton _block = new("Block a program…"), _unblock = new("Unblock");
    private readonly Label _wifiIcon = Icon(Theme.G.Globe, Theme.Muted, 26f);
    private readonly Label _wifiHead = Lbl("", Theme.H2);
    private readonly Label _wifiText = Lbl("", Theme.Body, Theme.Muted, 600);
    private string _appsKey = "";

    public override string Title => "Firewall & Wi-Fi";

    public NetworkPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();

        var summary = new Card();
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        text.Controls.AddRange([_head, _sub, _profiles, Row(_turnOn)]);
        head.Controls.AddRange([_headIcon, text]);
        summary.Body.Controls.Add(head);

        var wifi = new Card();
        wifi.Body.Controls.Add(Lbl("Wi-Fi security advisor", Theme.H2));
        var wrow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var wtext = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        wtext.Controls.AddRange([_wifiHead, _wifiText]);
        wrow.Controls.AddRange([_wifiIcon, wtext]);
        wifi.Body.Controls.Add(wrow);

        var apps = new Card();
        apps.Body.Controls.Add(Lbl("Blocked programs", Theme.H2));
        apps.Body.Controls.Add(Lbl("Programs listed here can't send or receive anything over the network. Blocking and unblocking needs administrator approval.",
            Theme.Body, Theme.Muted, 640));
        apps.Body.Controls.AddRange([_noApps, _apps, Row(_block, _unblock)]);

        stack.Controls.AddRange([summary, wifi, apps]);
        Controls.Add(stack);
        FitWidth(stack);

        _turnOn.Click += async (_, _) => await Admin(new JsonObject { ["cmd"] = "firewall_on" });
        _block.Click += async (_, _) =>
        {
            using var d = new OpenFileDialog { Title = "Choose a program to block", Filter = "Programs (*.exe)|*.exe", CheckFileExists = true };
            if (d.ShowDialog(FindForm()) == DialogResult.OK) await Admin(new JsonObject { ["cmd"] = "firewall_block", ["path"] = d.FileName });
        };
        _unblock.Click += async (_, _) =>
        {
            if (_apps.SelectedItems.Count == 1) await Admin(new JsonObject { ["cmd"] = "firewall_unblock", ["path"] = _apps.SelectedItems[0].Text });
        };
        _apps.SelectedIndexChanged += (_, _) => _unblock.Enabled = _apps.SelectedItems.Count == 1;
        _unblock.Enabled = false;
    }

    protected override void OnFit(int width)
    {
        _apps.Width = width - 40;
        _apps.Columns[0].Width = width - 70;
        _apps.Height = 150;
        _sub.MaximumSize = _profiles.MaximumSize = new Size(width - 110, 0);
        _wifiText.MaximumSize = new Size(width - 100, 0);
        _noApps.MaximumSize = new Size(width - 48, 0);
    }

    public override Task OnShownAsync() => AgentClient.SendAsync(new { cmd = "network_refresh" });

    private async Task Admin(JsonObject req)
    {
        var r = await AgentClient.SendWithElevationAsync(req);
        if (!r.Bool("elevated") || !r.Bool("ok"))
            MessageBox.Show(FindForm(), r.Str("message") ?? "Done.", "CYBERFORT", MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await AgentClient.SendAsync(new { cmd = "network_refresh" });
    }

    public override void Render(JsonObject s)
    {
        var n = s["network"] as JsonObject;
        if (!s.Bool("ok") || n is null)
        {
            Head(Theme.G.Sync, Theme.Muted, s.Bool("ok") ? "Checking your firewall…" : "Can't check right now",
                s.Bool("ok") ? "This takes a few seconds." : s.Str("message") ?? "The CYBERFORT service is not running.");
            _turnOn.Visible = false;
            _profiles.Text = "";
            return;
        }
        if (n.Str("error") is { } err)
        {
            Head(Theme.G.Warning, Theme.Amber, "Couldn't read Windows Firewall", err);
            _turnOn.Visible = false;
        }
        else if (n.Bool("firewall_on"))
        {
            Head(Theme.G.Shield, Theme.Green, "Firewall is on", "Windows Firewall blocks unwanted incoming connections on every network. CYBERFORT checks it every minute and tells you if it gets turned off.");
            _turnOn.Visible = false;
        }
        else
        {
            Head(Theme.G.Warning, Theme.Red, "Firewall is off", "Other devices on your network can try to connect to your PC. Turn it back on unless your work's IT team manages it.");
            _turnOn.Visible = true;
        }
        var profiles = (n["profiles"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        _profiles.Text = string.Join("   ", profiles.Select(p => $"{p.Str("name")}: {(p.Bool("enabled") ? "on" : "OFF")}{(p.Bool("current") ? " (in use)" : "")}"));
        _profiles.ForeColor = profiles.All(p => p.Bool("enabled")) ? Theme.Muted : Theme.Red;

        var w = (n["wifi"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
        if (w is null)
        {
            _wifiIcon.ForeColor = Theme.Muted;
            _wifiHead.Text = "Not connected to Wi-Fi";
            _wifiText.Text = "When you join a Wi-Fi network, CYBERFORT checks how it is secured and warns you about open or outdated (WEP, WPA) networks.";
        }
        else
        {
            var rating = w.Str("rating");
            _wifiIcon.ForeColor = rating switch { "unsafe" => Theme.Red, "weak" => Theme.Amber, _ => Theme.Green };
            _wifiHead.Text = $"{w.Str("ssid")}: {rating switch { "unsafe" => "unsafe", "weak" => "weak security", "strong" => "strong security", _ => "secure" }}";
            _wifiText.Text = $"{w.Str("security")}{(w.Str("category") is { } c ? $", Windows network type {c}" : "")}. {w.Str("advice")}";
        }

        var apps = (n["blocked_apps"] as JsonArray)?.Select(a => a?.GetValue<string>()).OfType<string>().ToList() ?? [];
        var key = string.Join("|", apps);
        if (key != _appsKey)
        {
            _appsKey = key;
            _apps.BeginUpdate();
            _apps.Items.Clear();
            foreach (var a in apps) _apps.Items.Add(new ListViewItem(a) { ToolTipText = a });
            _apps.EndUpdate();
        }
        _apps.Visible = apps.Count > 0;
        _noApps.Visible = apps.Count == 0;
        _unblock.Enabled = _apps.SelectedItems.Count == 1;
    }

    private void Head(string glyph, Color color, string title, string sub)
    {
        _headIcon.Text = glyph;
        _headIcon.ForeColor = color;
        _head.Text = title;
        _sub.Text = sub;
    }
}
