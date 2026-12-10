using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>
/// Vulnerability scan: programs (and Windows itself) with known security flaws. The service sends the
/// list of installed programs and the Windows build to the CYBERFORT server, which matches them against
/// published CVEs (NVD, CISA KEV, Microsoft). Only matches the server could make are shown; nothing here
/// is guessed on the PC.
/// </summary>
internal sealed class VulnerabilitiesPage : Page
{
    private readonly Label _headIcon = Icon(Theme.G.Shield, Theme.Green, 30f);
    private readonly Label _head = Lbl("", Theme.Big);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly FlatButton _check = new("Check now", primary: true), _open = new("Show CVE details");
    private readonly ListView _list = Lists.Make(("Program", 230), ("Installed", 110), ("Fixed in", 120), ("Severity", 90), ("Issues", 60), ("Certainty", 100));
    private readonly Label _advice = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly Label _note = Lbl("Matched on the CYBERFORT server against published vulnerability databases (NVD, CISA Known Exploited, Microsoft). " +
                                       "\"Check\" means the program's name matched but its version couldn't be compared exactly.", Theme.Small, Theme.Muted, 640);
    private readonly Card _summary = new(), _card = new();
    private readonly System.Windows.Forms.Timer _poll = new() { Interval = 2000 };
    private bool _running;

    public override string Title => "Vulnerabilities";

    public VulnerabilitiesPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        text.Controls.AddRange([_head, _sub, Row(_check)]);
        head.Controls.AddRange([_headIcon, text]);
        _summary.Body.Controls.Add(head);
        _card.Body.Controls.AddRange([_list, _advice, Row(_open), _note]);
        stack.Controls.AddRange([_summary, _card]);
        Controls.Add(stack);
        FitWidth(stack);

        _list.SelectedIndexChanged += (_, _) => ShowAdvice();
        _list.DoubleClick += (_, _) => OpenDetails();
        _open.Click += (_, _) => OpenDetails();
        _check.Click += async (_, _) =>
        {
            var r = await AgentClient.VulnScanAsync();
            if (!r.Bool("ok"))
            {
                MessageBox.Show(FindForm(), r.Str("message") ?? "Couldn't start the check.", "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            _running = true;
            _poll.Start();
            await OnShownAsync();
        };
        _poll.Tick += async (_, _) => await OnShownAsync();
        Disposed += (_, _) => _poll.Dispose();
    }

    protected override void OnFit(int width)
    {
        _list.Width = width - 40;
        _list.Height = Math.Max(200, Height - 330);
        _sub.MaximumSize = new Size(width - 110, 0);
        _advice.MaximumSize = _note.MaximumSize = new Size(width - 40, 0);
    }

    public override async Task OnShownAsync()
    {
        var r = await AgentClient.VulnerabilitiesAsync();
        _running = r.Bool("running");
        if (!_running) _poll.Stop();
        else if (!_poll.Enabled) _poll.Start();
        var result = r["result"] as JsonObject;
        var items = (result?["items"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];

        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var i in items)
        {
            var certain = i.Str("status") == "affected";
            var cves = (i["cve_ids"] as JsonArray)?.Count ?? 0;
            var sev = i.Bool("in_cisa_kev") ? "Exploited" : Severity(i.Str("severity"));
            _list.Items.Add(new ListViewItem([
                i.Str("subject") ?? "", i.Str("installed_version") ?? "unknown", i.Str("fixed_version") ?? "latest",
                sev, cves.ToString(System.Globalization.CultureInfo.CurrentCulture), certain ? "Confirmed" : "Check",
            ])
            {
                Tag = i, ToolTipText = i.Str("advice"),
                ForeColor = i.Bool("in_cisa_kev") || i.Str("severity") is "CRITICAL" ? Theme.Red : certain ? Theme.Amber : Theme.Muted,
            });
        }
        _list.EndUpdate();
        _list.Visible = items.Count > 0;
        _open.Visible = items.Count > 0;

        var confirmed = items.Count(i => i.Str("status") == "affected");
        var checkedAt = r.Date("checked_at");
        _check.Enabled = !_running && r.Bool("connected");
        _check.Text = _running ? "Checking…" : "Check now";
        if (!r.Bool("ok"))
        {
            Head(Theme.G.Warning, Theme.Red, "Can't check right now", r.Str("message") ?? "The CYBERFORT service is not running.");
        }
        else if (!r.Bool("connected"))
        {
            Head(Theme.G.Warning, Theme.Muted, "Not connected", "Vulnerability checks need the CYBERFORT server. This installation works offline only.");
        }
        else if (_running)
        {
            Head(Theme.G.Sync, Theme.Accent, "Checking your apps and Windows…", "Sending the list of installed programs and your Windows version to be matched. This takes under a minute.");
        }
        else if (checkedAt is null)
        {
            Head(Theme.G.Shield, Theme.Muted, "Not checked yet",
                r.Str("error") ?? "Click Check now to look for programs and Windows updates with known security flaws.");
        }
        else if (items.Count == 0)
        {
            Head(Theme.G.Check, Theme.Green, "No known vulnerabilities", $"Last checked {Theme.When(checkedAt)}. CYBERFORT checks again automatically every day.");
        }
        else
        {
            var title = confirmed > 0
                ? $"{confirmed} {(confirmed == 1 ? "program needs" : "programs need")} updating"
                : $"{items.Count} {(items.Count == 1 ? "program" : "programs")} to check";
            Head(Theme.G.Warning, confirmed > 0 ? Theme.Amber : Theme.Muted, title,
                $"Last checked {Theme.When(checkedAt)}. Updating removes the known flaws attackers use to get in. Select a row to see what to do.");
        }
        if (_list.Items.Count > 0 && _list.SelectedItems.Count == 0) _list.Items[0].Selected = true;
        ShowAdvice();
    }

    private void Head(string glyph, Color color, string title, string sub)
    {
        _headIcon.Text = glyph;
        _headIcon.ForeColor = color;
        _head.Text = title;
        _sub.Text = sub;
    }

    private void ShowAdvice()
    {
        var i = _list.SelectedItems.Count > 0 ? _list.SelectedItems[0].Tag as JsonObject : null;
        _advice.Visible = i is not null;
        if (i is null) return;
        var cves = (i["cve_ids"] as JsonArray)?.Select(c => c?.GetValue<string>()).OfType<string>().ToList() ?? [];
        var shown = string.Join(", ", cves.Take(6)) + (cves.Count > 6 ? $" and {cves.Count - 6} more" : "");
        _advice.Text = $"{i.Str("advice")}\n{(i.Bool("in_cisa_kev") ? "Attackers are known to exploit at least one of these flaws. " : "")}Known issues: {shown}";
    }

    private void OpenDetails()
    {
        if (_list.SelectedItems.Count == 0 || _list.SelectedItems[0].Tag is not JsonObject i) return;
        var cve = (i["cve_ids"] as JsonArray)?.FirstOrDefault()?.GetValue<string>();
        if (cve is null || !System.Text.RegularExpressions.Regex.IsMatch(cve, @"^CVE-\d{4}-\d{4,}$")) return;
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo($"https://nvd.nist.gov/vuln/detail/{cve}") { UseShellExecute = true });
    }

    private static string Severity(string? s) => s?.ToUpperInvariant() switch
    {
        "CRITICAL" => "Critical",
        "HIGH" => "High",
        "MEDIUM" => "Medium",
        "LOW" => "Low",
        _ => "Unknown",
    };
}
