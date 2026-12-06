using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Everything CYBERFORT found, and every scan it ran.</summary>
internal sealed class HistoryPage : Page
{
    private readonly ListView _threats = Lists.Make(("When", 140), ("Threat", 220), ("File", 330), ("Result", 110));
    private readonly ListView _scans = Lists.Make(("When", 150), ("Scan", 140), ("Files checked", 120), ("Threats", 80), ("Took", 100));
    private readonly FlatButton _tabThreats = new("Threats", primary: true), _tabScans = new("Scans"), _clear = new("Clear threat history"), _refresh = new("Refresh");
    private readonly Label _empty = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly Card _card = new();
    private bool _showThreats = true;

    public override string Title => "History";

    public HistoryPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        _card.Body.Controls.AddRange([Row(_tabThreats, _tabScans), _empty, _threats, _scans, Row(_clear, _refresh)]);
        stack.Controls.Add(_card);
        Controls.Add(stack);
        FitWidth(stack);
        _tabThreats.Click += (_, _) => { _showThreats = true; Switch(); };
        _tabScans.Click += (_, _) => { _showThreats = false; Switch(); };
        _refresh.Click += async (_, _) => await OnShownAsync();
        _clear.Click += async (_, _) =>
        {
            if (MessageBox.Show(FindForm(), "Clear the list of threats found? Quarantined files are not affected.", "CYBERFORT",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            await AgentClient.ClearHistoryAsync();
            await OnShownAsync();
        };
        Switch();
    }

    protected override void OnFit(int width)
    {
        _threats.Width = _scans.Width = width - 40;
        _threats.Height = _scans.Height = Math.Max(220, Height - 170);
    }

    private void Switch()
    {
        _tabThreats.Primary = _showThreats;
        _tabScans.Primary = !_showThreats;
        _threats.Visible = _showThreats && _threats.Items.Count > 0;
        _scans.Visible = !_showThreats && _scans.Items.Count > 0;
        _clear.Visible = _showThreats;
        _clear.Enabled = _threats.Items.Count > 0;
        _empty.Text = _showThreats ? "No threats found yet. Anything CYBERFORT catches will be listed here."
                                   : "No scans yet. Start one from the Scan page.";
        _empty.Visible = _showThreats ? _threats.Items.Count == 0 : _scans.Items.Count == 0;
    }

    public override async Task OnShownAsync()
    {
        var r = await AgentClient.HistoryAsync();
        _threats.BeginUpdate();
        _threats.Items.Clear();
        if (r["detections"] is JsonArray ds)
            foreach (var d in ds.OfType<JsonObject>())
            {
                var quarantined = d.Str("action") == "quarantined";
                _threats.Items.Add(new ListViewItem([
                    Theme.When(d.Date("detected_at")), d.Str("threat_name") ?? "", d.Str("path") ?? "",
                    quarantined ? "Quarantined" : d.Str("verdict") == "suspicious" ? "Suspicious: reported" : "Found: not moved",
                ]) { ToolTipText = d.Str("path"), ForeColor = quarantined ? Theme.Text : Theme.Amber });
            }
        _threats.EndUpdate();

        _scans.BeginUpdate();
        _scans.Items.Clear();
        if (r["scans"] is JsonArray ss)
            foreach (var s in ss.OfType<JsonObject>())
            {
                var took = (s.Date("finished_at") ?? DateTimeOffset.UtcNow) - (s.Date("started_at") ?? DateTimeOffset.UtcNow);
                var threats = s.Long("threats") ?? 0;
                _scans.Items.Add(new ListViewItem([
                    Theme.When(s.Date("finished_at")), Theme.ScanName(s.Str("type")), Theme.Number(s.Long("objects") ?? 0),
                    threats.ToString(System.Globalization.CultureInfo.CurrentCulture), Theme.Duration(took),
                ]) { ForeColor = threats > 0 ? Theme.Amber : Theme.Text });
            }
        _scans.EndUpdate();
        Switch();
    }
}
