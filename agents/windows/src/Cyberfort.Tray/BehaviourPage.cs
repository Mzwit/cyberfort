using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>
/// Behaviour monitoring ("threat defence"): programs caught doing what attackers do, such as deleting
/// Windows backups, documents starting command shells, or Windows tools downloading code.
/// </summary>
internal sealed class BehaviourPage : Page
{
    private readonly Label _headIcon = Icon(Theme.G.Shield, Theme.Green, 30f);
    private readonly Label _head = Lbl("", Theme.Big);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly ListView _list = Lists.Make(("When", 130), ("What happened", 300), ("Program", 160), ("Action", 110));
    private readonly Label _detail = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly Label _empty = Lbl("Nothing suspicious so far. Alerts appear here while the app is open; all of them are also in History.", Theme.Body, Theme.Muted, 640);
    private readonly FlatButton _refresh = new("Refresh");

    public override string Title => "Threat defence";

    public BehaviourPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var summary = new Card();
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        text.Controls.AddRange([_head, _sub]);
        head.Controls.AddRange([_headIcon, text]);
        summary.Body.Controls.Add(head);
        var card = new Card();
        card.Body.Controls.Add(Lbl("Recent alerts", Theme.H2));
        card.Body.Controls.AddRange([_empty, _list, _detail, Row(_refresh)]);
        stack.Controls.AddRange([summary, card]);
        Controls.Add(stack);
        FitWidth(stack);
        _list.SelectedIndexChanged += (_, _) => ShowDetail();
        _refresh.Click += async (_, _) => await OnShownAsync();
    }

    protected override void OnFit(int width)
    {
        _list.Width = width - 40;
        _list.Height = Math.Max(160, Height - 420);
        _sub.MaximumSize = new Size(width - 110, 0);
        _detail.MaximumSize = _empty.MaximumSize = new Size(width - 48, 0);
    }

    public override void Render(JsonObject s)
    {
        var b = s["behaviour"] as JsonObject;
        if (!s.Bool("ok") || b is null)
            Head(Theme.G.Warning, Theme.Muted, "Can't check right now", s.Str("message") ?? "The CYBERFORT service is not running.");
        else if (b.Str("error") is { } err)
            Head(Theme.G.Warning, Theme.Red, "Threat defence isn't running", err);
        else if (!b.Bool("enabled"))
            Head(Theme.G.Warning, Theme.Muted, "Threat defence is off", "Turn it on in Settings so CYBERFORT watches what programs do, not only what files contain.");
        else if (!b.Bool("active"))
            Head(Theme.G.Warning, Theme.Amber, "Paused", "Threat defence is paused because your trial or licence has ended.");
        else
            Head(Theme.G.Shield, Theme.Green, "Watching every program that starts",
                "CYBERFORT checks each new program for attacker techniques: deleting Windows backups (stopped at once), documents opening command shells, " +
                "hidden PowerShell, Windows tools downloading code, and switching off security software.");
    }

    public override async Task OnShownAsync()
    {
        var r = await AgentClient.SendAsync(new { cmd = "behaviour_recent" });
        var items = (r["items"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var i in items)
            _list.Items.Add(new ListViewItem([
                Theme.When(i.Date("at")), i.Str("title") ?? "", Path.GetFileName(i.Str("image") ?? ""),
                i.Str("action") switch { "stopped" => "Stopped", "stop_failed" => "Couldn't stop", _ => "Reported" },
            ])
            {
                Tag = i, ForeColor = i.Str("severity") is "critical" or "high" ? Theme.Red : Theme.Amber,
            });
        _list.EndUpdate();
        _list.Visible = items.Count > 0;
        _empty.Visible = items.Count == 0;
        if (_list.Items.Count > 0) _list.Items[0].Selected = true;
        ShowDetail();
    }

    private void ShowDetail()
    {
        var i = _list.SelectedItems.Count > 0 ? _list.SelectedItems[0].Tag as JsonObject : null;
        _detail.Visible = i is not null;
        if (i is null) return;
        _detail.Text = $"{i.Str("explanation")}\nProgram: {i.Str("image")}\nStarted by: {i.Str("parent") ?? "unknown"}\nCommand: {i.Str("command_line") ?? "(ended before it could be read)"}";
    }

    private void Head(string glyph, Color color, string title, string sub)
    {
        _headIcon.Text = glyph;
        _headIcon.ForeColor = color;
        _head.Text = title;
        _sub.Text = sub;
    }
}
