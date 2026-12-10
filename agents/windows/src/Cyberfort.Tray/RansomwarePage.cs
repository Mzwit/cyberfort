using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>
/// Ransomware protection: CYBERFORT keeps private copies of documents and photos in the protected
/// folders, watches for mass encryption, and restores the copies saved before an attack.
/// </summary>
internal sealed class RansomwarePage : Page
{
    private readonly Label _headIcon = Icon(Theme.G.Shield, Theme.Green, 30f);
    private readonly Label _head = Lbl("", Theme.Big);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly Card _summary = new(), _alert = new(), _card = new();
    private readonly Label _alertText = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly FlatButton _restoreAll = new("Restore my files", primary: true), _dismiss = new("Dismiss");
    private readonly Label _folders = Lbl("", Theme.Small, Theme.Muted, 640);
    private readonly ListView _list = Lists.Make(("File", 360), ("Saved", 150), ("Size", 90));
    private readonly FlatButton _restore = new("Restore this version…"), _refresh = new("Refresh");
    private readonly Label _empty = Lbl("No copies saved yet. CYBERFORT saves a copy the first time it sees each document or photo, and again when you change it.",
        Theme.Body, Theme.Muted, 640);
    private string? _incidentId;

    public override string Title => "Ransomware";

    public RansomwarePage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        text.Controls.AddRange([_head, _sub, _folders]);
        head.Controls.AddRange([_headIcon, text]);
        _summary.Body.Controls.Add(head);

        _alert.Body.Controls.Add(Lbl("Possible ransomware attack", Theme.H2, Theme.Red));
        _alert.Body.Controls.Add(_alertText);
        _alert.Body.Controls.Add(Row(_restoreAll, _dismiss));
        _alert.Visible = false;

        _card.Body.Controls.Add(Lbl("Saved copies", Theme.H2));
        _card.Body.Controls.Add(Lbl("The newest saved copies of your files. Restoring puts the copy back where the file was; the current file is kept " +
            "next to it as \"name.before-restore\". Restoring needs administrator approval.", Theme.Body, Theme.Muted, 640));
        _card.Body.Controls.AddRange([_empty, _list, Row(_restore, _refresh)]);
        stack.Controls.AddRange([_summary, _alert, _card]);
        Controls.Add(stack);
        FitWidth(stack);

        _list.SelectedIndexChanged += (_, _) => _restore.Enabled = _list.SelectedItems.Count == 1;
        _refresh.Click += async (_, _) => await OnShownAsync();
        _restore.Click += async (_, _) => await RestoreOneAsync();
        _restoreAll.Click += async (_, _) => await IncidentAsync(restore: true);
        _dismiss.Click += async (_, _) => await IncidentAsync(restore: false);
        _restore.Enabled = false;
    }

    protected override void OnFit(int width)
    {
        _list.Width = width - 40;
        _list.Height = Math.Max(180, Height - 380);
        _sub.MaximumSize = _folders.MaximumSize = new Size(width - 110, 0);
        _alertText.MaximumSize = _empty.MaximumSize = new Size(width - 48, 0);
    }

    public override void Render(JsonObject s)
    {
        if (s["ransomware"] is not JsonObject r)
        {
            Head(Theme.G.Warning, Theme.Red, "Can't check right now", s.Str("message") ?? "The CYBERFORT service is not running.");
            _alert.Visible = false;
            return;
        }
        var files = r.Long("files") ?? 0;
        var stored = $"{Theme.Number(files)} files backed up ({Theme.Size(r.Long("bytes") ?? 0)} of {Theme.Size(r.Long("quota") ?? 0)} used).";
        if (!r.Bool("enabled"))
            Head(Theme.G.Warning, Theme.Muted, "Ransomware protection is off", "Turn it on in Settings to keep safe copies of your documents and photos.");
        else if (!r.Bool("active"))
            Head(Theme.G.Warning, Theme.Amber, "Paused", "Ransomware protection is paused because your trial or licence has ended. Saved copies can still be restored.");
        else
            Head(Theme.G.Shield, Theme.Green, "Your documents and photos are protected",
                $"CYBERFORT watches for programs that encrypt many files at once and keeps safe copies so you can get them back. {stored}");
        var folders = (r["folders"] as JsonArray)?.Select(f => f?.GetValue<string>()).OfType<string>().ToList() ?? [];
        _folders.Text = folders.Count == 0 ? "" : "Protected folders: " + string.Join("; ", folders.Take(6)) + (folders.Count > 6 ? $" and {folders.Count - 6} more" : "");

        var inc = r["incident"] as JsonObject;
        _incidentId = inc?.Str("id");
        _alert.Visible = inc is not null;
        if (inc is not null)
        {
            var reasons = (inc["reasons"] as JsonArray)?.Select(x => x?.GetValue<string>()).OfType<string>().ToList() ?? [];
            _alertText.Text = $"{Theme.When(inc.Date("detected_at"))}: {Theme.Number(inc.Long("files") ?? 0)} files were changed in a way that looks like ransomware " +
                $"({string.Join("; ", reasons)}).\nClose any program you don't recognise, then click Restore my files to put back the copies saved before it started. " +
                "If you changed these files yourself (for example by zipping or encrypting them on purpose), click Dismiss.";
        }
    }

    public override async Task OnShownAsync()
    {
        var r = await AgentClient.FileSafeRecentAsync();
        _list.BeginUpdate();
        _list.Items.Clear();
        if (r["items"] is JsonArray items)
            foreach (var v in items.OfType<JsonObject>())
                _list.Items.Add(new ListViewItem([v.Str("path") ?? "", Theme.When(v.Date("saved_at")), Theme.Size(v.Long("size") ?? 0)])
                {
                    Tag = v.Long("id"), ToolTipText = v.Str("path"),
                });
        _list.EndUpdate();
        _list.Visible = _list.Items.Count > 0;
        _empty.Visible = _list.Items.Count == 0;
        if (!r.Bool("ok") && r.Str("message") is { } m) _empty.Text = m;
        _restore.Enabled = _list.SelectedItems.Count == 1;
    }

    private void Head(string glyph, Color color, string title, string sub)
    {
        _headIcon.Text = glyph;
        _headIcon.ForeColor = color;
        _head.Text = title;
        _sub.Text = sub;
    }

    private async Task RestoreOneAsync()
    {
        if (_list.SelectedItems.Count != 1 || _list.SelectedItems[0].Tag is not long id) return;
        var path = _list.SelectedItems[0].Text;
        if (MessageBox.Show(FindForm(), $"Put back the copy of {Path.GetFileName(path)} saved {_list.SelectedItems[0].SubItems[1].Text.ToLowerInvariant()}?\n\n" +
                "The current file is kept next to it.", "CYBERFORT", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "filesafe_restore", ["id"] = id });
        if (!r.Bool("elevated") || !r.Bool("ok"))
            MessageBox.Show(FindForm(), r.Str("message") ?? "Done.", "CYBERFORT", MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await OnShownAsync();
    }

    private async Task IncidentAsync(bool restore)
    {
        if (_incidentId is null) return;
        JsonObject r;
        if (restore)
            r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "ransom_restore", ["id"] = _incidentId });
        else
            r = await AgentClient.SendAsync(new { cmd = "ransom_dismiss", id = _incidentId });
        if (!r.Bool("elevated") || !r.Bool("ok"))
            MessageBox.Show(FindForm(), r.Str("message") ?? "Done.", "CYBERFORT", MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await OnShownAsync();
    }
}
