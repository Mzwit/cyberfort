using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Files CYBERFORT moved into its encrypted quarantine: restore (administrator) or delete for good.</summary>
internal sealed class QuarantinePage : Page
{
    private readonly ListView _list = Lists.Make(("Threat", 200), ("Original location", 330), ("Quarantined", 140), ("Size", 80));
    private readonly FlatButton _restore = new("Restore…"), _delete = new("Delete"), _deleteAll = new("Delete all"), _refresh = new("Refresh");
    private readonly Label _empty = Lbl("Quarantine is empty. When CYBERFORT finds a dangerous file it locks it away here, encrypted, so it can't run.", Theme.Body, Theme.Muted, 640);
    private readonly Card _card = new();

    public override string Title => "Quarantine";

    public QuarantinePage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var intro = new Card();
        intro.Body.Controls.Add(Lbl("Quarantined files are encrypted and can't run or be opened. Delete them when you're sure. " +
            "Restore only a file you trust: it goes back to where it was and is added to your exclusions. Restoring needs administrator approval.",
            Theme.Body, Theme.Muted, 640));
        _card.Body.Controls.AddRange([_empty, _list, Row(_restore, _delete, _deleteAll, _refresh)]);
        stack.Controls.AddRange([intro, _card]);
        Controls.Add(stack);
        FitWidth(stack);
        _list.SelectedIndexChanged += (_, _) => Enable();
        _refresh.Click += async (_, _) => await OnShownAsync();
        _delete.Click += async (_, _) => await DeleteAsync(Selected());
        _deleteAll.Click += async (_, _) => await DeleteAsync(_list.Items.Cast<ListViewItem>().Select(i => (string)i.Tag!).ToList());
        _restore.Click += async (_, _) => await RestoreAsync();
        Enable();
    }

    protected override void OnFit(int width)
    {
        _list.Width = width - 40;
        _list.Height = Math.Max(180, Height - 260);
        foreach (Control c in Controls.OfType<FlowLayoutPanel>().SelectMany(f => f.Controls.OfType<Card>()).SelectMany(c => c.Body.Controls.OfType<Label>()))
            c.MaximumSize = new Size(width - 48, 0);
    }

    private List<string> Selected() => _list.SelectedItems.Cast<ListViewItem>().Select(i => (string)i.Tag!).ToList();

    private void Enable()
    {
        var n = _list.SelectedItems.Count;
        _restore.Enabled = n == 1;
        _delete.Enabled = n > 0;
        _deleteAll.Enabled = _list.Items.Count > 0;
        _empty.Visible = _list.Items.Count == 0;
        _list.Visible = _list.Items.Count > 0;
    }

    public override async Task OnShownAsync()
    {
        var r = await AgentClient.QuarantineAsync();
        _list.BeginUpdate();
        _list.Items.Clear();
        if (r["items"] is JsonArray items)
            foreach (var q in items.OfType<JsonObject>())
                _list.Items.Add(new ListViewItem([
                    q.Str("threat_name") ?? "", q.Str("original_path") ?? "", Theme.When(q.Date("quarantined_at")), Theme.Size(q.Long("size") ?? 0),
                ]) { Tag = q.Str("id"), ToolTipText = $"SHA-256: {q.Str("sha256")}" });
        _list.EndUpdate();
        if (!r.Bool("ok") && r.Str("message") is { } m) _empty.Text = m;
        Enable();
    }

    private async Task DeleteAsync(List<string> ids)
    {
        if (ids.Count == 0) return;
        var what = ids.Count == 1 ? "this file" : $"these {ids.Count} files";
        if (MessageBox.Show(FindForm(), $"Delete {what} permanently? This can't be undone.", "CYBERFORT",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        string? error = null;
        foreach (var id in ids)
        {
            var r = await AgentClient.DeleteQuarantinedAsync(id);
            if (!r.Bool("ok")) error = r.Str("message");
        }
        if (error is not null) MessageBox.Show(FindForm(), error, "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        await OnShownAsync();
    }

    private async Task RestoreAsync()
    {
        if (_list.SelectedItems.Count != 1) return;
        var item = _list.SelectedItems[0];
        if (MessageBox.Show(FindForm(),
                $"Restore {Path.GetFileName(item.SubItems[1].Text)}?\n\nCYBERFORT detected it as {item.SubItems[0].Text}. " +
                "Only restore files you're sure are safe. Windows will ask for administrator approval.",
                "CYBERFORT", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var r = await AgentClient.SendWithElevationAsync(new JsonObject { ["cmd"] = "quarantine_restore", ["id"] = (string)item.Tag! });
        if (!r.Bool("elevated"))
            MessageBox.Show(FindForm(), r.Str("message") ?? "", "CYBERFORT", MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await OnShownAsync();
    }
}

internal static class Lists
{
    public static ListView Make(params (string Name, int Width)[] columns)
    {
        var l = new ListView
        {
            View = View.Details, FullRowSelect = true, HeaderStyle = ColumnHeaderStyle.Nonclickable, BorderStyle = BorderStyle.None,
            Font = Theme.Body, Height = 300, Width = 700, ShowItemToolTips = true, Margin = new Padding(0, 0, 0, 8),
        };
        foreach (var (name, width) in columns) l.Columns.Add(name, width);
        return l;
    }
}
