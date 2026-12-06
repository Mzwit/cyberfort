using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Start a quick, full or custom scan, watch its progress and see the last result.</summary>
internal sealed class ScanPage : Page
{
    private readonly TrayContext _tray;
    private readonly Card _running = new();
    private readonly Label _runTitle = Lbl("", Theme.H2), _runWhere = Lbl("", Theme.Body, Theme.Muted, 640), _runTime = Lbl("", Theme.Small, Theme.Muted);
    private readonly ProgressBar _bar = new() { Height = 8, Width = 600, Margin = new Padding(0, 8, 0, 4) };
    private readonly Card _last = new();
    private readonly Label _lastTitle = Lbl("", Theme.H2), _lastText = Lbl("", Theme.Body, Theme.Text, 640);
    private readonly List<FlatButton> _startButtons = [];
    private readonly Label _expired = Lbl("Your trial has ended. Enter a licence key to scan again.", Theme.Bold, Theme.Red);

    public override string Title => "Scan";

    public ScanPage(TrayContext tray)
    {
        _tray = tray;
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        _running.Body.Controls.AddRange([_runTitle, _runWhere, _bar, _runTime]);
        _running.Fill = Color.FromArgb(239, 246, 255);
        _running.Stroke = Color.FromArgb(191, 219, 254);

        stack.Controls.Add(_expired);
        stack.Controls.Add(_running);
        stack.Controls.Add(Option(Theme.G.Scan, "Quick scan",
            "Checks the places malware usually hides: startup programs, Downloads, Desktop and temporary files. Usually takes a few minutes.",
            [Start("Start quick scan", primary: true, () => _tray.ScanAsync(false))]));
        stack.Controls.Add(Option(Theme.G.Drive, "Full scan",
            "Checks every file on all your computer's drives. It can take an hour or more, and your PC may be a little slower meanwhile.",
            [Start("Start full scan", primary: false, () => _tray.ScanAsync(true))]));
        stack.Controls.Add(Option(Theme.G.Folder, "Custom scan",
            "Choose a folder or a single file to check, for example a USB stick or a download you're not sure about.",
            [Start("Choose a folder…", primary: false, ChooseFolderAsync), Start("Choose a file…", primary: false, ChooseFileAsync)]));
        _last.Body.Controls.AddRange([_lastTitle, _lastText]);
        stack.Controls.Add(_last);
        Controls.Add(stack);
        FitWidth(stack);
    }

    protected override void OnFit(int width)
    {
        _bar.Width = width - 48;
        _runWhere.MaximumSize = _lastText.MaximumSize = new Size(width - 48, 0);
        foreach (var c in Controls.OfType<FlowLayoutPanel>().SelectMany(f => f.Controls.OfType<Card>()))
            foreach (var l in c.Body.Controls.OfType<FlowLayoutPanel>().SelectMany(r => r.Controls.OfType<FlowLayoutPanel>()).SelectMany(r => r.Controls.OfType<Label>()))
                if (l.Font == Theme.Body) l.MaximumSize = new Size(width - 110, 0);
    }

    private FlatButton Start(string text, bool primary, Func<Task> action)
    {
        var b = new FlatButton(text, primary);
        b.Click += async (_, _) => await action();
        _startButtons.Add(b);
        return b;
    }

    private static Card Option(string glyph, string title, string description, FlatButton[] buttons)
    {
        var card = new Card();
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        text.Controls.Add(Lbl(title, Theme.H2));
        text.Controls.Add(Lbl(description, Theme.Body, Theme.Muted, 600));
        text.Controls.Add(Row(buttons));
        row.Controls.Add(Icon(glyph, Theme.Accent, 22f));
        row.Controls.Add(text);
        card.Body.Controls.Add(row);
        return card;
    }

    private async Task ChooseFolderAsync()
    {
        using var dlg = new FolderBrowserDialog { Description = "Choose a folder to scan", UseDescriptionForTitle = true, ShowNewFolderButton = false };
        if (dlg.ShowDialog(FindForm()) == DialogResult.OK) await CustomAsync(dlg.SelectedPath);
    }

    private async Task ChooseFileAsync()
    {
        using var dlg = new OpenFileDialog { Title = "Choose a file to scan", CheckFileExists = true, Multiselect = true };
        if (dlg.ShowDialog(FindForm()) == DialogResult.OK) await CustomAsync(dlg.FileNames);
    }

    private async Task CustomAsync(params string[] paths)
    {
        var r = await AgentClient.CustomScanAsync(paths);
        if (!r.Bool("ok"))
            MessageBox.Show(FindForm(), r.Str("message") ?? "Couldn't start the scan.", "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        await _tray.RefreshAsync();
    }

    public override void Render(JsonObject s)
    {
        var running = s.Bool("scan_running");
        var canScan = s.Bool("ok") && s.Bool("protected") && !running;
        foreach (var b in _startButtons) b.Enabled = canScan;
        _expired.Visible = s.Bool("ok") && !s.Bool("protected");

        _running.Visible = running;
        if (running && s["scan_progress"] is JsonObject p)
        {
            var index = (int)(p.Long("index") ?? 0);
            var count = (int)(p.Long("count") ?? 1);
            _runTitle.Text = $"{Theme.ScanName(p.Str("type"))} in progress";
            _runWhere.Text = $"Checking {p.Str("location")}";
            if (count > 1)
            {
                _bar.Style = ProgressBarStyle.Continuous;
                _bar.Maximum = count;
                _bar.Value = Math.Clamp(index, 0, count);
            }
            else _bar.Style = ProgressBarStyle.Marquee;
            var elapsed = DateTimeOffset.UtcNow - (p.Date("started_at") ?? DateTimeOffset.UtcNow);
            _runTime.Text = (count > 1 ? $"Location {index + 1} of {count} · " : "") + $"Running for {Theme.Duration(elapsed)}. You can close this window; the scan continues.";
        }

        var last = s["last_scan_result"] as JsonObject;
        _last.Visible = last is not null;
        if (last is not null)
        {
            var threats = last.Long("threats") ?? 0;
            var quarantined = last.Long("quarantined") ?? 0;
            _lastTitle.Text = $"Last scan: {Theme.ScanName(last.Str("type"))}, {Theme.When(last.Date("finished_at"))}";
            _lastText.Text = $"{Theme.Number(last.Long("objects") ?? 0)} files checked. " + (threats == 0
                ? "No threats found."
                : $"{threats} threat{(threats == 1 ? "" : "s")} found, {quarantined} moved to quarantine. " +
                  (threats > quarantined ? "Check History for the ones that need your decision." : ""))
                + ((last.Long("errors") ?? 0) > 0 ? $" {last.Long("errors")} files couldn't be read (usually because Windows had them locked)." : "");
            _lastTitle.ForeColor = threats > 0 ? Theme.Amber : Theme.Text;
        }
    }
}
