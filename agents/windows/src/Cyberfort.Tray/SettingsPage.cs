using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Cyberfort.Tray;

/// <summary>Real-time protection, scheduled scans, exclusions, notifications and updates.</summary>
internal sealed class SettingsPage : Page
{
    private readonly CheckBox _realtime = Check("Real-time protection");
    private readonly CheckBox _scheduled = Check("Scheduled scans");
    private readonly CheckBox _web = Check("Web protection");
    private readonly Label _webText = Lbl("", Theme.Small, Theme.Muted, 600);
    private readonly CheckBox _ransom = Check("Ransomware protection");
    private readonly CheckBox _behaviour = Check("Threat defence (behaviour monitoring)");
    private readonly Label _scheduleText = Lbl("", Theme.Small, Theme.Muted, 600);
    private readonly ListBox _exclusions = new() { Height = 130, Width = 600, BorderStyle = BorderStyle.FixedSingle, IntegralHeight = false, Margin = new Padding(0, 4, 0, 8) };
    private readonly CheckBox _notify = Check("Show notifications");
    private readonly FlatButton _save = new("Save changes", primary: true), _undo = new("Undo");
    private readonly Label _saveNote = Lbl("", Theme.Small, Theme.Muted);
    private readonly Label _updatesText = Lbl("", Theme.Body, Theme.Text, 600);
    private readonly FlatButton _updateNow = new("Check for updates now");
    private JsonObject? _server;
    private bool _dirty;

    public override string Title => "Settings";

    public SettingsPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();

        var protection = new Card();
        protection.Body.Controls.Add(Lbl("Protection", Theme.H2));
        protection.Body.Controls.Add(_realtime);
        protection.Body.Controls.Add(Lbl("Checks new and changed files as soon as they appear, plus USB drives when you plug them in. Keep this on.", Theme.Body, Theme.Muted, 600));
        protection.Body.Controls.Add(_scheduled);
        protection.Body.Controls.Add(_scheduleText);
        protection.Body.Controls.Add(_web);
        protection.Body.Controls.Add(Lbl("Stops every browser and app from opening sites known to spread malware or steal passwords (phishing). The list updates daily.", Theme.Body, Theme.Muted, 600));
        protection.Body.Controls.Add(_webText);
        protection.Body.Controls.Add(_behaviour);
        protection.Body.Controls.Add(Lbl("Watches what programs do as they start and stops ones that delete your Windows backups. Catches attacks that no file signature knows yet.", Theme.Body, Theme.Muted, 600));
        protection.Body.Controls.Add(_ransom);
        protection.Body.Controls.Add(Lbl("Keeps safe copies of documents and photos in your Documents, Desktop and Pictures folders and warns you if a program starts encrypting them, so you can restore them.", Theme.Body, Theme.Muted, 600));

        var exclusions = new Card();
        exclusions.Body.Controls.Add(Lbl("Exclusions", Theme.H2));
        exclusions.Body.Controls.Add(Lbl("CYBERFORT skips these files and folders. Only add things you trust, such as a developer folder or a game that is wrongly flagged.", Theme.Body, Theme.Muted, 600));
        exclusions.Body.Controls.Add(_exclusions);
        var addFolder = new FlatButton("Add folder…");
        var addFile = new FlatButton("Add file…");
        var remove = new FlatButton("Remove");
        exclusions.Body.Controls.Add(Row(addFolder, addFile, remove));
        addFolder.Click += (_, _) =>
        {
            using var d = new FolderBrowserDialog { Description = "Choose a folder to exclude", UseDescriptionForTitle = true };
            if (d.ShowDialog(FindForm()) == DialogResult.OK) AddExclusion(d.SelectedPath);
        };
        addFile.Click += (_, _) =>
        {
            using var d = new OpenFileDialog { Title = "Choose a file to exclude", CheckFileExists = true };
            if (d.ShowDialog(FindForm()) == DialogResult.OK) AddExclusion(d.FileName);
        };
        remove.Click += (_, _) =>
        {
            if (_exclusions.SelectedItem is string s) { _exclusions.Items.Remove(s); Changed(); }
        };

        var notifications = new Card();
        notifications.Body.Controls.Add(Lbl("Notifications", Theme.H2));
        notifications.Body.Controls.Add(_notify);
        notifications.Body.Controls.Add(Lbl("Pop-ups when a threat is found, and a reminder before your trial or licence ends. This setting is just for you.", Theme.Body, Theme.Muted, 600));
        _notify.Checked = Prefs.Notifications;
        _notify.CheckedChanged += (_, _) => Prefs.Notifications = _notify.Checked;

        var updates = new Card();
        updates.Body.Controls.Add(Lbl("Updates", Theme.H2));
        updates.Body.Controls.Add(_updatesText);
        updates.Body.Controls.Add(Row(_updateNow));
        _updateNow.Click += async (_, _) =>
        {
            _updateNow.Enabled = false;
            var r = await AgentClient.UpdateNowAsync();
            _updatesText.Text = r.Str("message") ?? "";
            await Task.Delay(3000);
            _updateNow.Enabled = true;
        };

        var save = new Card();
        save.Body.Controls.Add(Row(_save, _undo));
        save.Body.Controls.Add(_saveNote);
        _saveNote.Text = "Turning protection off or adding exclusions needs administrator approval.";
        _save.Click += async (_, _) => await SaveAsync();
        _undo.Click += (_, _) => { _dirty = false; LoadSettings(); };

        stack.Controls.AddRange([protection, exclusions, notifications, updates, save]);
        Controls.Add(stack);
        FitWidth(stack);
        _realtime.CheckedChanged += (_, _) => Changed();
        _scheduled.CheckedChanged += (_, _) => Changed();
        _web.CheckedChanged += (_, _) => Changed();
        _ransom.CheckedChanged += (_, _) => Changed();
        _behaviour.CheckedChanged += (_, _) => Changed();
        Changed(reset: true);
    }

    private static CheckBox Check(string text) => new()
    {
        Text = text, AutoSize = true, Font = Theme.Bold, ForeColor = Theme.Text, Margin = new Padding(0, 8, 0, 2), Cursor = Cursors.Hand,
    };

    protected override void OnFit(int width) => _exclusions.Width = width - 40;

    private void AddExclusion(string path)
    {
        if (!_exclusions.Items.Cast<string>().Contains(path, StringComparer.OrdinalIgnoreCase)) _exclusions.Items.Add(path);
        Changed();
    }

    private bool _loading;

    private void Changed(bool reset = false)
    {
        if (_loading) return;
        _dirty = !reset;
        _save.Enabled = _undo.Enabled = _dirty;
    }

    public override void Render(JsonObject s)
    {
        _server = s["settings"] as JsonObject;
        if (!_dirty) LoadSettings();
        if (s["web_protection"] is JsonObject w)
        {
            var n = w.Long("blocked_sites") ?? 0;
            _webText.Text = w.Str("error") ?? (!w.Bool("enabled") ? "Off. Dangerous sites are not blocked."
                : w["list_version"] is null ? "Waiting for the first list of dangerous sites from the CYBERFORT server."
                : w.Bool("active") ? $"On: {Theme.Number(n)} dangerous sites blocked."
                : "Paused: your trial or licence has ended.");
            _webText.ForeColor = w.Str("error") is not null ? Theme.Red : w.Bool("active") ? Theme.Green : Theme.Muted;
        }
        var err = s.Str("last_sync_error");
        var content = s["content"] as JsonObject;
        var rules = content is null ? "" : string.Join(", ", content.Select(kv =>
            $"{(kv.Key == "yara" ? "detection rules" : kv.Key == "signatures" ? "malware signatures" : kv.Key)} from {Theme.When(HomePage.ContentTime(kv.Value?.GetValue<long>() ?? 0))}"));
        if (_updateNow.Enabled)
            _updatesText.Text = (rules.Length > 0 ? $"Installed: {rules}. " : "No rules downloaded yet. ")
                + $"Last checked {Theme.When(s.Date("last_update_check_at")).ToLower(CultureInfo.CurrentCulture)}. "
                + (err ?? "CYBERFORT checks for new rules every few hours.");
        _updateNow.Visible = s.Bool("registered");
    }

    private void LoadSettings()
    {
        if (_server is null) return;
        _loading = true;
        _realtime.Checked = _server["realtime"]?.GetValue<bool>() ?? true;
        _scheduled.Checked = _server["scheduled_scans"]?.GetValue<bool>() ?? true;
        _web.Checked = _server["web_protection"]?.GetValue<bool>() ?? true;
        _ransom.Checked = _server["ransomware_protection"]?.GetValue<bool>() ?? true;
        _behaviour.Checked = _server["behaviour_monitoring"]?.GetValue<bool>() ?? true;
        _scheduleText.Text = $"{Describe(_server.Str("quick_scan_cron"), "Quick scan")}. {Describe(_server.Str("full_scan_cron"), "Full scan")}. Missed scans run when your PC is next on.";
        var selected = _exclusions.SelectedItem;
        _exclusions.BeginUpdate();
        _exclusions.Items.Clear();
        if (_server["exclusions"] is JsonArray arr)
            foreach (var x in arr) if (x?.GetValue<string>() is { } v) _exclusions.Items.Add(v);
        if (selected is not null && _exclusions.Items.Contains(selected)) _exclusions.SelectedItem = selected;
        _exclusions.EndUpdate();
        _loading = false;
        Changed(reset: true);
    }

    /// <summary>"0 12 * * *" → "Quick scan every day at 12:00"; "0 3 * * 0" → "Full scan every Sunday at 03:00".</summary>
    internal static string Describe(string? cron, string name)
    {
        var p = (cron ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (p.Length != 5 || !int.TryParse(p[0], out var m) || !int.TryParse(p[1], out var h)) return $"{name} on a custom schedule";
        var time = new TimeOnly(h % 24, m % 60).ToString("HH:mm", CultureInfo.CurrentCulture);
        if (p[4] == "*") return $"{name} every day at {time}";
        return int.TryParse(p[4], out var dow) && dow is >= 0 and <= 7
            ? $"{name} every {CultureInfo.CurrentCulture.DateTimeFormat.GetDayName((DayOfWeek)(dow % 7))} at {time}"
            : $"{name} on a custom schedule at {time}";
    }

    private async Task SaveAsync()
    {
        _save.Enabled = false;
        var req = new JsonObject
        {
            ["cmd"] = "settings_set",
            ["realtime"] = _realtime.Checked,
            ["scheduled_scans"] = _scheduled.Checked,
            ["web_protection"] = _web.Checked,
            ["ransomware_protection"] = _ransom.Checked,
            ["behaviour_monitoring"] = _behaviour.Checked,
            ["exclusions"] = new JsonArray([.. _exclusions.Items.Cast<string>().Select(x => (JsonNode?)JsonValue.Create(x))]),
        };
        var r = await AgentClient.SendWithElevationAsync(req);
        if (!r.Bool("elevated") && r.Str("message") is { } m)
            MessageBox.Show(FindForm(), m, "CYBERFORT", MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        if (r.Bool("ok")) _dirty = false;
        _save.Enabled = _dirty;
    }
}

/// <summary>Per-user app preferences (HKCU), separate from the protection settings kept by the service.</summary>
internal static class Prefs
{
    private const string Key = @"Software\CYBERFORT";

    public static bool Notifications
    {
        get => Registry.CurrentUser.OpenSubKey(Key)?.GetValue("Notifications") is not int v || v != 0;
        set
        {
            using var k = Registry.CurrentUser.CreateSubKey(Key);
            k.SetValue("Notifications", value ? 1 : 0, RegistryValueKind.DWord);
        }
    }
}
