using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Privacy;
using Microsoft.Win32;

namespace Cyberfort.Tray;

/// <summary>
/// Webcam and microphone protection: who is using them now, who used them this week, and the Windows
/// switches that block them for desktop apps. CYBERFORT tells you within seconds when an app turns
/// either on.
/// </summary>
internal sealed class PrivacyPage : Page
{
    private readonly Label _headIcon = Icon(Theme.G.Camera, Theme.Green, 30f);
    private readonly Label _head = Lbl("", Theme.Big);
    private readonly Label _sub = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly ListView _list = Lists.Make(("App", 200), ("Device", 100), ("Status", 160), ("Location", 300));
    private readonly Label _empty = Lbl("No app has used your camera or microphone in the last 7 days.", Theme.Body, Theme.Muted, 640);
    private readonly CheckBox _blockCam = Check("Block the camera for desktop apps");
    private readonly CheckBox _blockMic = Check("Block the microphone for desktop apps");
    private readonly CheckBox _notify = Check("Tell me when an app turns on my camera or microphone");
    private string _listKey = "";
    private bool _loading;

    public override string Title => "Webcam & mic";

    public PrivacyPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var summary = new Card();
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        var text = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        text.Controls.AddRange([_head, _sub]);
        head.Controls.AddRange([_headIcon, text]);
        summary.Body.Controls.Add(head);

        var activity = new Card();
        activity.Body.Controls.Add(Lbl("Camera and microphone activity", Theme.H2));
        activity.Body.Controls.AddRange([_empty, _list]);

        var controls = new Card();
        controls.Body.Controls.Add(Lbl("Controls", Theme.H2));
        controls.Body.Controls.Add(_notify);
        controls.Body.Controls.Add(_blockCam);
        controls.Body.Controls.Add(_blockMic);
        controls.Body.Controls.Add(Lbl("Blocking applies to your Windows account and stops every desktop program (Zoom, Teams, browsers and anything unknown) from using the device " +
            "until you allow it again; Store apps keep their own switches in Windows Settings > Privacy & security. Windows has no switch for one desktop program at a time.",
            Theme.Small, Theme.Muted, 600));
        stack.Controls.AddRange([summary, activity, controls]);
        Controls.Add(stack);
        FitWidth(stack);

        _notify.Checked = PrivacyPrefs.Notify;
        _notify.CheckedChanged += (_, _) => PrivacyPrefs.Notify = _notify.Checked;
        _blockCam.CheckedChanged += (_, _) => SetBlocked(CapabilityAccess.Webcam, _blockCam);
        _blockMic.CheckedChanged += (_, _) => SetBlocked(CapabilityAccess.Microphone, _blockMic);
        LoadSwitches();
    }

    private static CheckBox Check(string text) => new()
    {
        Text = text, AutoSize = true, Font = Theme.Bold, ForeColor = Theme.Text, Margin = new Padding(0, 8, 0, 2), Cursor = Cursors.Hand,
    };

    private void LoadSwitches()
    {
        _loading = true;
        _blockCam.Checked = CapabilityAccess.DesktopAppsBlocked(Registry.CurrentUser, CapabilityAccess.Webcam);
        _blockMic.Checked = CapabilityAccess.DesktopAppsBlocked(Registry.CurrentUser, CapabilityAccess.Microphone);
        _loading = false;
    }

    private void SetBlocked(string cap, CheckBox box)
    {
        if (_loading) return;
        try
        {
            CapabilityAccess.SetDesktopAppsBlocked(Registry.CurrentUser, cap, box.Checked);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            MessageBox.Show(FindForm(), $"Windows didn't allow the change: {e.Message}", "CYBERFORT", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            LoadSwitches();
        }
    }

    protected override void OnFit(int width)
    {
        _list.Width = width - 40;
        _list.Height = Math.Max(160, Height - 470);
        _sub.MaximumSize = new Size(width - 110, 0);
    }

    public override Task OnShownAsync()
    {
        LoadSwitches();
        return Task.CompletedTask;
    }

    public override void Render(JsonObject s)
    {
        var p = s["privacy"] as JsonObject;
        var inUse = (p?["in_use"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        var recent = (p?["recent"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        if (!s.Bool("ok"))
            Head(Theme.G.Warning, Theme.Muted, "Can't check right now", s.Str("message") ?? "The CYBERFORT service is not running.");
        else if (p is null)
            Head(Theme.G.Sync, Theme.Muted, "Checking…", "This takes a couple of seconds.");
        else if (inUse.Count > 0)
            Head(Theme.G.Camera, Theme.Amber, $"In use by {string.Join(", ", inUse.Select(a => $"{a.Str("name")} ({Device(a)})").Distinct())}",
                "If you didn't start this, close the app, or block the device below, then run a full scan.");
        else
            Head(Theme.G.Camera, Theme.Green, "Camera and microphone are not in use",
                "CYBERFORT checks every 2 seconds which apps use your camera and microphone, and tells you when one turns them on.");

        var key = string.Join("|", recent.Select(a => $"{a.Str("app")}{a.Str("capability")}{a.Bool("in_use")}{a.Str("last_start")}"));
        if (key == _listKey) return;
        _listKey = key;
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var a in recent)
        {
            var status = a.Bool("in_use") ? "In use now" : $"Used {Theme.When(a.Date("last_start")).ToLowerInvariant()}";
            _list.Items.Add(new ListViewItem([a.Str("name") ?? "", Device(a), status, a.Bool("packaged") ? "Microsoft Store app" : a.Str("app") ?? ""])
            {
                ForeColor = a.Bool("in_use") ? Theme.Amber : Theme.Text, ToolTipText = a.Str("app"),
            });
        }
        _list.EndUpdate();
        _list.Visible = recent.Count > 0;
        _empty.Visible = recent.Count == 0;
    }

    internal static string Device(JsonObject a) => a.Str("capability") == CapabilityAccess.Webcam ? "Camera" : "Microphone";

    private void Head(string glyph, Color color, string title, string sub)
    {
        _headIcon.Text = glyph;
        _headIcon.ForeColor = color;
        _head.Text = title;
        _sub.Text = sub;
    }
}

internal static class PrivacyPrefs
{
    private const string Key = @"Software\CYBERFORT";

    public static bool Notify
    {
        get => Registry.CurrentUser.OpenSubKey(Key)?.GetValue("PrivacyNotifications") is not int v || v != 0;
        set
        {
            using var k = Registry.CurrentUser.CreateSubKey(Key);
            k.SetValue("PrivacyNotifications", value ? 1 : 0, RegistryValueKind.DWord);
        }
    }
}
