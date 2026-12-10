using System.Globalization;
using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

/// <summary>Trial or licence details, enter a key, buy a licence.</summary>
internal sealed class LicencePage : Page
{
    private readonly TrayContext _tray;
    private readonly Label _state = Lbl("", Theme.H1), _detail = Lbl("", Theme.Body, Theme.Muted, 640);
    private readonly TableLayoutPanel _facts = new() { ColumnCount = 2, AutoSize = true, Margin = new Padding(0, 10, 0, 6) };
    private readonly FlatButton _enter = new("Enter licence key", primary: true), _buy = new("Buy a licence");
    private readonly Label _price = Lbl("", Theme.Body, Theme.Muted, 640);

    public override string Title => "Licence";

    public LicencePage(TrayContext tray)
    {
        _tray = tray;
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var card = new Card();
        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        card.Body.Controls.AddRange([_state, _detail, _facts, Row(_enter, _buy)]);
        _enter.Click += (_, _) => _tray.ShowLicence();
        _buy.Click += (_, _) => TrayContext.OpenUrl(_tray.Status.Str("buy_url"));

        var how = new Card();
        how.Body.Controls.Add(Lbl("How licences work", Theme.H2));
        how.Body.Controls.Add(Lbl(
            "1. Buy a licence on the CYBERFORT website.\n" +
            "2. You'll receive a licence key by email (it looks like CF-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX).\n" +
            "3. Click Enter licence key above and paste it. Protection stays on with no reinstall.\n\n" +
            "Moving to a new PC? Install CYBERFORT there and enter the same key. A seat that hasn't been used for a week is freed automatically.",
            Theme.Body, Theme.Text, 640));
        how.Body.Controls.Add(_price);
        stack.Controls.AddRange([card, how]);
        Controls.Add(stack);
        FitWidth(stack);
    }

    protected override void OnFit(int width)
    {
        foreach (var l in Controls.OfType<FlowLayoutPanel>().SelectMany(f => f.Controls.OfType<Card>()).SelectMany(c => c.Body.Controls.OfType<Label>()))
            l.MaximumSize = new Size(width - 48, 0);
    }

    public override void Render(JsonObject s)
    {
        var state = s.Str("state");
        var days = s.Long("days_left") ?? 0;
        string Date(string k) => s.Date(k)?.ToLocalTime().ToString("d MMMM yyyy", CultureInfo.CurrentCulture) ?? "—";
        (_state.Text, _state.ForeColor, _detail.Text) = state switch
        {
            "licensed" => ("Licensed", Theme.Green, "Thank you for buying CYBERFORT. All protection features are on."),
            "trial" => ($"Free trial: {days} day{(days == 1 ? "" : "s")} left", days <= 3 ? Theme.Amber : Theme.Accent,
                $"Everything is unlocked until {Date("trial_ends_at")}. After that, real-time protection, scans and updates pause until you enter a licence key."),
            "expired" => ("No active licence", Theme.Red, "Your trial or licence has ended, so protection is paused. Enter a licence key to turn it back on."),
            "managed" => ("Managed by your organisation", Theme.Text, "Your IT administrator looks after this computer's licence."),
            _ => ("Service not running", Theme.Red, "Restart your computer to see your licence details."),
        };
        _facts.SuspendLayout();
        ClearAndDispose(_facts);
        void Fact(string k, string v)
        {
            _facts.Controls.Add(new Label { Text = k, AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 3, 0, 3) });
            _facts.Controls.Add(new Label { Text = v, AutoSize = true, ForeColor = Theme.Text, Margin = new Padding(0, 3, 0, 3) });
        }
        if (state == "licensed")
        {
            Fact("Licence key", $"…{s.Str("licence_hint")}");
            Fact("Valid until", s.Date("licence_expires_at") is null ? "No end date" : Date("licence_expires_at"));
        }
        else if (state == "trial") Fact("Trial ends", Date("trial_ends_at"));
        _facts.ResumeLayout();
        _enter.Visible = state is "trial" or "expired" or "licensed";
        _enter.Text = state == "licensed" ? "Enter a different key" : "Enter licence key";
        _enter.Primary = state != "licensed";
        _buy.Visible = !string.IsNullOrEmpty(s.Str("buy_url")) && state is "trial" or "expired";
        _price.Text = string.IsNullOrEmpty(s.Str("site_url")) ? "" : $"Prices and payment options: {s.Str("site_url")}/#pricing";
    }
}

/// <summary>Versions, links and support.</summary>
internal sealed class HelpPage : Page
{
    private readonly TableLayoutPanel _facts = new() { ColumnCount = 2, AutoSize = true, Margin = new Padding(0, 6, 0, 6) };
    private readonly FlowLayoutPanel _links = new() { AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
    private string? _site;

    public override string Title => "Help & about";

    public HelpPage()
    {
        Padding = new Padding(0, 0, 10, 0);
        var stack = Stack();
        var about = new Card();
        about.Body.Controls.Add(Lbl("CYBERFORT Antivirus", Theme.H2));
        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 190));
        _facts.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        about.Body.Controls.Add(_facts);

        var help = new Card();
        help.Body.Controls.Add(Lbl("Need help?", Theme.H2));
        help.Body.Controls.Add(Lbl(
            "• A file you trust was quarantined: open Quarantine, select it and choose Restore.\n" +
            "• Something is flagged every scan: add it under Settings → Exclusions.\n" +
            "• \"Connecting…\" for a long time: check your internet connection, then click Check for updates now in Settings.\n" +
            "• Anything else: use the links below to reach us.",
            Theme.Body, Theme.Text, 640));
        help.Body.Controls.Add(_links);
        foreach (var (text, path) in new[] { ("Website", "/"), ("Frequently asked questions", "/#faq"), ("Terms", "/terms"), ("Privacy", "/privacy") })
        {
            var b = new FlatButton(text);
            b.Click += (_, _) => { if (_site is not null) TrayContext.OpenUrl(_site + path); };
            _links.Controls.Add(b);
        }
        stack.Controls.AddRange([about, help]);
        Controls.Add(stack);
        FitWidth(stack);
    }

    public override void Render(JsonObject s)
    {
        _site = s.Str("site_url") is { Length: > 0 } u ? u : null;
        _links.Visible = _site is not null;
        _facts.SuspendLayout();
        ClearAndDispose(_facts);
        void Fact(string k, string? v)
        {
            _facts.Controls.Add(new Label { Text = k, AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 3, 0, 3) });
            _facts.Controls.Add(new Label { Text = v ?? "—", AutoSize = true, ForeColor = Theme.Text, Margin = new Padding(0, 3, 0, 3) });
        }
        Fact("App version", s.Str("agent_version"));
        Fact("Scan engine", s.Str("engine_version"));
        if (s["content"] is JsonObject c)
            foreach (var (k, v) in c)
                Fact(k switch { "yara" => "Detection rules", "signatures" => "Malware signatures", "ml_model" => "AI model", _ => k },
                    $"{v} ({Theme.When(HomePage.ContentTime(v?.GetValue<long>() ?? 0))})");
        Fact("Connected to server", s.Bool("registered") ? $"Yes, last contact {Theme.When(s.Date("last_sync_at")).ToLower(CultureInfo.CurrentCulture)}" : "Not yet");
        _facts.ResumeLayout();
    }
}
