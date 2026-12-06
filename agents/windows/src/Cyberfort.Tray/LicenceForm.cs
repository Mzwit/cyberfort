namespace Cyberfort.Tray;

/// <summary>Enter and activate a licence key.</summary>
internal sealed class LicenceForm : Form
{
    private readonly TextBox _key = new() { Width = 380, Font = new Font("Consolas", 11f), CharacterCasing = CharacterCasing.Upper, PlaceholderText = "CF-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" };
    private readonly Label _result = new() { AutoSize = true, MaximumSize = new Size(400, 0), Margin = new Padding(0, 8, 0, 0) };
    private readonly Button _activate = new() { Text = "Activate", AutoSize = true, FlatStyle = FlatStyle.System };

    public LicenceForm(string? buyUrl)
    {
        Text = "Enter licence key";
        Font = new Font("Segoe UI", 9.5f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(20);
        BackColor = Color.White;
        var layout = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        layout.Controls.Add(new Label { Text = "Paste the licence key from your purchase email:", AutoSize = true, Margin = new Padding(0, 0, 0, 8) });
        layout.Controls.Add(_key);
        var buttons = new FlowLayoutPanel { AutoSize = true, Margin = new Padding(0, 12, 0, 0) };
        var cancel = new Button { Text = "Cancel", AutoSize = true, FlatStyle = FlatStyle.System, DialogResult = DialogResult.Cancel };
        buttons.Controls.AddRange([_activate, cancel]);
        if (!string.IsNullOrEmpty(buyUrl))
        {
            var buy = new LinkLabel { Text = "Don't have a key? Buy a licence", AutoSize = true, Margin = new Padding(12, 8, 0, 0) };
            buy.LinkClicked += (_, _) => TrayContext.OpenUrl(buyUrl);
            buttons.Controls.Add(buy);
        }
        layout.Controls.Add(buttons);
        layout.Controls.Add(_result);
        Controls.Add(layout);
        AcceptButton = _activate;
        CancelButton = cancel;
        _activate.Click += async (_, _) => await ActivateAsync();
    }

    private async Task ActivateAsync()
    {
        var key = _key.Text.Trim();
        if (key.Length < 10)
        {
            Show("Please paste the whole key, for example CF-AB12C-…", false);
            return;
        }
        _activate.Enabled = false;
        Show("Activating…", true);
        var r = await AgentClient.ActivateAsync(key);
        _activate.Enabled = true;
        Show(r.Str("message") ?? (r.Bool("ok") ? "Activated." : "Activation failed."), r.Bool("ok"));
        if (r.Bool("ok"))
        {
            await Task.Delay(1200);
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    private void Show(string text, bool ok)
    {
        _result.Text = text;
        _result.ForeColor = ok ? Color.FromArgb(21, 128, 61) : Icons.Red;
    }
}
