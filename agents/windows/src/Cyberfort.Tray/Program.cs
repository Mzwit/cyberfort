using System.Text;
using System.Text.Json.Nodes;

namespace Cyberfort.Tray;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        // Elevated helper: started by the app (with a UAC prompt) to make one admin-only change, then exits.
        if (args is ["--admin", var payload]) return RunAdmin(payload);
        // CI: check the Safe Browser's separate desktop works on this Windows (exit code 0 = OK).
        if (args is ["--safe-browser-selftest"]) return SafeBrowser.SelfTest();
        // Documentation/CI: open the window against the running service, save each page as PNG, exit.
        if (args is ["--screenshots", var outDir])
        {
            var ctx = new TrayContext(showWindow: false);
            var done = false;
            var timer = new System.Windows.Forms.Timer { Interval = 300 };
            timer.Tick += async (_, _) =>
            {
                if (done) return;
                done = true;
                timer.Stop();
                try { await ctx.CaptureAsync(outDir); }
                finally { ctx.ExitThread(); }
            };
            timer.Start();
            Application.Run(ctx);
            return 0;
        }

        // One tray icon per signed-in user session.
        using var single = new Mutex(true, @"Local\CyberfortTray.v1", out var first);
        if (!first)
        {
            AgentClient.SignalOpen();
            return 0;
        }
        Application.Run(new TrayContext(showWindow: args.Contains("--show", StringComparer.OrdinalIgnoreCase)));
        return 0;
    }

    private static int RunAdmin(string payload)
    {
        JsonObject? req;
        try { req = JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload))) as JsonObject; }
        catch (Exception e) when (e is FormatException or System.Text.Json.JsonException) { req = null; }
        var cmd = req?["cmd"]?.GetValue<string>();
        if (req is null || cmd is null || !AgentClient.AdminCommands.Contains(cmd)) return 2;
        var r = AgentClient.SendAsync(req, 30000).GetAwaiter().GetResult();
        MessageBox.Show(r.Str("message") ?? (r.Bool("ok") ? "Done." : "The change wasn't made."), "CYBERFORT",
            MessageBoxButtons.OK, r.Bool("ok") ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        return r.Bool("ok") ? 0 : 1;
    }
}
