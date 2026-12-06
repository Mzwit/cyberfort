namespace Cyberfort.Tray;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        // One tray icon per signed-in user session.
        using var single = new Mutex(true, @"Local\CyberfortTray.v1", out var first);
        if (!first)
        {
            AgentClient.SignalOpen();
            return;
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new TrayContext(showWindow: args.Contains("--show", StringComparer.OrdinalIgnoreCase)));
    }
}
