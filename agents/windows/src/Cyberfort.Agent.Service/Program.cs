using System.Runtime.Versioning;
using Cyberfort.Agent.Core.Backend;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Service;

[assembly: SupportedOSPlatform("windows")]

// Command-line modes (run elevated):
//   CyberfortAgent.exe                         run as the Windows service "CyberfortSvc"
//   CyberfortAgent.exe enroll --token <token>  enrol this device with the backend (one-time)
//   CyberfortAgent.exe scan <path>             on-demand scan from the console
//   CyberfortAgent.exe quarantine list | restore <id>
//   CyberfortAgent.exe licence <key>           activate a licence key (consumer edition)

// Content root = install folder: a Windows service starts in System32, where appsettings.json is not found.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args.Length > 0 && args[0] is "enroll" or "scan" or "quarantine" or "licence" or "web-protection" or "firewall" ? [] : args,
    ContentRootPath = AppContext.BaseDirectory,
});
// Consumer builds ship consumer.json (backend URL, content keys, ConsumerMode) next to appsettings.json.
builder.Configuration.AddJsonFile("consumer.json", optional: true, reloadOnChange: false);
builder.Services.AddWindowsService(o => o.ServiceName = "CyberfortSvc");
// The Windows event log is best effort: if the event source cannot be registered or opened (access denied),
// the service must still start, so fall back to the other logging providers instead of failing at startup.
const string eventSource = "CyberfortAgent";
builder.Services.Configure<Microsoft.Extensions.Logging.EventLog.EventLogSettings>(s => s.SourceName = eventSource);
if (!EventSourceUsable(eventSource))
{
    builder.Logging.ClearProviders();
    builder.Logging.AddConsole();
}
builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
builder.Services.AddSingleton<AgentRuntime>();
builder.Services.AddHostedService<SyncWorker>();
builder.Services.AddHostedService<ScheduledScanWorker>();
builder.Services.AddHostedService<RealtimeWorker>();
builder.Services.AddHostedService<PipeServerWorker>();
builder.Services.AddHostedService<WebProtectionWorker>();
builder.Services.AddHostedService<RansomwareWorker>();
builder.Services.AddHostedService<NetworkWorker>();
builder.Services.AddHostedService<PrivacyWorker>();
builder.Services.AddHostedService<BehaviourWorker>();
using var host = builder.Build();

if (args.Length == 0 || args[0].StartsWith('-'))
{
    await host.RunAsync();
    return 0;
}

// Uninstall / support: remove the firewall rules CYBERFORT added (block rules the user asked for).
if (args is ["firewall", "remove"])
{
    try
    {
        Console.WriteLine($"Removed {Cyberfort.Agent.Core.Network.WindowsFirewall.RemoveAll()} CYBERFORT firewall rules.");
        return 0;
    }
    catch (System.Runtime.InteropServices.COMException e)
    {
        Console.Error.WriteLine($"Couldn't remove CYBERFORT firewall rules: {e.Message}");
        return 1;
    }
}

// Uninstall / support: take the CYBERFORT section out of the hosts file (no runtime or keys needed).
if (args is ["web-protection", "remove"])
{
    var hosts = Cyberfort.Agent.Core.WebProtection.HostsFile.DefaultPath;
    if (File.Exists(hosts))
    {
        try
        {
            var text = File.ReadAllText(hosts);
            var cleaned = Cyberfort.Agent.Core.WebProtection.HostsFile.Remove(text);
            if (cleaned != text) Cyberfort.Agent.Core.WebProtection.HostsFile.Write(hosts, cleaned);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Could not clean the hosts file: {e.Message}");
            return 1;
        }
    }
    Console.WriteLine("Web protection entries removed from the hosts file");
    return 0;
}

var rt = host.Services.GetRequiredService<AgentRuntime>();
switch (args)
{
    case ["enroll", "--token", var token]:
        if (rt.Backend is null) { Console.Error.WriteLine("Agent:BackendUrl is not configured"); return 2; }
        var os = Cyberfort.Agent.Core.Status.OsInfo.Read();
        var creds = await rt.Backend.EnrollAsync(new EnrollRequest(token, "windows", Environment.MachineName, os.Name,
            os.Version, os.DisplayVersion, System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            typeof(AgentOptions).Assembly.GetName().Version?.ToString() ?? "0.0.0",
            DevicePublicKey: rt.EnrolmentKey().PublicKeySpki()));
        rt.SaveCredentials(creds);
        rt.MarkKeyBound();
        Console.WriteLine($"Enrolled as device {creds.DeviceId} (key: {(rt.EnrolmentKey().HardwareBacked ? "TPM" : "software CNG, no TPM available")})");
        return 0;
    case ["licence", var key]:
        if (rt.Backend is null || rt.Credentials() is null) { Console.Error.WriteLine("This computer is not registered yet"); return 2; }
        var ent = await rt.Backend.ActivateLicenceAsync(key);
        rt.SaveEntitlement(ent);
        Console.WriteLine($"Licence active ({ent.State}, key ending {ent.LicenceHint})");
        return 0;
    case ["scan", var path]:
        var outcome = rt.Scanner.Scan(ScanType.Custom, [path]);
        Console.WriteLine($"{outcome.Report.ObjectsScanned} objects scanned, {outcome.Actions.Count} detections");
        foreach (var a in outcome.Actions)
            Console.WriteLine($"  {a.Result.Verdict}: {a.Result.Path} — {a.Result.Primary?.ThreatName} [{a.ActionTaken}]");
        foreach (var e in outcome.Report.Results.Where(r => r.Error is not null))
            Console.WriteLine($"  error: {e.Path}: {e.Error}");
        return outcome.Actions.Count > 0 ? 1 : 0;
    case ["quarantine", "list"]:
        foreach (var q in rt.Vault.List()) Console.WriteLine($"{q.Id}  {q.QuarantinedAt:u}  {q.ThreatName}  {q.OriginalPath}");
        return 0;
    case ["quarantine", "restore", var id]:
        Console.WriteLine($"Restored to {rt.Vault.Restore(id)}");
        return 0;
    default:
        Console.Error.WriteLine("Unknown command");
        return 2;
}

static bool EventSourceUsable(string source)
{
    try
    {
        if (!System.Diagnostics.EventLog.SourceExists(source))
            System.Diagnostics.EventLog.CreateEventSource(source, "Application");
        return true;
    }
    catch (Exception)
    {
        return false;
    }
}
