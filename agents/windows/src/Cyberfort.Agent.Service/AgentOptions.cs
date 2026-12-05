namespace Cyberfort.Agent.Service;

public sealed class AgentOptions
{
    /// <summary>Backend base URL, e.g. https://cyberfort.example.com/. HTTPS required unless AllowInsecureHttp.</summary>
    public string BackendUrl { get; set; } = "";
    public bool AllowInsecureHttp { get; set; }
    /// <summary>%ProgramData%\CYBERFORT by default.</summary>
    public string DataDirectory { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CYBERFORT");
    /// <summary>Pinned Ed25519 content-signing public keys (key id → hex).</summary>
    public Dictionary<string, string> TrustedKeys { get; set; } = [];
    public int HeartbeatSeconds { get; set; } = 300;
    public int OutboxFlushSeconds { get; set; } = 60;
    public string QuickScanCron { get; set; } = "0 12 * * *";
    public string FullScanCron { get; set; } = "0 3 * * 0";
    public bool RealtimeMonitoring { get; set; } = true;
    public bool AutoQuarantine { get; set; } = true;
    public double AutoQuarantineMinConfidence { get; set; } = 0.9;
    public List<string> Exclusions { get; set; } = [];
}
