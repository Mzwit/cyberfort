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
    /// <summary>Consumer edition: self-enrol with a free trial (no enrolment token) and require a licence after it.</summary>
    public bool ConsumerMode { get; set; }
    /// <summary>Trial length used before the first contact with the backend (the server's value wins after).</summary>
    public int TrialDays { get; set; } = 14;
    /// <summary>Public website (download, buy, help); shown by the tray app.</summary>
    public string SiteUrl { get; set; } = "";
    public string ProductName { get; set; } = "CYBERFORT";
    public int ContentCheckMinutes { get; set; } = 360;
}
