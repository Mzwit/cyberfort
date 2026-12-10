using System.Runtime.Versioning;
using System.Text.Json;
using Cyberfort.Agent.Core.Backend;
using Cyberfort.Agent.Core.Inventory;
using Cyberfort.Agent.Core.Monitoring;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Core.Status;

namespace Cyberfort.Agent.Service;

/// <summary>Heartbeat, offline-queue delivery and daily inventory upload.</summary>
[SupportedOSPlatform("windows")]
public sealed class SyncWorker(AgentRuntime rt, ILogger<SyncWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (rt.Backend is null)
        {
            log.LogWarning("No BackendUrl configured: running in standalone (offline) mode");
            return;
        }
        var nextHeartbeat = DateTimeOffset.MinValue;
        var nextInventory = DateTimeOffset.MinValue;
        var nextContent = DateTimeOffset.MinValue;
        var nextEnrolAttempt = DateTimeOffset.MinValue;
        var nextVulnFetch = DateTimeOffset.MinValue;
        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            var vulnAttempt = false;
            if (rt.VulnScanRequested)
            {
                rt.VulnScanRequested = false;
                nextInventory = DateTimeOffset.MinValue;
            }
            try
            {
                if (rt.Credentials() is null)
                {
                    if (!rt.Options.ConsumerMode)
                    {
                        log.LogWarning("Device not enrolled. Run: CyberfortAgent.exe enroll --token <token>");
                    }
                    else if (now >= nextEnrolAttempt)
                    {
                        nextEnrolAttempt = now.AddMinutes(15);
                        await EnrollConsumerAsync(ct);
                        nextHeartbeat = nextContent = DateTimeOffset.MinValue;
                    }
                }
                if (rt.Credentials() is not null)
                {
                    if (now >= nextHeartbeat)
                    {
                        await rt.EnsureKeyBoundAsync(ct);
                        await HeartbeatAsync(ct);
                        nextHeartbeat = now.AddSeconds(rt.Options.HeartbeatSeconds);
                    }
                    if (now >= nextContent && rt.IsProtected)
                    {
                        await UpdateContentAsync(ct);
                        nextContent = now.AddMinutes(rt.Options.ContentCheckMinutes);
                    }
                    if (now >= nextInventory)
                    {
                        var items = WindowsSoftwareInventory.Collect();
                        rt.Store.Enqueue("inventory", JsonSerializer.Serialize(new { collected_at = now, items }, Json.Options));
                        nextInventory = now.AddHours(24);
                        nextVulnFetch = DateTimeOffset.MinValue; // the server matches on upload: fetch right after
                    }
                    await FlushOutboxAsync(ct);
                    if (now >= nextVulnFetch)
                    {
                        vulnAttempt = true;
                        var json = await rt.Backend.GetVulnerabilitiesAsync(ct);
                        rt.Store.SetSetting("vuln_json", json);
                        rt.Store.SetSetting("vuln_checked_at", DateTimeOffset.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                        nextVulnFetch = DateTimeOffset.UtcNow.AddHours(6); // feeds re-match on the server every few hours
                    }
                }
            }
            catch (HttpRequestException e)
            {
                rt.LastSyncError = "Can't reach the CYBERFORT server. Check your internet connection.";
                log.LogInformation("Backend unreachable ({Message}); will retry. Pending uploads: {Count}", e.Message, rt.Store.OutboxCount());
            }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested)
            {
                rt.LastSyncError = "The CYBERFORT server took too long to answer. Retrying.";
                log.LogInformation("Backend request timed out; will retry");
            }
            catch (BackendException e)
            {
                rt.LastSyncError = $"The CYBERFORT server refused the request ({(int?)e.Status}). Retrying.";
                log.LogWarning("Backend error: {Message}", e.Message);
            }
            if (vulnAttempt || rt.Credentials() is null) rt.VulnScanRunning = false;
            // Sleep until the next flush, or earlier when a licence was activated or a sync was requested.
            if (await rt.SyncNow.WaitAsync(TimeSpan.FromSeconds(rt.Options.OutboxFlushSeconds), ct))
                nextHeartbeat = nextContent = nextEnrolAttempt = DateTimeOffset.MinValue;
        }
    }

    private async Task EnrollConsumerAsync(CancellationToken ct)
    {
        var os = Cyberfort.Agent.Core.Status.OsInfo.Read();
        var key = rt.EnrolmentKey();
        var creds = await rt.Backend!.EnrollConsumerAsync(new ConsumerEnrollRequest("windows", Environment.MachineName, os.Name,
            os.Version, os.DisplayVersion, System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            AgentVersion, Cyberfort.Agent.Core.Licensing.HardwareId.Fingerprint(), key.PublicKeySpki()), ct);
        rt.SaveCredentials(creds);
        rt.MarkKeyBound();
        log.LogInformation("Registered this computer ({DeviceId}); free trial started", creds.DeviceId);
    }

    internal static string AgentVersion => typeof(SyncWorker).Assembly.GetName().Version?.ToString() ?? "0.0.0";

    /// <summary>Downloads newer signed content (signatures, YARA rules, ML model) and installs it.</summary>
    private async Task UpdateContentAsync(CancellationToken ct)
    {
        var packages = await rt.Backend!.GetContentAsync(ct);
        rt.LastContentCheckAt = DateTimeOffset.UtcNow;
        foreach (var p in packages)
        {
            if (p.Component is not ("signatures" or "yara" or "ml_model" or "reputation")) continue;
            if (rt.ContentVersions.TryGetValue(p.Component, out var have) && have >= p.Version) continue;
            try
            {
                var data = await rt.Backend.DownloadPackageAsync(p, ct);
                var v = rt.InstallPackage(p.Component, data);
                log.LogInformation("Updated {Component} to v{Version}", p.Component, v);
            }
            catch (Exception e) when (e is ScanEngineException or BackendException or IOException)
            {
                // A bad package is never installed; the previous content stays active.
                log.LogError("Content update {Component} v{Version} rejected: {Message}", p.Component, p.Version, e.Message);
                rt.Store.Enqueue("events", AgentRuntime.EventJson("content.rejected", "high",
                    $"{p.Component} v{p.Version} rejected: {e.Message}"));
            }
        }
    }

    private async Task HeartbeatAsync(CancellationToken ct)
    {
        var d = DefenderStatusReader.Read();
        var os = Cyberfort.Agent.Core.Status.OsInfo.Read();
        var hb = new
        {
            agent_version = AgentVersion,
            os_version = os.Version,
            os_build = os.DisplayVersion,
            protection = new
            {
                realtime_protection = rt.RealtimeActive,
                os_defender_active = d.RealTimeProtectionEnabled,
                engine_version = ScanEngine.Version,
                last_quick_scan_at = rt.Store.LastScanFinished("quick"),
                last_full_scan_at = rt.Store.LastScanFinished("full"),
            },
        };
        var resp = await rt.Backend!.HeartbeatAsync(hb, ct);
        rt.LastSyncAt = DateTimeOffset.UtcNow;
        rt.LastSyncError = null;
        if (resp.Entitlement is not null) rt.SaveEntitlement(resp.Entitlement);
        if (resp.PolicyVersion is int v && rt.Store.GetSetting("policy_version") != v.ToString(System.Globalization.CultureInfo.InvariantCulture))
        {
            var policy = await rt.Backend.GetPolicyAsync(ct);
            if (policy?["settings"] is { } s)
            {
                rt.Store.SetSetting("policy_json", s.ToJsonString());
                rt.Store.SetSetting("policy_version", v.ToString(System.Globalization.CultureInfo.InvariantCulture));
                rt.Scanner.Policy = new ScanPolicy(
                    s["auto_quarantine_min_confidence"] is not null,
                    s["auto_quarantine_min_confidence"]?.GetValue<double>() ?? rt.Options.AutoQuarantineMinConfidence);
                log.LogInformation("Applied policy v{Version}", v);
            }
        }
    }

    private async Task FlushOutboxAsync(CancellationToken ct)
    {
        foreach (var item in rt.Store.DueOutbox(50, DateTimeOffset.UtcNow))
        {
            try
            {
                await rt.Backend!.DeliverAsync(item.Kind, item.Body, ct);
                rt.Store.MarkSent(item.Id);
            }
            catch (BackendException e) when (e.Permanent)
            {
                // Payload rejected by validation: keep it (never silently drop) but back off to the maximum.
                log.LogError("Backend rejected {Kind} #{Id}: {Message}", item.Kind, item.Id, e.Message);
                rt.Store.MarkFailed(item.Id, 12, e.Message, DateTimeOffset.UtcNow);
            }
            catch (Exception e) when (e is HttpRequestException or BackendException or TaskCanceledException)
            {
                rt.Store.MarkFailed(item.Id, item.Attempts, e.Message, DateTimeOffset.UtcNow);
                throw;
            }
        }
    }
}

[SupportedOSPlatform("windows")]
/// <remarks>Scheduled scans wait while a full-screen app runs (game/movie/work profile) or on battery, if those settings are on.</remarks>
public sealed class ScheduledScanWorker(AgentRuntime rt, ILogger<ScheduledScanWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            try
            {
                var settings = rt.Settings;
                if (rt.Store.GetSetting("boot_scan_pending") == "1" && rt.IsProtected && !rt.ScanRunning)
                {
                    // Rescue scan requested for the next restart: runs as soon as the service starts.
                    rt.Store.SetSetting("boot_scan_pending", "0");
                    log.LogWarning("Running the full scan requested for this restart");
                    rt.Store.Enqueue("events", AgentRuntime.EventJson("scan.boot_rescue", "info", "Full scan at restart started"));
                    await rt.RunScanAsync(ScanType.Full, ct);
                }
                var busy = settings.QuietWhenBusy && rt.UserBusyUntil > now;
                var battery = settings.PostponeOnBattery && OperatingSystem.IsWindows() && Power.OnBattery();
                if (!rt.IsProtected || rt.ScanRunning || !settings.ScheduledScans || busy || battery) { }
                else if (Schedule.IsDue(rt.Options.FullScanCron, rt.Store.LastScanFinished("full"), rt.InstalledAt, now))
                    await rt.RunScanAsync(ScanType.Full, ct);
                else if (Schedule.IsDue(rt.Options.QuickScanCron, rt.Store.LastScanFinished("quick"), rt.InstalledAt, now))
                    await rt.RunScanAsync(ScanType.Quick, ct);
            }
            catch (ScanEngineException e)
            {
                log.LogError("Scheduled scan failed: {Message}", e.Message);
            }
            await Task.Delay(TimeSpan.FromMinutes(1), ct);
        }
    }
}

/// <summary>
/// User-mode on-access scanning of high-risk folders plus removable-drive scanning on insertion.
/// Runs while the device is protected (trial, licence or managed); pauses when a trial ends unlicensed.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RealtimeWorker(AgentRuntime rt, ILogger<RealtimeWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!rt.Options.RealtimeMonitoring) return;
        while (!ct.IsCancellationRequested)
        {
            if (!rt.IsProtected || !rt.Settings.RealtimeEnabled)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                continue;
            }
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            await RunProtectedAsync(stop, ct);
            if (!ct.IsCancellationRequested)
                log.LogWarning(rt.IsProtected ? "Real-time protection turned off in Settings"
                    : "Real-time protection paused: the trial has ended and no licence is active");
        }
    }

    private async Task RunProtectedAsync(CancellationTokenSource stop, CancellationToken ct)
    {
        using var filter = FilterPortClient.TryConnect();
        if (filter is not null)
        {
            log.LogInformation("Connected to CyberfortFilter minifilter: blocking on-access scanning active");
            _ = Task.Factory.StartNew(() => filter.Serve(n =>
            {
                var path = DevicePathMapper.ToDosPath(n.NtPath);
                var outcome = rt.Scanner.Scan(ScanType.Realtime, [path]);
                // Block execution only for definitive (malicious) verdicts.
                return !outcome.Report.Results.Any(r => r.Verdict == Verdict.Malicious);
            }, stop.Token), stop.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
        else
        {
            log.LogWarning("Minifilter not loaded: falling back to user-mode monitoring (detects after write, cannot block)");
        }
        using var monitor = new FileActivityMonitor(ScanTargets.Quick(),
            path => rt.Scanner.Scan(ScanType.Realtime, [path]), log);
        log.LogInformation("On-access monitoring active on {Count} folders (user-mode; blocking requires the minifilter driver)", monitor.WatchedFolders);
        var knownRemovable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            while (!ct.IsCancellationRequested && rt.IsProtected && rt.Settings.RealtimeEnabled)
            {
                var current = ScanTargets.Removable();
                foreach (var drive in current.Where(d => knownRemovable.Add(d)))
                {
                    log.LogInformation("Removable drive {Drive} detected; scanning", drive);
                    _ = Task.Run(() => rt.Scanner.Scan(ScanType.Removable, [drive]), ct);
                }
                knownRemovable.IntersectWith(current);
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
            }
        }
        finally
        {
            await stop.CancelAsync();
        }
    }
}


/// <summary>
/// Keeps the CYBERFORT section of the hosts file in line with the web-protection state: written when
/// protection is wanted, removed when it is switched off, the licence ends or there is no list.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WebProtectionWorker(AgentRuntime rt, ILogger<WebProtectionWorker> log) : BackgroundService
{
    private string? _applied;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { Apply(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ScanEngineException)
            {
                rt.WebProtectionError = $"Couldn't update web protection: {e.Message}";
                log.LogWarning("Web protection update failed: {Message}", e.Message);
                _applied = null;
            }
            // Re-check every minute (licence expiry) or as soon as something changes.
            await Task.Run(() => WaitHandle.WaitAny([rt.WebProtectionChanged, ct.WaitHandle], TimeSpan.FromMinutes(1)), ct);
        }
    }

    private void Apply()
    {
        var web = rt.WebProtectionWanted;
        var trackers = rt.AntiTrackerWanted;
        var key = $"{web}:{trackers}:{rt.ContentVersions.GetValueOrDefault("reputation")}";
        if (key == _applied) return;
        var path = Cyberfort.Agent.Core.WebProtection.HostsFile.DefaultPath;
        var existing = File.Exists(path) ? File.ReadAllText(path) : "";
        var blocked = web ? rt.Engine.BlockedDomains() ?? [] : [];
        IReadOnlyList<string> tracking = trackers ? rt.Engine.TrackerDomains() ?? [] : [];
        (var cappedBlocked, var cappedTracking) = Cyberfort.Agent.Core.WebProtection.HostsFile.Budget(blocked, tracking);
        blocked = cappedBlocked;
        tracking = cappedTracking;
        string next;
        if (blocked.Count + tracking.Count > 0)
        {
            var never = rt.Backend is not null && Uri.TryCreate(rt.Options.BackendUrl, UriKind.Absolute, out var u) ? new[] { u.Host } : [];
            next = Cyberfort.Agent.Core.WebProtection.HostsFile.Apply(existing, [.. blocked, .. tracking], never);
        }
        else
        {
            next = Cyberfort.Agent.Core.WebProtection.HostsFile.Remove(existing);
        }
        if (next != existing) Cyberfort.Agent.Core.WebProtection.HostsFile.Write(path, next);
        var total = Cyberfort.Agent.Core.WebProtection.HostsFile.CountBlocked(next);
        rt.TrackersBlocked = tracking.Count;
        rt.WebProtectionBlocked = Math.Max(0, total - tracking.Count);
        rt.WebProtectionError = null;
        _applied = key;
        log.LogInformation("Web protection {Web}, anti-tracker {Trackers}: {Count} host names blocked", web ? "on" : "off", trackers ? "on" : "off", total);
    }
}


/// <summary>A ransomware incident: when it started, why, and the files changed since then.</summary>
public sealed record RansomIncident(string Id, DateTimeOffset DetectedAt, DateTimeOffset Since, double Confidence,
    List<string> Reasons, List<string> Files, string State);

/// <summary>
/// Ransomware protection: keeps earlier versions of documents (file safe), watches the protected folders
/// with the engine's behavioural detector, and records an incident the app can undo with one click.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RansomwareWorker(AgentRuntime rt, ILogger<RansomwareWorker> log) : BackgroundService
{
    public const string IncidentsKey = "ransom_incidents";

    public static List<RansomIncident> Incidents(AgentRuntime rt)
    {
        var raw = rt.Store.GetSetting(IncidentsKey);
        if (raw is null) return [];
        try { return JsonSerializer.Deserialize<List<RansomIncident>>(raw, Json.Options) ?? []; }
        catch (JsonException) { return []; }
    }

    public static void SaveIncidents(AgentRuntime rt, List<RansomIncident> list) =>
        rt.Store.SetSetting(IncidentsKey, JsonSerializer.Serialize(list.TakeLast(20).ToList(), Json.Options));

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var nextBaseline = DateTimeOffset.MinValue;
        while (!ct.IsCancellationRequested)
        {
            if (!rt.IsProtected || !rt.Settings.RansomwareProtection)
            {
                rt.RansomwareMonitorActive = false;
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                continue;
            }
            var folders = Cyberfort.Agent.Core.Ransomware.FileSafe.DefaultFolders();
            using var detector = new RansomwareDetector();
            using var monitor = new Cyberfort.Agent.Core.Ransomware.RansomwareMonitor(rt.FileSafe, detector, folders, OnAlert, log);
            rt.RansomwareMonitorActive = true;
            rt.RansomwareFolders = monitor.WatchedFolders;
            log.LogInformation("Ransomware protection active on {Count} folders", monitor.WatchedFolders);
            try
            {
                while (!ct.IsCancellationRequested && rt.IsProtected && rt.Settings.RansomwareProtection)
                {
                    if (DateTimeOffset.UtcNow >= nextBaseline)
                    {
                        // Copy documents not yet in the file safe (first run, and daily for anything missed).
                        var n = await Task.Run(() => rt.FileSafe.Baseline(folders, ct), ct);
                        log.LogInformation("File safe: {Count} files copied", n);
                        nextBaseline = DateTimeOffset.UtcNow.AddHours(24);
                    }
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                log.LogWarning("File safe: {Message}", e.Message);
                await Task.Delay(TimeSpan.FromMinutes(1), ct);
            }
            finally { rt.RansomwareMonitorActive = false; }
        }
    }

    private void OnAlert(RansomwareAlert alert, DateTimeOffset since, IReadOnlyList<string> files)
    {
        var incident = new RansomIncident(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, since, alert.Confidence,
            [.. alert.Reasons], [.. files.Take(5000)], "open");
        lock (IncidentLock)
        {
            var list = Incidents(rt);
            list.Add(incident);
            SaveIncidents(rt, list);
        }
        rt.Store.RecordDetection(files.FirstOrDefault() ?? "(protected folders)", "Behaviour:Ransomware-like activity", "suspicious", "reported");
        rt.Store.Enqueue("events", AgentRuntime.EventJson("ransomware.suspected", "critical",
            $"Ransomware-like activity in protected folders: {string.Join("; ", alert.Reasons)} ({files.Count} files changed)"));
    }

    public static readonly System.Threading.Lock IncidentLock = new();
}

/// <summary>
/// Firewall and Wi-Fi advisor: every minute, and whenever the network changes, reads the Windows
/// Firewall profiles, the apps CYBERFORT blocks, the networks Windows is connected to and the security
/// of the current Wi-Fi. Raises an event when the firewall is turned off or the PC joins an unsafe Wi-Fi.
/// </summary>
public sealed class NetworkWorker(AgentRuntime rt, ILogger<NetworkWorker> log) : BackgroundService
{
    private bool? _firewallWasOn;
    private readonly HashSet<string> _warnedWifi = [];

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        void Changed(object? s, EventArgs e) => rt.NetworkChanged.Set();
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += Changed;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try { Refresh(); }
                catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException
                                               or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or InvalidCastException)
                {
                    log.LogWarning("Firewall/Wi-Fi check failed: {Message}", e.Message);
                    rt.Network = new System.Text.Json.Nodes.JsonObject { ["error"] = $"Couldn't read the firewall: {e.Message}", ["checked_at"] = DateTimeOffset.UtcNow };
                }
                // Network changes come in bursts; settle briefly before reading again.
                await Task.Run(() => WaitHandle.WaitAny([rt.NetworkChanged, ct.WaitHandle], TimeSpan.FromMinutes(1)), ct);
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
        finally
        {
            System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= Changed;
        }
    }

    private void Refresh()
    {
        var profiles = Cyberfort.Agent.Core.Network.WindowsFirewall.Profiles();
        var blocked = Cyberfort.Agent.Core.Network.WindowsFirewall.BlockedApps();
        var networks = Cyberfort.Agent.Core.Network.WindowsFirewall.ConnectedNetworks();
        var wifi = Cyberfort.Agent.Core.Network.WifiReader.Current();

        var allOn = profiles.All(p => p.Enabled);
        if (_firewallWasOn is not null && _firewallWasOn != allOn)
            rt.Store.Enqueue("events", AgentRuntime.EventJson(allOn ? "firewall.on" : "firewall.off", allOn ? "info" : "high",
                allOn ? "Windows Firewall is on for every network type" : "Windows Firewall was turned off for at least one network type"));
        _firewallWasOn = allOn;

        var wifiArr = new System.Text.Json.Nodes.JsonArray();
        var connected = new HashSet<string>();
        foreach (var w in wifi)
        {
            var a = Cyberfort.Agent.Core.Network.WifiAdvisor.Assess(w);
            var category = networks.FirstOrDefault(n => string.Equals(n.Name, w.Profile, StringComparison.OrdinalIgnoreCase)
                                                         || string.Equals(n.Name, w.Ssid, StringComparison.OrdinalIgnoreCase))?.Category;
            var advice = a.Advice;
            if (a.Rating == Cyberfort.Agent.Core.Network.WifiRating.Unsafe && category == "Private")
                advice += " Windows treats this network as Private (trusted), so other devices on it can see your PC: change it to Public in Settings > Network & internet.";
            wifiArr.Add(new System.Text.Json.Nodes.JsonObject
            {
                ["ssid"] = w.Ssid, ["security"] = a.Security, ["rating"] = a.Rating.ToString().ToLowerInvariant(),
                ["advice"] = advice, ["signal"] = w.SignalQuality, ["category"] = category,
            });
            var key = $"{w.Ssid}|{w.AuthAlgorithm}";
            connected.Add(key);
            if (a.Rating is Cyberfort.Agent.Core.Network.WifiRating.Unsafe or Cyberfort.Agent.Core.Network.WifiRating.Weak && _warnedWifi.Add(key))
                rt.Store.Enqueue("events", AgentRuntime.EventJson("wifi.insecure", a.Rating == Cyberfort.Agent.Core.Network.WifiRating.Unsafe ? "medium" : "low",
                    $"Connected to {a.Rating.ToString().ToLowerInvariant()} Wi-Fi ({a.Security})"));
        }
        _warnedWifi.IntersectWith(connected); // warn again next time the PC joins it

        rt.Network = new System.Text.Json.Nodes.JsonObject
        {
            ["checked_at"] = DateTimeOffset.UtcNow,
            ["firewall_on"] = allOn,
            ["profiles"] = new System.Text.Json.Nodes.JsonArray([.. profiles.Select(p => (System.Text.Json.Nodes.JsonNode?)new System.Text.Json.Nodes.JsonObject
            {
                ["name"] = p.Name, ["enabled"] = p.Enabled, ["current"] = p.Current,
            })]),
            ["blocked_apps"] = new System.Text.Json.Nodes.JsonArray([.. blocked.Select(b => (System.Text.Json.Nodes.JsonNode?)System.Text.Json.Nodes.JsonValue.Create(b))]),
            ["networks"] = new System.Text.Json.Nodes.JsonArray([.. networks.Select(n => (System.Text.Json.Nodes.JsonNode?)new System.Text.Json.Nodes.JsonObject
            {
                ["name"] = n.Name, ["category"] = n.Category,
            })]),
            ["wifi"] = wifiArr,
        };
    }
}

/// <summary>
/// Webcam and microphone protection: every 2 seconds reads which apps Windows records as using the
/// camera or microphone (all signed-in users). An app starting to use one raises an event; the app
/// shows who is using them now and in the last 7 days, and notifies the user.
/// </summary>
public sealed class PrivacyWorker(AgentRuntime rt, ILogger<PrivacyWorker> log) : BackgroundService
{
    private HashSet<string>? _inUse;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { Refresh(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                log.LogWarning("Webcam/microphone check failed: {Message}", e.Message);
            }
            await Task.Delay(TimeSpan.FromSeconds(2), ct);
        }
    }

    private void Refresh()
    {
        var all = Cyberfort.Agent.Core.Privacy.CapabilityAccess.ReadAll();
        var now = DateTimeOffset.UtcNow;
        var inUse = all.Where(a => a.InUse).ToList();
        var keys = inUse.Select(a => $"{a.Capability}|{a.App}|{a.UserSid}").ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (_inUse is not null)
            foreach (var a in inUse.Where(a => !_inUse.Contains($"{a.Capability}|{a.App}|{a.UserSid}")))
            {
                var what = a.Capability == Cyberfort.Agent.Core.Privacy.CapabilityAccess.Webcam ? "camera" : "microphone";
                log.LogInformation("{App} started using the {Device}", a.App, what);
                rt.Store.Enqueue("events", AgentRuntime.EventJson($"privacy.{what}_in_use", "info", $"{a.Name} started using the {what}"));
            }
        _inUse = keys;

        System.Text.Json.Nodes.JsonObject J(Cyberfort.Agent.Core.Privacy.AppAccess a) => new()
        {
            ["capability"] = a.Capability, ["app"] = a.App, ["name"] = a.Name, ["packaged"] = a.Packaged,
            ["in_use"] = a.InUse, ["last_start"] = a.LastStart, ["last_stop"] = a.LastStop,
        };
        var recent = all.Where(a => a.LastStart is { } t && now - t < TimeSpan.FromDays(7))
            .OrderByDescending(a => a.InUse).ThenByDescending(a => a.LastStart).Take(40);
        rt.Privacy = new System.Text.Json.Nodes.JsonObject
        {
            ["checked_at"] = now,
            ["in_use"] = new System.Text.Json.Nodes.JsonArray([.. inUse.Select(a => (System.Text.Json.Nodes.JsonNode?)J(a))]),
            ["recent"] = new System.Text.Json.Nodes.JsonArray([.. recent.Select(a => (System.Text.Json.Nodes.JsonNode?)J(a))]),
        };
    }
}

/// <summary>
/// Behaviour monitoring: checks every new process against <see cref="Cyberfort.Agent.Core.Behaviour.BehaviourRules"/>.
/// Matches are recorded as detections (Behaviour:rule) and sent to the server; for "Stop" rules (deleting
/// Windows backups, disabling recovery) the process is ended at once. The program that started a
/// flagged process is scanned with the engine, which quarantines it only if the engine itself detects it.
/// </summary>
public sealed class BehaviourWorker(AgentRuntime rt, ILogger<BehaviourWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (!rt.IsProtected || !rt.Settings.BehaviourMonitoring)
            {
                rt.BehaviourMonitorActive = false;
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                continue;
            }
            try
            {
                using var watcher = new Cyberfort.Agent.Core.Behaviour.ProcessWatcher(OnStart);
                rt.BehaviourMonitorActive = true;
                rt.BehaviourError = null;
                log.LogInformation("Behaviour monitoring active");
                while (!ct.IsCancellationRequested && rt.IsProtected && rt.Settings.BehaviourMonitoring)
                    await Task.Delay(TimeSpan.FromSeconds(5), ct);
            }
            catch (Exception e) when (e is System.Management.ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
            {
                rt.BehaviourError = $"Behaviour monitoring couldn't start: {e.Message}";
                log.LogWarning("Behaviour monitoring failed: {Message}", e.Message);
                await Task.Delay(TimeSpan.FromMinutes(1), ct);
            }
            finally
            {
                rt.BehaviourMonitorActive = false;
            }
        }
    }

    private void OnStart(Cyberfort.Agent.Core.Behaviour.ProcessStart p)
    {
        try
        {
            var matches = Cyberfort.Agent.Core.Behaviour.BehaviourRules.Evaluate(p);
            if (matches.Count == 0) return;
            var excl = rt.Settings.Exclusions;
            bool Excluded(string? path) => path is not null && excl.Any(x => path.StartsWith(x, StringComparison.OrdinalIgnoreCase));
            if (Excluded(p.Image) || Excluded(p.ParentImage)) return;

            var stop = matches.Any(m => m.Action == Cyberfort.Agent.Core.Behaviour.BehaviourAction.Stop);
            var stopped = false;
            if (stop)
            {
                try
                {
                    using var proc = System.Diagnostics.Process.GetProcessById(p.Pid);
                    proc.Kill();
                    stopped = true;
                }
                catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
            var top = matches.OrderBy(m => m.Severity switch { "critical" => 0, "high" => 1, "medium" => 2, _ => 3 }).First();
            var action = stopped ? "stopped" : stop ? "stop_failed" : "reported";
            rt.Store.RecordDetection(p.Image, $"Behaviour:{top.RuleId}", top.Severity is "critical" ? "malicious" : "suspicious", action);
            rt.Store.Enqueue("events", AgentRuntime.EventJson("behaviour.detected", top.Severity,
                $"{top.Title}: {Path.GetFileName(p.Image)} started by {Path.GetFileName(p.ParentImage ?? "unknown")} ({action})"));
            log.LogWarning("Behaviour rule {Rule} matched {Image} (parent {Parent}), {Action}: {Cmd}", top.RuleId, p.Image, p.ParentImage, action, p.CommandLine);
            lock (Recent)
            {
                Recent.Insert(0, new System.Text.Json.Nodes.JsonObject
                {
                    ["at"] = DateTimeOffset.UtcNow, ["rule"] = top.RuleId, ["title"] = top.Title, ["severity"] = top.Severity,
                    ["explanation"] = top.Explanation, ["image"] = p.Image, ["parent"] = p.ParentImage, ["command_line"] = p.CommandLine,
                    ["action"] = action,
                });
                if (Recent.Count > 50) Recent.RemoveAt(Recent.Count - 1);
            }
            // Scan the program that started it (not Windows' own programs): quarantined only on an engine detection.
            if (p.ParentImage is { } parent && File.Exists(parent)
                && !parent.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase))
                _ = Task.Run(() => rt.Scanner.Scan(ScanType.Realtime, [parent]));
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            log.LogWarning("Behaviour event handling failed: {Message}", e.Message);
        }
    }

    /// <summary>Latest behaviour alerts (most recent first) for the app.</summary>
    public static readonly List<System.Text.Json.Nodes.JsonObject> Recent = [];
}
