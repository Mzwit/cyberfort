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
        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            if (rt.Credentials() is null)
            {
                log.LogWarning("Device not enrolled. Run: CyberfortAgent.exe enroll --token <token>");
            }
            else
            {
                try
                {
                    if (now >= nextHeartbeat)
                    {
                        await rt.EnsureKeyBoundAsync(ct);
                        await HeartbeatAsync(ct);
                        nextHeartbeat = now.AddSeconds(rt.Options.HeartbeatSeconds);
                    }
                    if (now >= nextInventory)
                    {
                        var items = WindowsSoftwareInventory.Collect();
                        rt.Store.Enqueue("inventory", JsonSerializer.Serialize(new { collected_at = now, items }, Json.Options));
                        nextInventory = now.AddHours(24);
                    }
                    await FlushOutboxAsync(ct);
                }
                catch (HttpRequestException e)
                {
                    log.LogInformation("Backend unreachable ({Message}); will retry. Pending uploads: {Count}", e.Message, rt.Store.OutboxCount());
                }
                catch (BackendException e)
                {
                    log.LogWarning("Backend error: {Message}", e.Message);
                }
            }
            await Task.Delay(TimeSpan.FromSeconds(rt.Options.OutboxFlushSeconds), ct);
        }
    }

    private async Task HeartbeatAsync(CancellationToken ct)
    {
        var d = DefenderStatusReader.Read();
        var os = Cyberfort.Agent.Core.Status.OsInfo.Read();
        var hb = new
        {
            agent_version = typeof(SyncWorker).Assembly.GetName().Version?.ToString() ?? "0.0.0",
            os_version = os.Version,
            os_build = os.DisplayVersion,
            protection = new
            {
                realtime_protection = rt.Options.RealtimeMonitoring,
                os_defender_active = d.RealTimeProtectionEnabled,
                engine_version = ScanEngine.Version,
                last_quick_scan_at = rt.Store.LastScanFinished("quick"),
                last_full_scan_at = rt.Store.LastScanFinished("full"),
            },
        };
        var resp = await rt.Backend!.HeartbeatAsync(hb, ct);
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
public sealed class ScheduledScanWorker(AgentRuntime rt, ILogger<ScheduledScanWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            try
            {
                if (Schedule.IsDue(rt.Options.FullScanCron, rt.Store.LastScanFinished("full"), rt.InstalledAt, now))
                    await Task.Run(() => rt.Scanner.Scan(ScanType.Full, ScanTargets.Full()), ct);
                else if (Schedule.IsDue(rt.Options.QuickScanCron, rt.Store.LastScanFinished("quick"), rt.InstalledAt, now))
                    await Task.Run(() => rt.Scanner.Scan(ScanType.Quick, ScanTargets.Quick()), ct);
            }
            catch (ScanEngineException e)
            {
                log.LogError("Scheduled scan failed: {Message}", e.Message);
            }
            await Task.Delay(TimeSpan.FromMinutes(1), ct);
        }
    }
}

/// <summary>User-mode on-access scanning of high-risk folders plus removable-drive scanning on insertion.</summary>
[SupportedOSPlatform("windows")]
public sealed class RealtimeWorker(AgentRuntime rt, ILogger<RealtimeWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!rt.Options.RealtimeMonitoring) return;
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
            }, ct), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
        else
        {
            log.LogWarning("Minifilter not loaded: falling back to user-mode monitoring (detects after write, cannot block)");
        }
        using var monitor = new FileActivityMonitor(ScanTargets.Quick(),
            path => rt.Scanner.Scan(ScanType.Realtime, [path]), log);
        log.LogInformation("On-access monitoring active on {Count} folders (user-mode; blocking requires the minifilter driver)", monitor.WatchedFolders);
        var knownRemovable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!ct.IsCancellationRequested)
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
}
