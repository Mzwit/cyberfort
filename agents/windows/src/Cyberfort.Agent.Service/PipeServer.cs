using System.IO.Pipes;
using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Backend;
using Cyberfort.Agent.Core.Ipc;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;

namespace Cyberfort.Agent.Service;

/// <summary>
/// Serves the CYBERFORT app over a local named pipe (see <see cref="AgentPipe"/> for who may do what).
/// Commands that lower protection check that the caller is an elevated administrator: the pipe client
/// is impersonated at identification level and its token must hold the Administrators group enabled.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PipeServerWorker(AgentRuntime rt, ILogger<PipeServerWorker> log) : BackgroundService
{
    private static PipeSecurity Security()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        // Remote (network) clients are refused outright.
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return ps;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(AgentPipe.Name, PipeDirection.InOut, 8, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous, 0, 0, Security());
                await pipe.WaitForConnectionAsync(ct);
                var conn = pipe;
                pipe = null;
                _ = Task.Run(() => HandleAsync(conn, ct), ct);
            }
            catch (OperationCanceledException) { }
            catch (IOException e)
            {
                log.LogWarning("Control pipe error: {Message}", e.Message);
                await Task.Delay(1000, ct);
            }
            finally
            {
                if (pipe is not null) await pipe.DisposeAsync();
            }
        }
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using var _ = pipe;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            var buf = new byte[AgentPipe.MaxRequestBytes];
            var n = 0;
            while (n < buf.Length)
            {
                var r = await pipe.ReadAsync(buf.AsMemory(n), timeout.Token);
                if (r == 0) break;
                n += r;
                if (Array.IndexOf(buf, (byte)'\n', 0, n) >= 0) break;
            }
            JsonObject response;
            try
            {
                var req = JsonNode.Parse(Encoding.UTF8.GetString(buf, 0, n).Trim()) as JsonObject;
                var admin = false;
                try
                {
                    pipe.RunAsClient(() =>
                    {
                        using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                        admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                    });
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
                {
                    admin = false; // client did not allow identification: treat as a standard user
                }
                response = await DispatchAsync(req, admin, timeout.Token);
            }
            catch (JsonException)
            {
                response = Error("bad request");
            }
            var bytes = Encoding.UTF8.GetBytes(response.ToJsonString() + "\n");
            await pipe.WriteAsync(bytes, timeout.Token);
            await pipe.FlushAsync(timeout.Token);
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            log.LogDebug("Control pipe client went away: {Message}", e.Message);
        }
    }

    private static JsonObject Error(string message) => new() { ["ok"] = false, ["message"] = message };

    private const string NeedsAdmin = "This change needs administrator approval.";

    private async Task<JsonObject> DispatchAsync(JsonObject? req, bool admin, CancellationToken ct)
    {
        switch (req?["cmd"]?.GetValue<string>())
        {
            case "status":
                return Status();
            case "scan":
                return StartScan(req);
            case "activate":
                return await ActivateAsync(req["key"]?.GetValue<string>() ?? "", ct);
            case "update_now":
                if (rt.Backend is null) return Error("This installation is not connected to an update server.");
                rt.RequestSync();
                return Ok("Checking for updates…");
            case "history":
                return History();
            case "clear_history":
                rt.Store.ClearDetections();
                return Ok("Threat history cleared.");
            case "quarantine_list":
                return QuarantineList();
            case "quarantine_delete":
                return QuarantineDelete(req["id"]?.GetValue<string>());
            case "quarantine_restore":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return QuarantineRestore(req["id"]?.GetValue<string>());
            case "settings_set":
                return SetSettings(req, admin);
            case "network_refresh":
                rt.NetworkChanged.Set();
                return Ok("Checking your firewall and Wi-Fi…");
            case "firewall_on":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return FirewallAction(() => Cyberfort.Agent.Core.Network.WindowsFirewall.TurnOn(), "Windows Firewall is on for every network type.", "firewall.enabled");
            case "firewall_block":
            {
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                var path = req["path"]?.GetValue<string>();
                if (!Cyberfort.Agent.Core.Network.FirewallRules.CanBlock(path, out var why)) return Error(why);
                return FirewallAction(() => Cyberfort.Agent.Core.Network.WindowsFirewall.Block(path!), $"{Path.GetFileName(path)} can no longer use the network.", "firewall.app_blocked");
            }
            case "firewall_unblock":
            {
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                var path = req["path"]?.GetValue<string>();
                if (string.IsNullOrEmpty(path)) return Error("No program selected.");
                return FirewallAction(() => Cyberfort.Agent.Core.Network.WindowsFirewall.Unblock(path), $"{Path.GetFileName(path)} can use the network again.", "firewall.app_unblocked");
            }
            case "profile_busy":
                rt.UserBusyUntil = req["busy"]?.GetValue<bool>() == true ? DateTimeOffset.UtcNow.AddMinutes(2) : DateTimeOffset.MinValue;
                rt.UserBusyReason = req["reason"]?.GetValue<string>();
                return Ok("ok");
            case "junk_scan":
                return JunkScan(clean: null);
            case "junk_clean":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return JunkScan(clean: (req["ids"] as JsonArray)?.Select(x => x?.GetValue<string>() ?? "").ToHashSet() ?? []);
            case "junk_status":
                return new JsonObject { ["ok"] = true, ["running"] = rt.JunkRunning, ["result"] = rt.Junk?.DeepClone() };
            case "startup_list":
                return StartupList();
            case "startup_set":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                try
                {
                    Cyberfort.Agent.Core.Optimizer.StartupApps.SetEnabled(req["location"]?.GetValue<string>() ?? "", req["name"]?.GetValue<string>() ?? "",
                        req["enabled"]?.GetValue<bool>() ?? true);
                    return Ok("Startup setting changed.");
                }
                catch (Exception e) when (e is ArgumentException or UnauthorizedAccessException or System.Security.SecurityException or IOException)
                {
                    return Error($"Couldn't change it: {e.Message}");
                }
            case "rescue_boot_scan":
                rt.Store.SetSetting("boot_scan_pending", req["cancel"]?.GetValue<bool>() == true ? "0" : "1");
                return Ok(req["cancel"]?.GetValue<bool>() == true ? "Scan at restart cancelled." : "CYBERFORT will scan the whole PC as soon as Windows restarts.");
            case "rescue_offline":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return StartDefenderOffline();
            case "behaviour_recent":
                lock (BehaviourWorker.Recent)
                    return new JsonObject { ["ok"] = true, ["items"] = new JsonArray([.. BehaviourWorker.Recent.Select(x => (JsonNode?)x.DeepClone())]) };
            case "filesafe_recent":
                return FileSafeRecent();
            case "filesafe_restore":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return FileSafeRestore(req["id"]?.GetValue<long>());
            case "ransom_restore":
                if (!admin) return Error(NeedsAdmin, needsAdmin: true);
                return RansomIncidentAction(req["id"]?.GetValue<string>(), restore: true);
            case "ransom_dismiss":
                return RansomIncidentAction(req["id"]?.GetValue<string>(), restore: false);
            case "vulnerabilities":
                return Vulnerabilities();
            case "vuln_scan":
                if (rt.Backend is null) return Error("This installation is not connected to the CYBERFORT server.");
                if (!rt.IsProtected) return Error("Your trial has ended. Enter a licence key to check for vulnerabilities.");
                rt.VulnScanRunning = true;
                rt.VulnScanRequested = true;
                rt.RequestSync();
                return Ok("Checking your apps and Windows for known vulnerabilities…");
            default:
                return Error("unknown command");
        }
    }

    private static JsonObject Ok(string message) => new() { ["ok"] = true, ["message"] = message };

    private static JsonObject Error(string message, bool needsAdmin) =>
        new() { ["ok"] = false, ["message"] = message, ["needs_admin"] = needsAdmin };

    private JsonObject StartScan(JsonObject req)
    {
        if (!rt.IsProtected) return Error("Your trial has ended. Enter a licence key to scan again.");
        if (rt.ScanRunning) return Error("A scan is already running.");
        var kind = req["type"]?.GetValue<string>();
        if (kind == "custom")
        {
            var paths = (req["paths"] as JsonArray)?.Select(p => p?.GetValue<string>() ?? "")
                .Where(p => p.Length is > 2 and < 1024 && Path.IsPathFullyQualified(p) && Path.Exists(p))
                .Distinct(StringComparer.OrdinalIgnoreCase).Take(32).ToList() ?? [];
            if (paths.Count == 0) return Error("Choose a file or folder that exists to scan.");
            _ = rt.RunScanAsync(ScanType.Custom, CancellationToken.None, paths);
            return Ok("Custom scan started.");
        }
        var type = kind == "full" ? ScanType.Full : ScanType.Quick;
        _ = rt.RunScanAsync(type, CancellationToken.None);
        return Ok($"{type} scan started.");
    }

    private JsonObject History()
    {
        var scans = new JsonArray();
        foreach (var s in rt.Store.RecentScans(100))
            scans.Add(new JsonObject
            {
                ["id"] = s.Id, ["type"] = s.ScanType, ["started_at"] = s.StartedAt, ["finished_at"] = s.FinishedAt,
                ["objects"] = s.ObjectsScanned, ["threats"] = s.ThreatsFound, ["errors"] = s.Errors,
            });
        var detections = new JsonArray();
        foreach (var d in rt.Store.RecentDetections(500))
            detections.Add(new JsonObject
            {
                ["detected_at"] = d.DetectedAt, ["path"] = d.Path, ["threat_name"] = d.ThreatName,
                ["verdict"] = d.Verdict, ["action"] = d.Action,
            });
        return new JsonObject { ["ok"] = true, ["scans"] = scans, ["detections"] = detections };
    }

    private JsonObject RansomStatus(UserSettings settings)
    {
        var st = rt.FileSafe.Stats();
        var open = RansomwareWorker.Incidents(rt).LastOrDefault(x => x.State == "open");
        return new JsonObject
        {
            ["enabled"] = settings.RansomwareProtection, ["active"] = rt.RansomwareMonitorActive, ["folders"] = rt.RansomwareFolders,
            ["files"] = st.Files, ["versions"] = st.Versions, ["bytes"] = st.BytesStored, ["quota"] = st.QuotaBytes,
            ["incident"] = open is null ? null : new JsonObject
            {
                ["id"] = open.Id, ["detected_at"] = open.DetectedAt, ["confidence"] = open.Confidence,
                ["reasons"] = new JsonArray([.. open.Reasons.Select(r => (JsonNode?)JsonValue.Create(r))]),
                ["files"] = open.Files.Count,
            },
        };
    }

    private JsonObject FirewallAction(Action action, string done, string eventType)
    {
        try
        {
            action();
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException or ArgumentException
                                       or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        {
            log.LogWarning("Firewall change failed: {Message}", e.Message);
            return Error($"Windows Firewall refused the change: {e.Message}");
        }
        rt.Store.Enqueue("events", AgentRuntime.EventJson(eventType, "info", done));
        rt.NetworkChanged.Set();
        return Ok(done);
    }

    private JsonObject JunkScan(HashSet<string>? clean)
    {
        if (rt.JunkRunning) return Error("The optimizer is already working.");
        rt.JunkRunning = true;
        _ = Task.Run(() =>
        {
            try
            {
                var items = new JsonArray();
                long freed = 0, deleted = 0;
                foreach (var area in Cyberfort.Agent.Core.Optimizer.JunkCleaner.WindowsAreas())
                {
                    if (clean is not null && clean.Contains(area.Id))
                    {
                        var r = Cyberfort.Agent.Core.Optimizer.JunkCleaner.Clean(area);
                        freed += r.BytesFreed;
                        deleted += r.Deleted;
                    }
                    var m = Cyberfort.Agent.Core.Optimizer.JunkCleaner.Measure(area);
                    items.Add(new JsonObject { ["id"] = m.Id, ["name"] = m.Name, ["files"] = m.Files, ["bytes"] = m.Bytes });
                }
                rt.Junk = new JsonObject
                {
                    ["checked_at"] = DateTimeOffset.UtcNow, ["items"] = items,
                    ["cleaned"] = clean is null ? null : new JsonObject { ["files"] = deleted, ["bytes"] = freed },
                };
                if (clean is not null)
                    rt.Store.Enqueue("events", AgentRuntime.EventJson("optimizer.cleaned", "info", $"Optimizer removed {deleted} junk files ({freed / (1024 * 1024)} MB)"));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                log.LogWarning("Optimizer failed: {Message}", e.Message);
            }
            finally { rt.JunkRunning = false; }
        });
        return Ok(clean is null ? "Looking for junk files…" : "Cleaning…");
    }

    private static JsonObject StartupList()
    {
        // The service runs as SYSTEM, so only the all-users entries are meaningful here; the app lists the user's own.
        var items = new JsonArray();
        foreach (var a in Cyberfort.Agent.Core.Optimizer.StartupApps.List(includePerUser: false))
            items.Add(new JsonObject { ["name"] = a.Name, ["command"] = a.Command, ["location"] = a.Location, ["enabled"] = a.Enabled, ["per_user"] = false });
        return new JsonObject { ["ok"] = true, ["items"] = items };
    }

    private JsonObject StartDefenderOffline()
    {
        var d = Cyberfort.Agent.Core.Status.DefenderStatusReader.Read();
        if (d.AntivirusEnabled is null)
            return Error("Microsoft Defender isn't available on this PC, so its offline (rescue) scan can't run.");
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -Command Start-MpWDOScan") { UseShellExecute = false, CreateNoWindow = true };
            using var p = System.Diagnostics.Process.Start(psi);
            rt.Store.Enqueue("events", AgentRuntime.EventJson("scan.offline_rescue", "info", "Microsoft Defender Offline scan started (PC restarts)"));
            return Ok("Windows will restart in a moment and run the offline scan. It takes about 15 minutes.");
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            return Error($"Couldn't start the offline scan: {e.Message}");
        }
    }

    private JsonObject FileSafeRecent()
    {
        var items = new JsonArray();
        foreach (var v in rt.FileSafe.Recent(300))
            items.Add(new JsonObject { ["id"] = v.Id, ["path"] = v.Path, ["size"] = v.Size, ["saved_at"] = v.SavedAt });
        return new JsonObject { ["ok"] = true, ["items"] = items };
    }

    private JsonObject FileSafeRestore(long? id)
    {
        if (id is null) return Error("No saved version selected.");
        try
        {
            var path = rt.FileSafe.Restore(id.Value);
            log.LogWarning("File safe: restored {Path} (version {Id})", path, id);
            return Ok($"Restored {path}.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return Error($"Couldn't restore it: {e.Message}");
        }
    }

    private JsonObject RansomIncidentAction(string? id, bool restore)
    {
        lock (RansomwareWorker.IncidentLock)
        {
            var list = RansomwareWorker.Incidents(rt);
            var i = list.FindIndex(x => x.Id == id);
            if (i < 0) return Error("That incident is no longer listed.");
            var inc = list[i];
            int restored = 0, failed = 0;
            if (restore)
                foreach (var v in rt.FileSafe.CleanVersionsBefore(inc.Since, inc.Files, inc.DetectedAt))
                {
                    try { rt.FileSafe.Restore(v.Id); restored++; }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { failed++; }
                }
            list[i] = inc with { State = restore ? "restored" : "dismissed" };
            RansomwareWorker.SaveIncidents(rt, list);
            rt.Store.Enqueue("events", AgentRuntime.EventJson(restore ? "ransomware.restored" : "ransomware.dismissed", "info",
                restore ? $"Restored {restored} files after a ransomware alert ({failed} failed)" : "Ransomware alert dismissed by the user"));
            return restore
                ? Ok(failed == 0 ? $"Restored {restored} files to the versions saved before the attack." : $"Restored {restored} files; {failed} couldn't be restored.")
                : Ok("Alert dismissed.");
        }
    }

    /// <summary>Last vulnerability scan result as the server matched it (cached; works offline).</summary>
    private JsonObject Vulnerabilities()
    {
        var o = new JsonObject
        {
            ["ok"] = true,
            ["connected"] = rt.Backend is not null,
            ["running"] = rt.VulnScanRunning,
            ["error"] = rt.LastSyncError,
            ["checked_at"] = rt.Store.GetSetting("vuln_checked_at"),
        };
        if (rt.Store.GetSetting("vuln_json") is { } json)
        {
            try { o["result"] = JsonNode.Parse(json); }
            catch (JsonException) { /* a damaged cache is replaced on the next check */ }
        }
        return o;
    }

    private JsonObject QuarantineList()
    {
        var items = new JsonArray();
        try
        {
            foreach (var q in rt.Vault.List().OrderByDescending(q => q.QuarantinedAt))
                items.Add(new JsonObject
                {
                    ["id"] = q.Id, ["original_path"] = q.OriginalPath, ["threat_name"] = q.ThreatName,
                    ["size"] = q.Size, ["sha256"] = q.Sha256, ["quarantined_at"] = q.QuarantinedAt,
                });
        }
        catch (ScanEngineException e)
        {
            return Error($"Couldn't read the quarantine: {e.Message}");
        }
        return new JsonObject { ["ok"] = true, ["items"] = items };
    }

    private JsonObject QuarantineDelete(string? id)
    {
        if (string.IsNullOrEmpty(id)) return Error("No item selected.");
        try
        {
            rt.Vault.Delete(id);
            log.LogInformation("Quarantined item {Id} deleted from the app", id);
            rt.Store.Enqueue("events", AgentRuntime.EventJson("quarantine.deleted", "info", $"Quarantined item {id} deleted"));
            return Ok("Deleted permanently.");
        }
        catch (ScanEngineException e)
        {
            return Error($"Couldn't delete it: {e.Message}");
        }
    }

    private JsonObject QuarantineRestore(string? id)
    {
        if (string.IsNullOrEmpty(id)) return Error("No item selected.");
        try
        {
            var path = rt.Vault.Restore(id);
            // Don't let the restored file be quarantined again straight away by the next scan.
            var s = rt.Settings;
            if (!s.Exclusions.Contains(path, StringComparer.OrdinalIgnoreCase))
                rt.SaveSettings(s with { Exclusions = [.. s.Exclusions, path] });
            log.LogWarning("Quarantined item {Id} restored to {Path} by an administrator", id, path);
            rt.Store.Enqueue("events", AgentRuntime.EventJson("quarantine.restored", "medium", $"Restored {path} from quarantine"));
            return Ok($"Restored to {path}. It was added to your exclusions so it isn't caught again.");
        }
        catch (ScanEngineException e)
        {
            return Error($"Couldn't restore it: {e.Message}");
        }
    }

    private JsonObject SetSettings(JsonObject req, bool admin)
    {
        var current = rt.Settings;
        var realtime = req["realtime"]?.GetValue<bool>() ?? current.RealtimeEnabled;
        var scheduled = req["scheduled_scans"]?.GetValue<bool>() ?? current.ScheduledScans;
        var web = req["web_protection"]?.GetValue<bool>() ?? current.WebProtection;
        var ransom = req["ransomware_protection"]?.GetValue<bool>() ?? current.RansomwareProtection;
        var behaviour = req["behaviour_monitoring"]?.GetValue<bool>() ?? current.BehaviourMonitoring;
        var quiet = req["quiet_when_busy"]?.GetValue<bool>() ?? current.QuietWhenBusy;
        var battery = req["postpone_on_battery"]?.GetValue<bool>() ?? current.PostponeOnBattery;
        var antiTracker = req["anti_tracker"]?.GetValue<bool>() ?? current.AntiTracker;
        var exclusions = req["exclusions"] is JsonArray arr
            ? arr.Select(x => x?.GetValue<string>()?.Trim() ?? "")
                .Where(x => x.Length is > 2 and < 1024 && Path.IsPathFullyQualified(x))
                .Distinct(StringComparer.OrdinalIgnoreCase).Take(200).ToList()
            : current.Exclusions;
        var lowers = (!realtime && current.RealtimeEnabled) || (!scheduled && current.ScheduledScans) || (!web && current.WebProtection) || (!ransom && current.RansomwareProtection) || (!behaviour && current.BehaviourMonitoring)
                     || exclusions.Any(x => !current.Exclusions.Contains(x, StringComparer.OrdinalIgnoreCase));
        if (lowers && !admin) return Error(NeedsAdmin, needsAdmin: true);
        rt.SaveSettings(new UserSettings(realtime, scheduled, exclusions, web, ransom, behaviour, quiet, battery, antiTracker));
        log.LogInformation("Settings changed: realtime={Realtime} scheduled={Scheduled} exclusions={Count}", realtime, scheduled, exclusions.Count);
        return Ok("Settings saved.");
    }

    private async Task<JsonObject> ActivateAsync(string key, CancellationToken ct)
    {
        if (key.Length is < 10 or > 64) return Error("That doesn't look like a licence key.");
        if (rt.Backend is null) return Error("This installation is not connected to a licence server.");
        if (rt.Credentials() is null) return Error("Still registering this computer. Check your internet connection and try again in a minute.");
        try
        {
            var e = await rt.Backend.ActivateLicenceAsync(key.Trim(), ct);
            rt.SaveEntitlement(e);
            rt.RequestSync();
            log.LogInformation("Licence activated (…{Hint})", e.LicenceHint);
            return new JsonObject { ["ok"] = true, ["message"] = "Licence activated. Thank you!", ["status"] = Status() };
        }
        catch (BackendException e) when (e.Status is HttpStatusCode.Conflict or HttpStatusCode.UnprocessableContent)
        {
            return Error(Detail(e.Message));
        }
        catch (BackendException e) when (e.Status == HttpStatusCode.TooManyRequests)
        {
            return Error("Too many attempts. Please wait a while and try again.");
        }
        catch (Exception e) when (e is HttpRequestException or BackendException or TaskCanceledException)
        {
            return Error("Couldn't reach the licence server. Check your internet connection and try again.");
        }
    }

    private int QuarantineCount()
    {
        try { return rt.Vault.List().Count; }
        catch (ScanEngineException) { return 0; }
    }

    /// <summary>The backend's {"detail": "..."} message, without the status prefix.</summary>
    private static string Detail(string message)
    {
        var i = message.IndexOf('{', StringComparison.Ordinal);
        if (i >= 0)
        {
            try
            {
                if (JsonNode.Parse(message[i..])?["detail"] is JsonValue v && v.TryGetValue<string>(out var d)) return d;
            }
            catch (JsonException) { }
        }
        return "The licence key was not accepted.";
    }

    private JsonObject Status()
    {
        var now = DateTimeOffset.UtcNow;
        var e = rt.Entitlement;
        var settings = rt.Settings;
        var detections = new JsonArray();
        foreach (var d in rt.Store.RecentDetections(10))
            detections.Add(new JsonObject
            {
                ["detected_at"] = d.DetectedAt, ["path"] = d.Path, ["threat_name"] = d.ThreatName,
                ["verdict"] = d.Verdict, ["action"] = d.Action,
            });
        var content = new JsonObject();
        foreach (var (k, v) in rt.ContentVersions) content[k] = v;
        var site = rt.Options.SiteUrl.TrimEnd('/');
        return new JsonObject
        {
            ["ok"] = true,
            ["product_name"] = rt.Options.ProductName,
            ["agent_version"] = SyncWorker.AgentVersion,
            ["state"] = e.IsProtectedAt(now) ? e.State : "expired",
            ["protected"] = e.IsProtectedAt(now),
            ["days_left"] = e.DaysLeft(now),
            ["trial_ends_at"] = e.TrialEndsAt,
            ["licence_expires_at"] = e.LicenceExpiresAt,
            ["licence_hint"] = e.LicenceHint,
            ["registered"] = rt.Credentials() is not null,
            ["realtime"] = rt.RealtimeActive,
            ["realtime_policy"] = rt.Options.RealtimeMonitoring,
            ["scan_running"] = rt.ScanRunning,
            ["scan_progress"] = rt.Progress is { } p ? new JsonObject
            {
                ["type"] = p.Type.ToString().ToLowerInvariant(), ["started_at"] = p.StartedAt, ["location"] = p.Location,
                ["index"] = p.Index, ["count"] = p.Count,
            } : null,
            ["last_scan_result"] = rt.Store.GetSetting("last_scan_result") is { } lr ? JsonNode.Parse(lr) : null,
            ["settings"] = new JsonObject
            {
                ["realtime"] = settings.RealtimeEnabled, ["scheduled_scans"] = settings.ScheduledScans,
                ["web_protection"] = settings.WebProtection,
                ["ransomware_protection"] = settings.RansomwareProtection,
                ["behaviour_monitoring"] = settings.BehaviourMonitoring,
                ["quiet_when_busy"] = settings.QuietWhenBusy,
                ["postpone_on_battery"] = settings.PostponeOnBattery,
                ["anti_tracker"] = settings.AntiTracker,
                ["exclusions"] = new JsonArray([.. settings.Exclusions.Select(x => (JsonNode?)JsonValue.Create(x))]),
                ["quick_scan_cron"] = rt.Options.QuickScanCron, ["full_scan_cron"] = rt.Options.FullScanCron,
            },
            ["web_protection"] = new JsonObject
            {
                ["enabled"] = settings.WebProtection, ["active"] = rt.WebProtectionWanted && rt.WebProtectionError is null,
                ["blocked_sites"] = rt.WebProtectionBlocked, ["error"] = rt.WebProtectionError,
                ["list_version"] = rt.ContentVersions.TryGetValue("reputation", out var wv) ? wv : null,
            },
            ["anti_tracker"] = new JsonObject
            {
                ["enabled"] = settings.AntiTracker, ["active"] = rt.AntiTrackerWanted && rt.WebProtectionError is null, ["blocked"] = rt.TrackersBlocked,
            },
            ["ransomware"] = RansomStatus(settings),
            ["network"] = rt.Network?.DeepClone(),
            ["privacy"] = rt.Privacy?.DeepClone(),
            ["profile"] = rt.UserBusyUntil > DateTimeOffset.UtcNow ? rt.UserBusyReason ?? "busy" : null,
            ["boot_scan_pending"] = rt.Store.GetSetting("boot_scan_pending") == "1",
            ["behaviour"] = new JsonObject
            {
                ["enabled"] = settings.BehaviourMonitoring, ["active"] = rt.BehaviourMonitorActive, ["error"] = rt.BehaviourError,
            },
            ["engine_version"] = ScanEngine.Version,
            ["last_sync_at"] = rt.LastSyncAt,
            ["last_sync_error"] = rt.LastSyncError,
            ["last_update_check_at"] = rt.LastContentCheckAt,
            ["last_quick_scan"] = rt.Store.LastScanFinished("quick"),
            ["last_full_scan"] = rt.Store.LastScanFinished("full"),
            ["detection_count"] = rt.Store.DetectionCount(),
            ["quarantined"] = QuarantineCount(),
            ["content"] = content,
            ["recent_detections"] = detections,
            ["site_url"] = site,
            ["buy_url"] = string.IsNullOrEmpty(site) ? "" : site + "/#pricing",
        };
    }
}
