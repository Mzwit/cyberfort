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
/// Serves the tray app over a local named pipe (see <see cref="AgentPipe"/>). Signed-in users may read
/// status, start a quick/full scan and activate a licence key; nothing here can disable protection,
/// restore quarantined files or change settings.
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
                response = await DispatchAsync(req, timeout.Token);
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

    private async Task<JsonObject> DispatchAsync(JsonObject? req, CancellationToken ct)
    {
        switch (req?["cmd"]?.GetValue<string>())
        {
            case "status":
                return Status();
            case "scan":
                if (!rt.IsProtected) return Error("Your trial has ended. Enter a licence key to scan again.");
                if (rt.ScanRunning) return Error("A scan is already running.");
                var type = req["type"]?.GetValue<string>() == "full" ? ScanType.Full : ScanType.Quick;
                _ = rt.RunScanAsync(type, CancellationToken.None);
                return new JsonObject { ["ok"] = true, ["message"] = $"{type} scan started." };
            case "activate":
                return await ActivateAsync(req["key"]?.GetValue<string>() ?? "", ct);
            default:
                return Error("unknown command");
        }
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
            ["realtime"] = rt.Options.RealtimeMonitoring && e.IsProtectedAt(now),
            ["scan_running"] = rt.ScanRunning,
            ["last_quick_scan"] = rt.Store.LastScanFinished("quick"),
            ["last_full_scan"] = rt.Store.LastScanFinished("full"),
            ["detection_count"] = rt.Store.DetectionCount(),
            ["quarantined"] = rt.Vault.List().Count,
            ["content"] = content,
            ["recent_detections"] = detections,
            ["site_url"] = site,
            ["buy_url"] = string.IsNullOrEmpty(site) ? "" : site + "/#pricing",
        };
    }
}
