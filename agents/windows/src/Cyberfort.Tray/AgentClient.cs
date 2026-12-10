using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Ipc;

namespace Cyberfort.Tray;

/// <summary>Talks to the CYBERFORT service over its local control pipe.</summary>
internal static class AgentClient
{
    public const string OpenEventName = @"Local\CyberfortTray.Open.v1";

    public static async Task<JsonObject> SendAsync(object request, int timeoutMs = 5000)
    {
        try
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            // Identification lets the service check whether this window runs elevated (for admin-only changes).
            await using var pipe = new NamedPipeClientStream(".", AgentPipe.Name, PipeDirection.InOut, PipeOptions.Asynchronous,
                System.Security.Principal.TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(cts.Token);
            var req = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request) + "\n");
            await pipe.WriteAsync(req, cts.Token);
            await pipe.FlushAsync(cts.Token);
            using var reader = new StreamReader(pipe, Encoding.UTF8);
            var line = await reader.ReadLineAsync(cts.Token);
            return JsonNode.Parse(line ?? "{}") as JsonObject ?? Offline("Empty response from the service.");
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or TimeoutException or UnauthorizedAccessException or JsonException)
        {
            return Offline("The CYBERFORT service is not running.");
        }
    }

    private static JsonObject Offline(string message) => new() { ["ok"] = false, ["offline"] = true, ["message"] = message };

    public static Task<JsonObject> StatusAsync() => SendAsync(new { cmd = "status" });
    public static Task<JsonObject> ScanAsync(bool full) => SendAsync(new { cmd = "scan", type = full ? "full" : "quick" });
    public static Task<JsonObject> ActivateAsync(string key) => SendAsync(new { cmd = "activate", key }, 30000);
    public static Task<JsonObject> CustomScanAsync(IEnumerable<string> paths) => SendAsync(new { cmd = "scan", type = "custom", paths });
    public static Task<JsonObject> UpdateNowAsync() => SendAsync(new { cmd = "update_now" });
    public static Task<JsonObject> HistoryAsync() => SendAsync(new { cmd = "history" }, 15000);
    public static Task<JsonObject> ClearHistoryAsync() => SendAsync(new { cmd = "clear_history" });
    public static Task<JsonObject> VulnerabilitiesAsync() => SendAsync(new { cmd = "vulnerabilities" }, 15000);
    public static Task<JsonObject> VulnScanAsync() => SendAsync(new { cmd = "vuln_scan" });
    public static Task<JsonObject> FileSafeRecentAsync() => SendAsync(new { cmd = "filesafe_recent" }, 15000);
    public static Task<JsonObject> QuarantineAsync() => SendAsync(new { cmd = "quarantine_list" }, 15000);
    public static Task<JsonObject> DeleteQuarantinedAsync(string id) => SendAsync(new { cmd = "quarantine_delete", id }, 15000);

    /// <summary>
    /// Sends a request that may need administrator rights. If the service says so, the same request is
    /// re-sent from a short-lived elevated copy of this app (Windows asks the user for approval).
    /// </summary>
    public static async Task<JsonObject> SendWithElevationAsync(JsonObject request)
    {
        var r = await SendAsync(request, 30000);
        if (r.Bool("ok") || !r.Bool("needs_admin")) return r;
        var arg = Convert.ToBase64String(Encoding.UTF8.GetBytes(request.ToJsonString()));
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, $"--admin {arg}")
            {
                UseShellExecute = true, Verb = "runas",
            });
            if (p is null) return new JsonObject { ["ok"] = false, ["message"] = "Couldn't ask Windows for administrator approval." };
            await p.WaitForExitAsync();
            return p.ExitCode == 0
                ? new JsonObject { ["ok"] = true, ["message"] = "Done." , ["elevated"] = true }
                : new JsonObject { ["ok"] = false, ["message"] = "The change wasn't made.", ["elevated"] = true };
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return new JsonObject { ["ok"] = false, ["message"] = "Administrator approval was cancelled, so nothing was changed." };
        }
    }

    /// <summary>Commands the elevated helper (--admin) is allowed to send.</summary>
    public static readonly string[] AdminCommands = ["quarantine_restore", "settings_set", "filesafe_restore", "ransom_restore", "firewall_on", "firewall_block", "firewall_unblock", "junk_clean", "startup_set", "rescue_offline"];

    /// <summary>Asks the already-running tray instance to show its window.</summary>
    public static void SignalOpen()
    {
        try
        {
            using var ev = EventWaitHandle.OpenExisting(OpenEventName);
            ev.Set();
        }
        catch (WaitHandleCannotBeOpenedException) { }
    }
}

internal static class Json
{
    public static string? Str(this JsonObject o, string k) => o[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    public static bool Bool(this JsonObject o, string k) => o[k] is JsonValue v && v.TryGetValue<bool>(out var b) && b;
    public static long? Long(this JsonObject o, string k) => o[k] is JsonValue v && v.TryGetValue<long>(out var n) ? n : null;
    public static DateTimeOffset? Date(this JsonObject o, string k) =>
        o.Str(k) is { } s && DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d : null;
}
