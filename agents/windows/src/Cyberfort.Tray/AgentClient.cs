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
            await using var pipe = new NamedPipeClientStream(".", AgentPipe.Name, PipeDirection.InOut, PipeOptions.Asynchronous);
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
