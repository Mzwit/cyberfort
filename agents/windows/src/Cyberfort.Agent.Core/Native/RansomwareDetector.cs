using System.Text.Json;
using System.Text.Json.Nodes;

namespace Cyberfort.Agent.Core.Native;

/// <summary>Alert raised by the engine's behavioural ransomware detector.</summary>
public sealed record RansomwareAlert(double Confidence, int FilesAffected, IReadOnlyList<string> Reasons);

/// <summary>
/// Managed wrapper over the engine's ransomware detector (engines/scan-core/src/ransomware.rs).
/// Without the minifilter the service cannot tell which process wrote a file, so all activity is
/// observed as one stream (pid 0): it can warn and restore files, but cannot stop a specific process.
/// </summary>
public sealed class RansomwareDetector : IDisposable
{
    private IntPtr _h = NativeMethods.cf_ransom_new();
    private readonly Lock _gate = new();

    public RansomwareAlert? Write(string path, double entropy, bool existed, DateTimeOffset at) =>
        Observe(path, new JsonObject { ["Write"] = new JsonObject { ["entropy"] = entropy, ["existed"] = existed } }, at);

    public RansomwareAlert? Rename(string from, string to, DateTimeOffset at) =>
        Observe(from, new JsonObject { ["Rename"] = new JsonObject { ["to"] = to } }, at);

    public RansomwareAlert? Create(string path, DateTimeOffset at) => Observe(path, JsonValue.Create("Create"), at);

    private RansomwareAlert? Observe(string path, JsonNode op, DateTimeOffset at)
    {
        var ev = new JsonObject
        {
            ["ts_ms"] = at.ToUnixTimeMilliseconds(), ["pid"] = 0, ["process"] = "unknown", ["path"] = path, ["op"] = op,
        };
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_h == IntPtr.Zero, this);
            var p = NativeMethods.cf_ransom_observe(_h, ev.ToJsonString());
            if (p == IntPtr.Zero) return null;
            var a = JsonNode.Parse(NativeMethods.TakeString(p, "ransomware"))!;
            return new RansomwareAlert(a["confidence"]!.GetValue<double>(), a["files_affected"]!.GetValue<int>(),
                (a["reasons"] as JsonArray)?.Select(r => r!.GetValue<string>()).ToList() ?? []);
        }
    }

    /// <summary>Lets the detector alert again (after the user has dealt with an incident).</summary>
    public void Reset()
    {
        lock (_gate) if (_h != IntPtr.Zero) NativeMethods.cf_ransom_reset(_h, 0);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_h == IntPtr.Zero) return;
            NativeMethods.cf_ransom_free(_h);
            _h = IntPtr.Zero;
        }
    }
}
