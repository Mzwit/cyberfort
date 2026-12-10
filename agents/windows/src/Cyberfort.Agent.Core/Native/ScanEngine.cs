using System.Text.Json;

namespace Cyberfort.Agent.Core.Native;

/// <summary>Managed wrapper over the Rust engine. Thread-safe for concurrent scans; content loads are serialised.</summary>
public sealed class ScanEngine : IDisposable
{
    private IntPtr _handle;
    private readonly ReaderWriterLockSlim _lock = new();

    public ScanEngine(IReadOnlyDictionary<string, string> trustedKeys, EngineOptions? options = null)
    {
        var cfg = new Dictionary<string, object>
        {
            ["trusted_keys"] = trustedKeys,
            ["engine"] = options ?? new EngineOptions(),
        };
        _handle = NativeMethods.cf_engine_new(JsonSerializer.Serialize(cfg, Json.Options));
        if (_handle == IntPtr.Zero)
        {
            throw new ScanEngineException($"engine init failed: {NativeMethods.LastError()}");
        }
    }

    public static string Version =>
        System.Runtime.InteropServices.Marshal.PtrToStringUTF8(NativeMethods.cf_engine_version()) ?? "unknown";

    /// <summary>Loads a signed package ("signatures", "yara", "ml_model" or "reputation"). Returns the installed version.</summary>
    public long LoadPackage(string component, byte[] package)
    {
        _lock.EnterWriteLock();
        try
        {
            ObjectDisposedException.ThrowIf(_handle == IntPtr.Zero, this);
            var v = NativeMethods.cf_engine_load_package(_handle, component, package, (nuint)package.Length);
            if (v < 0) throw new ScanEngineException($"loading {component} package failed: {NativeMethods.LastError()}");
            return v;
        }
        finally { _lock.ExitWriteLock(); }
    }

    /// <summary>Verified web-protection domains from the loaded "reputation" package, or null if none is loaded.</summary>
    public IReadOnlyList<string>? BlockedDomains() => DomainList(NativeMethods.cf_engine_blocked_domains);

    /// <summary>Tracking servers from the verified reputation package (empty if it has none; null if none loaded).</summary>
    public IReadOnlyList<string>? TrackerDomains() => DomainList(NativeMethods.cf_engine_tracker_domains);

    private string[]? DomainList(Func<IntPtr, IntPtr> get)
    {
        _lock.EnterReadLock();
        try
        {
            ObjectDisposedException.ThrowIf(_handle == IntPtr.Zero, this);
            var p = get(_handle);
            if (p == IntPtr.Zero) return null;
            try
            {
                var s = System.Runtime.InteropServices.Marshal.PtrToStringUTF8(p) ?? "";
                return s.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            }
            finally { NativeMethods.cf_string_free(p); }
        }
        finally { _lock.ExitReadLock(); }
    }

    public ScanReport Scan(string path)
    {
        _lock.EnterReadLock();
        try
        {
            ObjectDisposedException.ThrowIf(_handle == IntPtr.Zero, this);
            var json = NativeMethods.TakeString(NativeMethods.cf_engine_scan_path(_handle, path), "scan");
            return JsonSerializer.Deserialize<ScanReport>(json, Json.Options)
                   ?? throw new ScanEngineException("engine returned an empty report");
        }
        finally { _lock.ExitReadLock(); }
    }

    public void Dispose()
    {
        _lock.EnterWriteLock();
        try
        {
            if (_handle != IntPtr.Zero)
            {
                NativeMethods.cf_engine_free(_handle);
                _handle = IntPtr.Zero;
            }
        }
        finally { _lock.ExitWriteLock(); }
    }
}

public sealed record EngineOptions(
    long MaxFileSize = 512L * 1024 * 1024,
    long MaxContentScan = 64L * 1024 * 1024,
    long YaraTimeoutSecs = 10,
    IReadOnlyList<string>? Exclusions = null)
{
    public IReadOnlyList<string> Exclusions { get; init; } = Exclusions ?? [];
}
