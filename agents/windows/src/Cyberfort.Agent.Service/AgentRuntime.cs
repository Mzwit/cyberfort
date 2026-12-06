using System.Runtime.Versioning;
using System.Text.Json;
using System.Collections.Concurrent;
using Cyberfort.Agent.Core.Backend;
using Cyberfort.Agent.Core.Licensing;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Core.Security;
using Cyberfort.Agent.Core.Storage;
using Microsoft.Extensions.Options;

namespace Cyberfort.Agent.Service;

/// <summary>Owns the long-lived agent components. Windows-only (DPAPI, registry, WMI).</summary>
[SupportedOSPlatform("windows")]
public sealed class AgentRuntime : IDisposable
{
    public AgentOptions Options { get; }
    public AgentStore Store { get; }
    public ScanEngine Engine { get; }
    public QuarantineVault Vault { get; }
    public ScanService Scanner { get; }
    public BackendClient? Backend { get; private set; }
    private CngDeviceKey? _deviceKey;
    public DateTimeOffset InstalledAt { get; }
    private readonly ProtectedSecretFile _credentialFile;
    private readonly HttpClient? _http;
    private readonly ILogger<AgentRuntime> _log;
    public string ContentDirectory { get; }
    /// <summary>Installed version per content component.</summary>
    public ConcurrentDictionary<string, long> ContentVersions { get; } = new(StringComparer.Ordinal);
    /// <summary>Set by the pipe server or after a licence change to make the sync worker run now.</summary>
    public SemaphoreSlim SyncNow { get; } = new(0, 1);
    private int _scanRunning;
    public bool ScanRunning => Volatile.Read(ref _scanRunning) == 1;

    public AgentRuntime(IOptions<AgentOptions> options, ILogger<ScanService> scanLog, ILogger<AgentRuntime> log)
    {
        Options = options.Value;
        _log = log;
        if (Options.TrustedKeys.Count == 0)
            throw new InvalidOperationException("No trusted content-signing keys configured (Agent:TrustedKeys).");
        Directory.CreateDirectory(Options.DataDirectory);
        Store = new AgentStore(Path.Combine(Options.DataDirectory, "agent.db"));
        InstalledAt = DateTimeOffset.TryParse(Store.GetSetting("installed_at"), System.Globalization.CultureInfo.InvariantCulture, out var t) ? t : DateTimeOffset.UtcNow;
        Store.SetSetting("installed_at", InstalledAt.ToString("O"));

        Engine = new ScanEngine(Options.TrustedKeys, new EngineOptions(Exclusions: Options.Exclusions));
        var contentDir = ContentDirectory = Path.Combine(Options.DataDirectory, "content");
        foreach (var component in new[] { "signatures", "yara", "ml_model" })
        {
            var pkg = Path.Combine(contentDir, component + ".pkg");
            if (!File.Exists(pkg))
            {
                log.LogWarning("No {Component} package at {Path}; that detection layer is inactive", component, pkg);
                continue;
            }
            try
            {
                var v = Engine.LoadPackage(component, File.ReadAllBytes(pkg));
                ContentVersions[component] = v;
                log.LogInformation("Loaded {Component} v{Version}", component, v);
            }
            catch (ScanEngineException e)
            {
                // Never run unverified content; keep running with the remaining layers and report it.
                log.LogError("Rejected {Component} package: {Error}", component, e.Message);
                Store.Enqueue("events", EventJson("content.rejected", "high", $"{component} package rejected: {e.Message}"));
            }
        }

        var vaultKey = new ProtectedSecretFile(Path.Combine(Options.DataDirectory, "keys", "vault.key"), new DpapiSecretProtector("vault"));
        Vault = new QuarantineVault(Path.Combine(Options.DataDirectory, "quarantine"), vaultKey.GetOrCreate(32));
        Scanner = new ScanService(Engine, Vault, Store, scanLog)
        {
            Policy = new ScanPolicy(Options.AutoQuarantine, Options.AutoQuarantineMinConfidence),
        };

        _credentialFile = new ProtectedSecretFile(Path.Combine(Options.DataDirectory, "keys", "device.cred"), new DpapiSecretProtector("device"));
        if (!string.IsNullOrWhiteSpace(Options.BackendUrl))
        {
            var uri = new Uri(Options.BackendUrl.EndsWith('/') ? Options.BackendUrl : Options.BackendUrl + "/");
            if (uri.Scheme != Uri.UriSchemeHttps && !Options.AllowInsecureHttp)
                throw new InvalidOperationException("BackendUrl must use HTTPS.");
            _http = new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) };
            _deviceKey = CngDeviceKey.Open();
            Backend = new BackendClient(_http, Credentials, _deviceKey);
        }
    }

    /// <summary>Last entitlement from the backend; before the first contact a consumer install runs a local trial.</summary>
    public EntitlementInfo Entitlement
    {
        get
        {
            var e = EntitlementInfo.FromJson(Store.GetSetting("entitlement_json"));
            if (e is not null) return e;
            return Options.ConsumerMode ? EntitlementInfo.LocalTrial(InstalledAt, Options.TrialDays) : new EntitlementInfo("managed", true);
        }
    }

    public void SaveEntitlement(EntitlementInfo e)
    {
        var before = Entitlement;
        Store.SetSetting("entitlement_json", e.ToJson());
        if (before.State != e.State)
        {
            _log.LogInformation("Entitlement changed: {Before} -> {After}", before.State, e.State);
            Store.Enqueue("events", EventJson("licence.state", e.IsProtectedAt(DateTimeOffset.UtcNow) ? "info" : "medium",
                $"Protection state {before.State} -> {e.State}"));
        }
    }

    /// <summary>Whether scanning and real-time protection should run (trial or licence valid, or managed).</summary>
    public bool IsProtected => Entitlement.IsProtectedAt(DateTimeOffset.UtcNow);

    /// <summary>Verifies (signature, anti-rollback) and installs a content package, then keeps it on disk.</summary>
    public long InstallPackage(string component, byte[] package)
    {
        var v = Engine.LoadPackage(component, package);
        Directory.CreateDirectory(ContentDirectory);
        var target = Path.Combine(ContentDirectory, component + ".pkg");
        var tmp = target + ".tmp";
        File.WriteAllBytes(tmp, package);
        File.Move(tmp, target, overwrite: true);
        ContentVersions[component] = v;
        return v;
    }

    /// <summary>Runs a quick or full scan in the background; only one scheduled or user-requested scan at a time.</summary>
    public async Task<ScanOutcome?> RunScanAsync(ScanType type, CancellationToken ct)
    {
        if (Interlocked.CompareExchange(ref _scanRunning, 1, 0) != 0) return null;
        try
        {
            return await Task.Run(() => Scanner.Scan(type, type == ScanType.Full ? ScanTargets.Full() : ScanTargets.Quick()), ct);
        }
        finally { Volatile.Write(ref _scanRunning, 0); }
    }

    public void RequestSync()
    {
        try { SyncNow.Release(); } catch (SemaphoreFullException) { }
    }

    public DeviceCredentials? Credentials()
    {
        var raw = _credentialFile.Read();
        return raw is null ? null : JsonSerializer.Deserialize<DeviceCredentials>(raw, Json.Options);
    }

    public void SaveCredentials(DeviceCredentials c) => _credentialFile.Write(JsonSerializer.SerializeToUtf8Bytes(c, Json.Options));

    /// <summary>Key registered at enrolment (TPM when available, else non-exportable software CNG key).</summary>
    public CngDeviceKey EnrolmentKey() => _deviceKey ??= CngDeviceKey.OpenOrCreate();

    public void MarkKeyBound() => Store.SetSetting("key_bound", "1");

    /// <summary>
    /// Devices enrolled before key binding: register the CNG key once, then sign every token request.
    /// A 409 means the server already holds a key for this device (nothing more the agent can do).
    /// </summary>
    public async Task EnsureKeyBoundAsync(CancellationToken ct)
    {
        if (Backend is null || _http is null || Store.GetSetting("key_bound") == "1") return;
        var key = EnrolmentKey();
        try
        {
            await Backend.BindKeyAsync(key, ct);
        }
        catch (BackendException e) when (e.Status == System.Net.HttpStatusCode.Conflict) { }
        MarkKeyBound();
        var old = Backend;
        Backend = new BackendClient(_http, Credentials, key);
        old.Dispose();
    }

    public static string EventJson(string type, string severity, string summary) =>
        JsonSerializer.Serialize(new
        {
            events = new[]
            {
                new
                {
                    client_event_id = Guid.NewGuid().ToString("N"), event_type = type, severity, source = "agent_service",
                    summary, occurred_at = DateTimeOffset.UtcNow,
                },
            },
        });

    public void Dispose()
    {
        Backend?.Dispose();
        _deviceKey?.Dispose();
        _http?.Dispose();
        Engine.Dispose();
        Store.Dispose();
    }
}
