using System.Runtime.Versioning;
using System.Text.Json;
using Cyberfort.Agent.Core.Backend;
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

    public AgentRuntime(IOptions<AgentOptions> options, ILogger<ScanService> scanLog, ILogger<AgentRuntime> log)
    {
        Options = options.Value;
        if (Options.TrustedKeys.Count == 0)
            throw new InvalidOperationException("No trusted content-signing keys configured (Agent:TrustedKeys).");
        Directory.CreateDirectory(Options.DataDirectory);
        Store = new AgentStore(Path.Combine(Options.DataDirectory, "agent.db"));
        InstalledAt = DateTimeOffset.TryParse(Store.GetSetting("installed_at"), System.Globalization.CultureInfo.InvariantCulture, out var t) ? t : DateTimeOffset.UtcNow;
        Store.SetSetting("installed_at", InstalledAt.ToString("O"));

        Engine = new ScanEngine(Options.TrustedKeys, new EngineOptions(Exclusions: Options.Exclusions));
        var contentDir = Path.Combine(Options.DataDirectory, "content");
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
