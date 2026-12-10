using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Backend;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Core.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cyberfort.Agent.Tests;

/// <summary>
/// Agent ↔ real backend. Runs when CYBERFORT_E2E_API (e.g. http://127.0.0.1:8765/) and
/// CYBERFORT_E2E_ENROLL_TOKEN are set; otherwise it returns without asserting (reported in the README).
/// </summary>
public class EndToEndTests
{
    [Fact]
    public async Task Enroll_heartbeat_scan_and_deliver_outbox()
    {
        var api = Environment.GetEnvironmentVariable("CYBERFORT_E2E_API");
        var token = Environment.GetEnvironmentVariable("CYBERFORT_E2E_ENROLL_TOKEN");
        if (string.IsNullOrEmpty(api) || string.IsNullOrEmpty(token)) return;

        using var tmp = new TempDir();
        using var http = new HttpClient { BaseAddress = new Uri(api) };
        DeviceCredentials? creds = null;
        using var key = new Cyberfort.Agent.Core.Security.SoftwareDeviceKey();
        using var client = new BackendClient(http, () => creds, key);
        creds = await client.EnrollAsync(new EnrollRequest(token, "windows", "E2E-HOST", "Windows 11 Pro", "10.0.26200", "26200.1", "x64", "0.1.0",
            DevicePublicKey: key.PublicKeySpki()));
        Assert.NotEqual(Guid.Empty, creds.DeviceId);
        // Key-bound device: the secret alone must not yield a token.
        using (var unsigned = new BackendClient(http, () => creds))
            await Assert.ThrowsAsync<BackendException>(() => unsigned.HeartbeatAsync(new { agent_version = "0.1.0" }));

        var hb = await client.HeartbeatAsync(new { agent_version = "0.1.0", protection = new { realtime_protection = true } });
        Assert.True(hb.ServerTime > DateTimeOffset.UtcNow.AddMinutes(-5));

        using var engine = Fixtures.LoadedEngine();
        using var store = new AgentStore(tmp.Sub("db/agent.db"));
        var vault = new QuarantineVault(System.IO.Path.GetDirectoryName(tmp.Sub("vault/x"))!, new byte[32]);
        var svc = new ScanService(engine, vault, store, NullLogger<ScanService>.Instance);
        File.WriteAllBytes(tmp.Sub("scan/eicar.com"), Fixtures.Eicar);
        svc.Scan(ScanType.Quick, [System.IO.Path.GetDirectoryName(tmp.Sub("scan/x"))!]);
        store.Enqueue("inventory", """{"collected_at":"2026-12-05T10:00:00Z","items":[{"name":"7-Zip 24.08 (x64)","vendor":"Igor Pavlov","version":"24.08"}]}""");

        foreach (var item in store.DueOutbox(10, DateTimeOffset.UtcNow))
        {
            var resp = JsonNode.Parse(await client.DeliverAsync(item.Kind, item.Body));
            if (item.Kind == "scan") Assert.Equal(1, resp!["threats_found"]!.GetValue<int>());
            if (item.Kind == "events") Assert.Equal(1, resp!["accepted"]!.GetValue<int>());
            store.MarkSent(item.Id);
        }
        Assert.Equal(0, store.OutboxCount());
    }

    /// <summary>
    /// Consumer install path (public download): self-enrolment with a device-bound key, signed token,
    /// heartbeat, inventory upload and the vulnerability scan result. Needs a backend started with
    /// CYBERFORT_CONSUMER_ORG_SLUG naming an existing organisation; runs when CYBERFORT_E2E_CONSUMER=1.
    /// </summary>
    [Fact]
    public async Task Consumer_enrol_token_inventory_and_vulnerabilities()
    {
        var api = Environment.GetEnvironmentVariable("CYBERFORT_E2E_API");
        if (string.IsNullOrEmpty(api) || Environment.GetEnvironmentVariable("CYBERFORT_E2E_CONSUMER") != "1") return;

        using var http = new HttpClient { BaseAddress = new Uri(api) };
        DeviceCredentials? creds = null;
        using var key = new Cyberfort.Agent.Core.Security.SoftwareDeviceKey();
        using var client = new BackendClient(http, () => creds, key);
        var fingerprint = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        creds = await client.EnrollConsumerAsync(new ConsumerEnrollRequest("windows", "E2E-CONSUMER", "Windows 11 Home",
            "10.0.26100", "24H2", "x64", "1.1.1", fingerprint, key.PublicKeySpki()));
        var hb = await client.HeartbeatAsync(new { agent_version = "1.1.1", os_version = "10.0.26100.1000", os_build = "24H2" });
        Assert.Equal("trial", hb.Entitlement?.State);
        await client.DeliverAsync("inventory",
            $$"""{"collected_at":"{{DateTimeOffset.UtcNow.AddMinutes(-1):O}}","items":[{"name":"7-Zip 24.08 (x64)","vendor":"Igor Pavlov","version":"24.08"}]}""");
        var v = JsonNode.Parse(await client.GetVulnerabilitiesAsync())!;
        Assert.NotNull(v["inventory_at"]);
        Assert.NotNull(v["items"] as JsonArray);
        // A second token request (fresh proof) still works: proofs must keep increasing across requests.
        using var again = new BackendClient(http, () => creds, key);
        await again.GetEntitlementAsync();
    }
}
