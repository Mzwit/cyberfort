using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Security;

namespace Cyberfort.Agent.Core.Backend;

public sealed record DeviceCredentials(Guid DeviceId, string DeviceSecret, Guid OrganisationId);

public sealed record EnrollRequest(
    string EnrollmentToken, string Platform, string Hostname, string OsName, string OsVersion,
    string? OsBuild, string? Architecture, string AgentVersion, string? HardwareFingerprint = null,
    string? DevicePublicKey = null);

public sealed record ConsumerEnrollRequest(
    string Platform, string Hostname, string OsName, string OsVersion, string? OsBuild, string? Architecture,
    string AgentVersion, string HardwareFingerprint, string? DevicePublicKey = null);

public sealed record HeartbeatResponse(DateTimeOffset ServerTime, Guid? PolicyId, int? PolicyVersion,
    Licensing.EntitlementInfo? Entitlement = null);

/// <summary>A signed content package offered by GET /agent/content.</summary>
public sealed record ContentPackage(string Component, string Channel, long Version, string ArtifactUrl, string Sha256,
    long SizeBytes, string SigningKeyId);

public sealed class BackendException(HttpStatusCode status, string message) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
    /// <summary>4xx other than 401/408/429 will not succeed on retry (bad payload): stop retrying it.</summary>
    public bool Permanent => (int)Status is >= 400 and < 500 && Status is not (HttpStatusCode.Unauthorized or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests);
}

/// <summary>
/// Client for the CYBERFORT backend agent API (/api/v1/agent/*). HTTPS is required outside development;
/// production builds additionally pin the backend's public key (configured via <see cref="HttpMessageHandler"/>).
/// </summary>
public sealed class BackendClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly Func<DeviceCredentials?> _credentials;
    private string? _token;
    private DateTimeOffset _tokenExpiry;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private readonly IDeviceKeySigner? _signer;

    /// <param name="signer">Device-bound key; when present every token request carries a signed proof.</param>
    public BackendClient(HttpClient http, Func<DeviceCredentials?> credentials, IDeviceKeySigner? signer = null)
    {
        if (http.BaseAddress is null) throw new ArgumentException("HttpClient.BaseAddress must be set");
        _http = http;
        _credentials = credentials;
        _signer = signer;
    }

    private static StringContent JsonBody(object body) =>
        new(JsonSerializer.Serialize(body, Json.Options), Encoding.UTF8, "application/json");

    private static async Task<BackendException> Fail(HttpResponseMessage r, CancellationToken ct)
    {
        var text = await r.Content.ReadAsStringAsync(ct);
        return new BackendException(r.StatusCode, $"{(int)r.StatusCode} {r.ReasonPhrase}: {text[..Math.Min(text.Length, 500)]}");
    }

    public async Task<DeviceCredentials> EnrollAsync(EnrollRequest req, CancellationToken ct = default)
    {
        using var r = await _http.PostAsync("api/v1/agent/enroll", JsonBody(req), ct);
        if (!r.IsSuccessStatusCode) throw await Fail(r, ct);
        return (await r.Content.ReadFromJsonAsync<DeviceCredentials>(Json.Options, ct))!;
    }

    /// <summary>Consumer self-enrolment (public download): starts the free trial on the server.</summary>
    public async Task<DeviceCredentials> EnrollConsumerAsync(ConsumerEnrollRequest req, CancellationToken ct = default)
    {
        using var r = await _http.PostAsync("api/v1/agent/enroll-consumer", JsonBody(req), ct);
        if (!r.IsSuccessStatusCode) throw await Fail(r, ct);
        return (await r.Content.ReadFromJsonAsync<DeviceCredentials>(Json.Options, ct))!;
    }

    public async Task<Licensing.EntitlementInfo> GetEntitlementAsync(CancellationToken ct = default) =>
        JsonSerializer.Deserialize<Licensing.EntitlementInfo>(
            await SendAsync(HttpMethod.Get, "api/v1/agent/entitlement", null, ct), Json.Options)!;

    /// <summary>Activates a licence key on this device. 409 = seats in use, 422 = unknown/expired/revoked key.</summary>
    public async Task<Licensing.EntitlementInfo> ActivateLicenceAsync(string key, CancellationToken ct = default) =>
        JsonSerializer.Deserialize<Licensing.EntitlementInfo>(
            await SendAsync(HttpMethod.Post, "api/v1/agent/licence",
                JsonSerializer.Serialize(new { licence_key = key }, Json.Options), ct), Json.Options)!;

    public async Task<IReadOnlyList<ContentPackage>> GetContentAsync(CancellationToken ct = default) =>
        JsonSerializer.Deserialize<List<ContentPackage>>(
            await SendAsync(HttpMethod.Get, "api/v1/agent/content", null, ct), Json.Options) ?? [];

    /// <summary>
    /// Downloads a package artifact (the backend may redirect to a short-lived storage URL; the bearer
    /// token is not forwarded across hosts). Size and SHA-256 are checked against the offer; the
    /// signature is checked by the engine when the package is loaded.
    /// </summary>
    public async Task<byte[]> DownloadPackageAsync(ContentPackage p, CancellationToken ct = default)
    {
        const long maxBytes = 256L * 1024 * 1024;
        if (p.SizeBytes <= 0 || p.SizeBytes > maxBytes) throw new BackendException(HttpStatusCode.UnprocessableContent, "package size out of range");
        var url = new Uri(_http.BaseAddress!, p.ArtifactUrl);
        if (url.Scheme != Uri.UriSchemeHttps && url.Host != _http.BaseAddress!.Host)
            throw new BackendException(HttpStatusCode.UnprocessableContent, "package URL must be https");
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            if (url.Host == _http.BaseAddress!.Host)
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct, force: attempt > 0));
            using var r = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            if (r.StatusCode == HttpStatusCode.Unauthorized && attempt == 0) continue;
            if (!r.IsSuccessStatusCode) throw await Fail(r, ct);
            var data = await r.Content.ReadAsByteArrayAsync(ct);
            if (data.LongLength != p.SizeBytes) throw new BackendException(HttpStatusCode.UnprocessableContent, "package size mismatch");
            var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(data));
            if (!string.Equals(hash, p.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new BackendException(HttpStatusCode.UnprocessableContent, "package hash mismatch");
            return data;
        }
    }

    private async Task<string> TokenAsync(CancellationToken ct, bool force = false)
    {
        await _tokenLock.WaitAsync(ct);
        try
        {
            if (!force && _token is not null && DateTimeOffset.UtcNow < _tokenExpiry) return _token;
            var c = _credentials() ?? throw new InvalidOperationException("device is not enrolled");
            using var r = await _http.PostAsync("api/v1/agent/token",
                JsonBody(new
                {
                    device_id = c.DeviceId, device_secret = c.DeviceSecret,
                    proof = _signer is null ? null : DeviceProofs.Next(_signer, c.DeviceId),
                }), ct);
            if (!r.IsSuccessStatusCode) throw await Fail(r, ct);
            var body = (await r.Content.ReadFromJsonAsync<JsonObject>(ct))!;
            _token = body["access_token"]!.GetValue<string>();
            _tokenExpiry = DateTimeOffset.UtcNow.AddSeconds(body["expires_in"]!.GetValue<int>() - 60);
            return _token;
        }
        finally { _tokenLock.Release(); }
    }

    /// <summary>Binds an already-enrolled device to <paramref name="key"/> (one-time; the server refuses a second key).</summary>
    public async Task BindKeyAsync(IDeviceKeySigner key, CancellationToken ct = default)
    {
        var c = _credentials() ?? throw new InvalidOperationException("device is not enrolled");
        await TokenAsync(ct); // a signed token request must precede the bind proof (timestamps strictly increase)
        await SendAsync(HttpMethod.Post, "api/v1/agent/bind-key",
            JsonSerializer.Serialize(new { device_public_key = key.PublicKeySpki(), proof = DeviceProofs.Next(key, c.DeviceId) }, Json.Options), ct);
    }

    /// <summary>Sends an authenticated request, refreshing the device token once on 401.</summary>
    public async Task<string> SendAsync(HttpMethod method, string path, string? jsonBody, CancellationToken ct = default)
    {
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(method, path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct, force: attempt > 0));
            if (jsonBody is not null) req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
            using var r = await _http.SendAsync(req, ct);
            if (r.StatusCode == HttpStatusCode.Unauthorized && attempt == 0) continue;
            if (!r.IsSuccessStatusCode) throw await Fail(r, ct);
            return await r.Content.ReadAsStringAsync(ct);
        }
    }

    /// <summary>Vulnerability scan result for this device (raw JSON: assessed_at, inventory_at, items).</summary>
    public Task<string> GetVulnerabilitiesAsync(CancellationToken ct = default) =>
        SendAsync(HttpMethod.Get, "api/v1/agent/vulnerabilities", null, ct);

    public async Task<HeartbeatResponse> HeartbeatAsync(object heartbeat, CancellationToken ct = default) =>
        JsonSerializer.Deserialize<HeartbeatResponse>(
            await SendAsync(HttpMethod.Post, "api/v1/agent/heartbeat", JsonSerializer.Serialize(heartbeat, Json.Options), ct),
            Json.Options)!;

    public async Task<JsonNode?> GetPolicyAsync(CancellationToken ct = default) =>
        JsonNode.Parse(await SendAsync(HttpMethod.Get, "api/v1/agent/policy", null, ct));

    public void Dispose() => _tokenLock.Dispose();

    /// <summary>Delivers one outbox item. Kinds map to agent endpoints.</summary>
    public Task<string> DeliverAsync(string kind, string body, CancellationToken ct = default) => kind switch
    {
        "scan" => SendAsync(HttpMethod.Post, "api/v1/agent/scans", body, ct),
        "events" => SendAsync(HttpMethod.Post, "api/v1/agent/events", body, ct),
        "network_events" => SendAsync(HttpMethod.Post, "api/v1/agent/network-events", body, ct),
        "inventory" => SendAsync(HttpMethod.Put, "api/v1/agent/inventory", body, ct),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "unknown outbox kind"),
    };
}
