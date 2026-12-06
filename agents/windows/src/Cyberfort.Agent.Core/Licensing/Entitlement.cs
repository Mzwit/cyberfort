using System.Text.Json;
using Cyberfort.Agent.Core.Native;

namespace Cyberfort.Agent.Core.Licensing;

/// <summary>What the backend says this device may do (GET /agent/entitlement, also in every heartbeat).</summary>
public sealed record EntitlementInfo(
    string State, bool Protected, DateTimeOffset? TrialEndsAt = null, DateTimeOffset? LicenceExpiresAt = null,
    string? LicenceHint = null, int? Seats = null)
{
    /// <summary>
    /// Whether protection should run now. The server's answer is re-checked against the local clock so a
    /// trial or licence still ends on time while the backend is unreachable.
    /// </summary>
    public bool IsProtectedAt(DateTimeOffset now) => State switch
    {
        "managed" => true,
        "licensed" => LicenceExpiresAt is null || LicenceExpiresAt > now,
        "trial" => TrialEndsAt is null || TrialEndsAt > now,
        _ => false,
    };

    /// <summary>Whole days left in the trial or licence (null when it does not end).</summary>
    public int? DaysLeft(DateTimeOffset now)
    {
        var end = State == "trial" ? TrialEndsAt : State == "licensed" ? LicenceExpiresAt : null;
        return end is null ? null : Math.Max(0, (int)Math.Ceiling((end.Value - now).TotalDays));
    }

    /// <summary>Before the first contact with the backend a consumer install runs a local trial.</summary>
    public static EntitlementInfo LocalTrial(DateTimeOffset installedAt, int trialDays) =>
        new("trial", true, installedAt.AddDays(trialDays));

    public string ToJson() => JsonSerializer.Serialize(this, Json.Options);

    public static EntitlementInfo? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<EntitlementInfo>(json, Json.Options); }
        catch (JsonException) { return null; }
    }
}
