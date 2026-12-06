using System.Text.Json;
using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Storage;
using Microsoft.Extensions.Logging;

namespace Cyberfort.Agent.Core.Scanning;

public enum ScanType { Quick, Full, Custom, Removable, Download, Scheduled, Realtime }

public sealed record ScanPolicy(bool AutoQuarantine = true, double AutoQuarantineMinConfidence = 0.9);

public sealed record DetectionAction(FileResult Result, string ActionTaken, string? QuarantineId, string? Error);

public sealed record ScanOutcome(string ClientScanId, ScanType Type, ScanReport Report, IReadOnlyList<DetectionAction> Actions);

/// <summary>
/// Runs scans with the native engine, applies the remediation policy, records results locally and queues
/// them for the backend. Only *malicious* verdicts from definitive methods (or ≥ threshold confidence) are
/// auto-quarantined; suspicious heuristic results are reported for the user/analyst to decide.
/// </summary>
public sealed class ScanService(ScanEngine engine, QuarantineVault vault, AgentStore store, ILogger<ScanService> log)
{
    public ScanPolicy Policy { get; set; } = new();

    /// <summary>Files and folders the user chose to skip. Read on every scan so changes apply at once.</summary>
    public Func<IReadOnlyCollection<string>> Exclusions { get; set; } = () => [];

    /// <summary>True when <paramref name="path"/> is an excluded file or lies inside an excluded folder.</summary>
    public static bool IsExcluded(string path, IReadOnlyCollection<string> exclusions)
    {
        foreach (var raw in exclusions)
        {
            var ex = raw.TrimEnd('\\', '/');
            if (ex.Length == 0) continue;
            if (path.Equals(ex, StringComparison.OrdinalIgnoreCase)) return true;
            if (path.Length > ex.Length && path.StartsWith(ex, StringComparison.OrdinalIgnoreCase)
                && path[ex.Length] is '\\' or '/') return true;
        }
        return false;
    }

    /// <param name="progress">Called before each location is scanned with (location, index, count).</param>
    public ScanOutcome Scan(ScanType type, IEnumerable<string> roots, Action<string, int, int>? progress = null)
    {
        var exclusions = Exclusions();
        var id = Guid.NewGuid().ToString("N");
        var started = DateTimeOffset.UtcNow;
        var results = new List<FileResult>();
        long scanned = 0;
        string engineVersion = ScanEngine.Version;
        long? sigVersion = null, yaraVersion = null;
        var list = roots.Distinct(StringComparer.OrdinalIgnoreCase).Where(r => !IsExcluded(r, exclusions)).ToList();
        for (var i = 0; i < list.Count; i++)
        {
            var root = list[i];
            if (!Path.Exists(root))
            {
                continue;
            }
            progress?.Invoke(root, i, list.Count);
            var r = engine.Scan(root);
            scanned += r.ObjectsScanned;
            results.AddRange(exclusions.Count == 0 ? r.Results : r.Results.Where(x => !IsExcluded(x.Path, exclusions)));
            sigVersion = r.SignatureVersion;
            yaraVersion = r.YaraVersion;
        }
        var report = new ScanReport(started, DateTimeOffset.UtcNow, scanned, engineVersion, sigVersion, yaraVersion, results);
        var actions = results.Where(r => r.Verdict is Verdict.Malicious or Verdict.Suspicious).Select(Remediate).ToList();
        var outcome = new ScanOutcome(id, type, report, actions);
        if (type == ScanType.Realtime && actions.Count == 0)
        {
            return outcome; // clean on-access checks are not individually recorded or uploaded
        }
        var body = ToBackendJson(outcome);
        store.RecordScan(id, type.ToString().ToLowerInvariant(), report, JsonSerializer.Serialize(report, Json.Options));
        store.Enqueue("scan", body.ToJsonString());
        if (actions.Count > 0)
        {
            store.Enqueue("events", EventsJson(outcome).ToJsonString());
            foreach (var a in actions)
                store.RecordDetection(a.Result.Path, a.Result.Primary?.ThreatName ?? "unknown",
                    a.Result.Verdict.ToString().ToLowerInvariant(), a.ActionTaken);
        }
        log.LogInformation("Scan {Id} ({Type}) finished: {Scanned} objects, {Detections} detections, {Errors} errors",
            id, type, scanned, actions.Count, results.Count(r => r.Verdict == Verdict.Error));
        return outcome;
    }

    private DetectionAction Remediate(FileResult r)
    {
        var p = r.Primary!;
        var definitive = r.Verdict == Verdict.Malicious && p.Confidence >= Policy.AutoQuarantineMinConfidence;
        if (!Policy.AutoQuarantine || !definitive)
        {
            return new DetectionAction(r, "none", null, null);
        }
        try
        {
            var rec = vault.Quarantine(r.Path, p.ThreatName);
            log.LogWarning("Quarantined {Path} ({Threat})", r.Path, p.ThreatName);
            return new DetectionAction(r, "quarantined", rec.Id, null);
        }
        catch (ScanEngineException e)
        {
            // e.g. file locked by a running process: report honestly as not quarantined.
            log.LogError("Could not quarantine {Path}: {Error}", r.Path, e.Message);
            return new DetectionAction(r, "none", null, e.Message);
        }
    }

    /// <summary>Body for POST /api/v1/agent/scans (see backend ScanReport schema).</summary>
    public static JsonObject ToBackendJson(ScanOutcome o)
    {
        var actions = o.Actions.ToDictionary(a => a.Result.Path, StringComparer.Ordinal);
        var results = new JsonArray();
        foreach (var r in o.Report.Results)
        {
            var p = r.Primary;
            var item = new JsonObject
            {
                ["object_path"] = r.Path,
                ["sha256"] = r.Sha256,
                ["verdict"] = r.Verdict.ToString().ToLowerInvariant(),
                ["detection_method"] = p?.Method,
                ["threat_name"] = p?.ThreatName,
                ["confidence"] = p?.Confidence,
                ["explanation"] = r.Error ?? p?.Explanation,
            };
            if (p is not null && r.Verdict != Verdict.Error)
            {
                actions.TryGetValue(r.Path, out var a);
                item["threat"] = new JsonObject
                {
                    ["threat_name"] = p.ThreatName,
                    ["family"] = p.Family,
                    ["severity"] = p.Severity,
                    ["detection_method"] = p.Method,
                    ["confidence"] = p.Confidence,
                    ["explanation"] = p.Explanation,
                    ["action_taken"] = a?.ActionTaken ?? "none",
                };
            }
            results.Add(item);
        }
        var scanType = o.Type switch
        {
            ScanType.Quick => "quick", ScanType.Full => "full", ScanType.Custom => "custom", ScanType.Removable => "removable",
            ScanType.Download => "download", ScanType.Scheduled => "scheduled", _ => "realtime",
        };
        return new JsonObject
        {
            ["client_scan_id"] = o.ClientScanId,
            ["scan_type"] = scanType,
            ["status"] = "completed",
            ["started_at"] = o.Report.StartedAt.ToString("O"),
            ["finished_at"] = o.Report.FinishedAt.ToString("O"),
            ["objects_scanned"] = o.Report.ObjectsScanned,
            ["engine_version"] = o.Report.EngineVersion,
            ["signature_version"] = o.Report.SignatureVersion?.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["results"] = results,
        };
    }

    private static JsonObject EventsJson(ScanOutcome o)
    {
        var events = new JsonArray();
        foreach (var a in o.Actions)
        {
            var p = a.Result.Primary!;
            events.Add(new JsonObject
            {
                ["client_event_id"] = $"{o.ClientScanId}-{events.Count}",
                ["event_type"] = a.ActionTaken == "quarantined" ? "threat.quarantined" : "threat.detected",
                ["severity"] = p.Severity,
                ["source"] = "scan_service",
                ["summary"] = $"{p.ThreatName} in {Path.GetFileName(a.Result.Path)} ({a.ActionTaken})",
                ["details"] = new JsonObject
                {
                    ["path"] = a.Result.Path, ["sha256"] = a.Result.Sha256, ["method"] = p.Method,
                    ["confidence"] = p.Confidence, ["quarantine_id"] = a.QuarantineId, ["error"] = a.Error,
                },
                ["occurred_at"] = o.Report.FinishedAt.ToString("O"),
            });
        }
        return new JsonObject { ["events"] = events };
    }
}
