namespace Cyberfort.Agent.Core.Native;

public enum Verdict { Clean, Suspicious, Malicious, Error }

public sealed record Finding(
    string Method, string ThreatName, string? Family, string Severity, double Confidence, string Explanation);

public sealed record FileResult(
    string Path, string? Sha256, long Size, Verdict Verdict, IReadOnlyList<Finding> Findings, string? Error, bool Cached)
{
    /// <summary>Highest-confidence finding, preferring definitive (signature/YARA) detections.</summary>
    public Finding? Primary => Findings
        .OrderByDescending(f => f.Method is "signature" or "yara")
        .ThenByDescending(f => f.Confidence)
        .FirstOrDefault();
}

public sealed record ScanReport(
    DateTimeOffset StartedAt, DateTimeOffset FinishedAt, long ObjectsScanned, string EngineVersion,
    long? SignatureVersion, long? YaraVersion, IReadOnlyList<FileResult> Results);

public sealed record QuarantineRecord(
    string Id, string OriginalPath, string Sha256, long Size, string ThreatName, DateTimeOffset QuarantinedAt);
