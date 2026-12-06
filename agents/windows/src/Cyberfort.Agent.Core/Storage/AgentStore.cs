using Microsoft.Data.Sqlite;

namespace Cyberfort.Agent.Core.Storage;

/// <summary>
/// Local SQLite store: settings, an outbox of pending backend uploads (so detections made offline are
/// delivered later, exactly once thanks to client-side idempotency keys), and local scan history for the UI.
/// </summary>
public sealed class AgentStore : IDisposable
{
    private readonly SqliteConnection _db;
    private readonly Lock _gate = new();

    public AgentStore(string path)
    {
        if (path != ":memory:") Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _db.Open();
        Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
        Exec("""
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL,
                last_error TEXT);
            CREATE INDEX IF NOT EXISTS ix_outbox_next ON outbox(next_attempt_at);
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                objects_scanned INTEGER NOT NULL,
                threats_found INTEGER NOT NULL,
                errors INTEGER NOT NULL,
                report_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detected_at TEXT NOT NULL,
                path TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                verdict TEXT NOT NULL,
                action TEXT NOT NULL);
            """);
    }

    private void Exec(string sql, params (string, object?)[] args)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = sql;
            foreach (var (k, v) in args) cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
    }

    private T? Scalar<T>(string sql, params (string, object?)[] args)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = sql;
            foreach (var (k, v) in args) cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
            var r = cmd.ExecuteScalar();
            return r is null or DBNull ? default : (T)Convert.ChangeType(r, typeof(T), System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    public string? GetSetting(string key) => Scalar<string>("SELECT value FROM settings WHERE key=$k", ("$k", key));

    public void SetSetting(string key, string value) =>
        Exec("INSERT INTO settings(key,value) VALUES($k,$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
             ("$k", key), ("$v", value));

    public void Enqueue(string kind, string body) =>
        Exec("INSERT INTO outbox(kind,body,created_at,next_attempt_at) VALUES($k,$b,$t,$t)",
             ("$k", kind), ("$b", body), ("$t", DateTimeOffset.UtcNow.ToString("O")));

    public sealed record OutboxItem(long Id, string Kind, string Body, int Attempts);

    public IReadOnlyList<OutboxItem> DueOutbox(int max, DateTimeOffset now)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT id,kind,body,attempts FROM outbox WHERE next_attempt_at <= $n ORDER BY id LIMIT $m";
            cmd.Parameters.AddWithValue("$n", now.ToString("O"));
            cmd.Parameters.AddWithValue("$m", max);
            using var r = cmd.ExecuteReader();
            var items = new List<OutboxItem>();
            while (r.Read()) items.Add(new(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetInt32(3)));
            return items;
        }
    }

    public void MarkSent(long id) => Exec("DELETE FROM outbox WHERE id=$i", ("$i", id));

    /// <summary>Exponential backoff with a 1-hour cap. Items are never dropped silently.</summary>
    public void MarkFailed(long id, int attempts, string error, DateTimeOffset now)
    {
        var delay = TimeSpan.FromSeconds(Math.Min(3600, 15 * Math.Pow(2, Math.Min(attempts, 12))));
        Exec("UPDATE outbox SET attempts=$a, last_error=$e, next_attempt_at=$n WHERE id=$i",
             ("$a", attempts + 1), ("$e", error), ("$n", (now + delay).ToString("O")), ("$i", id));
    }

    public long OutboxCount() => Scalar<long>("SELECT COUNT(*) FROM outbox");

    public void RecordScan(string id, string scanType, Native.ScanReport report, string reportJson) =>
        Exec("""
             INSERT OR REPLACE INTO scans(id,scan_type,started_at,finished_at,objects_scanned,threats_found,errors,report_json)
             VALUES($id,$t,$s,$f,$o,$th,$e,$j)
             """,
             ("$id", id), ("$t", scanType), ("$s", report.StartedAt.ToString("O")), ("$f", report.FinishedAt.ToString("O")),
             ("$o", report.ObjectsScanned),
             ("$th", report.Results.Count(r => r.Verdict is Native.Verdict.Malicious or Native.Verdict.Suspicious)),
             ("$e", report.Results.Count(r => r.Verdict == Native.Verdict.Error)), ("$j", reportJson));

    public sealed record Detection(DateTimeOffset DetectedAt, string Path, string ThreatName, string Verdict, string Action);

    public void RecordDetection(string path, string threatName, string verdict, string action) =>
        Exec("INSERT INTO detections(detected_at,path,threat_name,verdict,action) VALUES($d,$p,$t,$v,$a); " +
             "DELETE FROM detections WHERE id NOT IN (SELECT id FROM detections ORDER BY id DESC LIMIT 500)",
             ("$d", DateTimeOffset.UtcNow.ToString("O")), ("$p", path), ("$t", threatName), ("$v", verdict), ("$a", action));

    public void ClearDetections() => Exec("DELETE FROM detections");

    public IReadOnlyList<Detection> RecentDetections(int max)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT detected_at,path,threat_name,verdict,action FROM detections ORDER BY id DESC LIMIT $m";
            cmd.Parameters.AddWithValue("$m", max);
            using var rd = cmd.ExecuteReader();
            var list = new List<Detection>();
            while (rd.Read())
                list.Add(new Detection(DateTimeOffset.Parse(rd.GetString(0), System.Globalization.CultureInfo.InvariantCulture),
                    rd.GetString(1), rd.GetString(2), rd.GetString(3), rd.GetString(4)));
            return list;
        }
    }

    public sealed record ScanSummary(string Id, string ScanType, DateTimeOffset StartedAt, DateTimeOffset FinishedAt,
        long ObjectsScanned, long ThreatsFound, long Errors);

    /// <summary>Newest first; real-time single-file checks are left out (they would flood the list).</summary>
    public IReadOnlyList<ScanSummary> RecentScans(int max)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT id,scan_type,started_at,finished_at,objects_scanned,threats_found,errors FROM scans " +
                              "WHERE scan_type <> 'realtime' ORDER BY finished_at DESC LIMIT $m";
            cmd.Parameters.AddWithValue("$m", max);
            using var rd = cmd.ExecuteReader();
            var list = new List<ScanSummary>();
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            while (rd.Read())
                list.Add(new ScanSummary(rd.GetString(0), rd.GetString(1), DateTimeOffset.Parse(rd.GetString(2), ci),
                    DateTimeOffset.Parse(rd.GetString(3), ci), rd.GetInt64(4), rd.GetInt64(5), rd.GetInt64(6)));
            return list;
        }
    }

    public long DetectionCount() => Scalar<long>("SELECT COUNT(*) FROM detections");

    public DateTimeOffset? LastScanFinished(string scanType)
    {
        var s = Scalar<string>("SELECT MAX(finished_at) FROM scans WHERE scan_type=$t", ("$t", scanType));
        return s is null ? null : DateTimeOffset.Parse(s, System.Globalization.CultureInfo.InvariantCulture);
    }

    public void Dispose() => _db.Dispose();
}
