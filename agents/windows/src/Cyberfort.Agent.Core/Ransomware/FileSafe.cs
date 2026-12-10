using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace Cyberfort.Agent.Core.Ransomware;

public sealed record FileVersion(long Id, string Path, string Sha256, long Size, DateTimeOffset SavedAt);

public sealed record FileSafeStats(long Files, long Versions, long BytesStored, long QuotaBytes);

public sealed record FileSafeOptions(
    long QuotaBytes = 5L * 1024 * 1024 * 1024,
    long MaxFileBytes = 25L * 1024 * 1024,
    int VersionsPerFile = 5,
    double EncryptedEntropy = 7.5);

/// <summary>
/// Ransomware remediation: keeps earlier versions of documents and pictures from the protected folders
/// in a store only SYSTEM and administrators can open (under %ProgramData%\CYBERFORT), so ransomware
/// running as the user cannot reach the copies. Copies are content-addressed (SHA-256), so unchanged
/// files cost nothing extra. A new version that looks encrypted (high entropy where the previous
/// version was not) is not stored, so encryption can never push the clean copy out.
/// Limits: ransomware running as administrator can delete the store; files are protected only from
/// the moment CYBERFORT first copies them; very large files and other types are not copied.
/// </summary>
public sealed class FileSafe : IDisposable
{
    public static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf",
        ".txt", ".csv", ".md", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic",
        ".psd", ".ai", ".svg", ".pub", ".one", ".accdb", ".mdb",
    };

    private readonly string _root;
    private readonly FileSafeOptions _opt;
    private readonly SqliteConnection _db;
    private readonly Lock _gate = new();

    public FileSafe(string root, FileSafeOptions? options = null)
    {
        _root = root;
        _opt = options ?? new FileSafeOptions();
        Directory.CreateDirectory(Path.Combine(root, "objects"));
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(root, "index.db"), Pooling = false }.ToString());
        _db.Open();
        Exec("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT NOT NULL COLLATE NOCASE,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime TEXT NOT NULL,
                entropy REAL NOT NULL,
                saved_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_versions_path ON versions(path, saved_at);
            CREATE INDEX IF NOT EXISTS ix_versions_saved ON versions(saved_at);
            """);
    }

    /// <summary>Folders whose documents are kept: Documents, Desktop and Pictures of every user profile.</summary>
    public static IReadOnlyList<string> DefaultFolders()
    {
        var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (!Directory.Exists(users)) return [];
        var list = new List<string>();
        foreach (var profile in Directory.EnumerateDirectories(users))
        {
            if (new DirectoryInfo(profile).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            foreach (var sub in new[] { "Documents", "Desktop", "Pictures" })
            {
                var p = Path.Combine(profile, sub);
                if (Directory.Exists(p)) list.Add(p);
            }
        }
        return list;
    }

    public static bool Eligible(string path) => Extensions.Contains(Path.GetExtension(path)) && !Path.GetFileName(path).StartsWith("~$", StringComparison.Ordinal);

    /// <summary>Last stored version of a path, if any.</summary>
    public FileVersion? Latest(string path) =>
        Query("SELECT id, path, sha256, size, saved_at FROM versions WHERE path=$p ORDER BY saved_at DESC, id DESC LIMIT 1", ("$p", path)).FirstOrDefault();

    /// <summary>Shannon entropy (bits per byte) of the first 64 KB; encrypted data is close to 8.</summary>
    public static double Entropy(string path)
    {
        Span<int> counts = stackalloc int[256];
        var buf = new byte[64 * 1024];
        int n;
        using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            n = f.Read(buf, 0, buf.Length);
        if (n == 0) return 0;
        for (var i = 0; i < n; i++) counts[buf[i]]++;
        double h = 0;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = (double)c / n;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    public enum Outcome { Stored, Unchanged, Skipped, LooksEncrypted }

    /// <summary>Stores the current content of <paramref name="path"/> as a new version when it changed.</summary>
    public Outcome Save(string path, DateTimeOffset? now = null)
    {
        if (!Eligible(path)) return Outcome.Skipped;
        var fi = new FileInfo(path);
        if (!fi.Exists || fi.Length == 0 || fi.Length > _opt.MaxFileBytes) return Outcome.Skipped;
        var entropy = Entropy(path);
        var prev = Latest(path);
        var prevEntropy = prev is null ? (double?)null : Scalar<double>("SELECT entropy FROM versions WHERE id=$i", ("$i", prev.Id));
        // Already-compressed formats (docx, jpg, pdf) are naturally high-entropy: only a jump from a
        // low-entropy previous version counts as "looks encrypted".
        if (prevEntropy is < 6.0 && entropy >= _opt.EncryptedEntropy) return Outcome.LooksEncrypted;

        string sha;
        var tmp = Path.Combine(_root, "objects", "incoming-" + Guid.NewGuid().ToString("N"));
        using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write))
        using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            var buf = new byte[81920];
            int r;
            while ((r = src.Read(buf, 0, buf.Length)) > 0)
            {
                hash.AppendData(buf, 0, r);
                dst.Write(buf, 0, r);
            }
            sha = Convert.ToHexStringLower(hash.GetHashAndReset());
        }
        if (prev is not null && prev.Sha256 == sha)
        {
            File.Delete(tmp);
            return Outcome.Unchanged;
        }
        var obj = ObjectPath(sha);
        Directory.CreateDirectory(Path.GetDirectoryName(obj)!);
        if (File.Exists(obj)) File.Delete(tmp);
        else File.Move(tmp, obj);
        var t = (now ?? DateTimeOffset.UtcNow).ToString("O", CultureInfo.InvariantCulture);
        Exec("INSERT INTO versions(path, sha256, size, mtime, entropy, saved_at) VALUES($p,$s,$z,$m,$e,$t)",
            ("$p", path), ("$s", sha), ("$z", fi.Length), ("$m", fi.LastWriteTimeUtc.ToString("O", CultureInfo.InvariantCulture)),
            ("$e", entropy), ("$t", t));
        Prune(path);
        return Outcome.Stored;
    }

    /// <summary>Whether the file on disk is already stored as its latest version (by size and time, without reading it).</summary>
    public bool UpToDate(string path)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists) return true;
        var m = Scalar<string>("SELECT mtime FROM versions WHERE path=$p ORDER BY saved_at DESC, id DESC LIMIT 1", ("$p", path));
        var z = Scalar<long>("SELECT size FROM versions WHERE path=$p ORDER BY saved_at DESC, id DESC LIMIT 1", ("$p", path));
        return m == fi.LastWriteTimeUtc.ToString("O", CultureInfo.InvariantCulture) && z == fi.Length;
    }

    /// <summary>Copies every eligible file not yet stored. Returns how many were stored.</summary>
    public int Baseline(IEnumerable<string> folders, CancellationToken ct = default)
    {
        var stored = 0;
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System };
        foreach (var folder in folders)
            foreach (var f in Directory.EnumerateFiles(folder, "*", opts))
            {
                ct.ThrowIfCancellationRequested();
                if (!Eligible(f) || UpToDate(f)) continue;
                try { if (Save(f) == Outcome.Stored) stored++; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        return stored;
    }

    public IReadOnlyList<FileVersion> Versions(string path) =>
        Query("SELECT id, path, sha256, size, saved_at FROM versions WHERE path=$p ORDER BY saved_at DESC, id DESC", ("$p", path));

    public IReadOnlyList<FileVersion> Recent(int limit) =>
        Query("SELECT id, path, sha256, size, saved_at FROM versions ORDER BY saved_at DESC, id DESC LIMIT $n", ("$n", limit));

    /// <summary>
    /// For each changed path, the version to restore: the newest one saved before <paramref name="since"/>
    /// (when the suspicious activity started). A file first saved after that, but before the alert at
    /// <paramref name="alertAt"/>, gets its oldest version instead, the closest to its state before the attack.
    /// </summary>
    public IReadOnlyList<FileVersion> CleanVersionsBefore(DateTimeOffset since, IEnumerable<string> changedPaths, DateTimeOffset? alertAt = null)
    {
        var t = since.ToString("O", CultureInfo.InvariantCulture);
        var until = (alertAt ?? since).ToString("O", CultureInfo.InvariantCulture);
        var list = new List<FileVersion>();
        foreach (var p in changedPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var v = Query("SELECT id, path, sha256, size, saved_at FROM versions WHERE path=$p AND saved_at < $t ORDER BY saved_at DESC, id DESC LIMIT 1",
                        ("$p", p), ("$t", t)).FirstOrDefault()
                    ?? Query("SELECT id, path, sha256, size, saved_at FROM versions WHERE path=$p AND saved_at < $u ORDER BY saved_at ASC, id ASC LIMIT 1",
                        ("$p", p), ("$u", until)).FirstOrDefault();
            if (v is not null) list.Add(v);
        }
        return list;
    }

    /// <summary>
    /// Puts a stored version back at its original path. If something else is there now, it is kept
    /// next to it as "name.before-restore.ext" so nothing is lost. Returns the restored path.
    /// </summary>
    public string Restore(long versionId)
    {
        var v = Query("SELECT id, path, sha256, size, saved_at FROM versions WHERE id=$i", ("$i", versionId)).FirstOrDefault()
                ?? throw new FileNotFoundException("No such saved version.");
        var obj = ObjectPath(v.Sha256);
        if (!File.Exists(obj)) throw new FileNotFoundException("The saved copy is missing from the file safe.");
        using (var s = File.OpenRead(obj))
            if (Convert.ToHexStringLower(SHA256.HashData(s)) != v.Sha256) throw new InvalidDataException("The saved copy is damaged.");
        Directory.CreateDirectory(Path.GetDirectoryName(v.Path)!);
        if (File.Exists(v.Path))
        {
            using var cur = File.OpenRead(v.Path);
            if (Convert.ToHexStringLower(SHA256.HashData(cur)) == v.Sha256) return v.Path;
            cur.Dispose();
            var keep = Path.Combine(Path.GetDirectoryName(v.Path)!,
                Path.GetFileNameWithoutExtension(v.Path) + ".before-restore" + Path.GetExtension(v.Path));
            File.Move(v.Path, keep, overwrite: true);
        }
        File.Copy(obj, v.Path, overwrite: false);
        return v.Path;
    }

    public FileSafeStats Stats() => new(
        Scalar<long>("SELECT COUNT(DISTINCT path) FROM versions"),
        Scalar<long>("SELECT COUNT(*) FROM versions"),
        StoredBytes(), _opt.QuotaBytes);

    private long StoredBytes() =>
        Scalar<long>("SELECT COALESCE(SUM(size), 0) FROM (SELECT MAX(size) AS size FROM versions GROUP BY sha256)");

    /// <summary>Keeps the newest versions of a file, then trims the oldest non-latest versions while over quota.</summary>
    private void Prune(string path)
    {
        var old = Versions(path).Skip(_opt.VersionsPerFile).ToList();
        foreach (var v in old) DeleteVersion(v);
        if (StoredBytes() <= _opt.QuotaBytes) return;
        var candidates = Query("""
            SELECT id, path, sha256, size, saved_at FROM versions v
            WHERE id <> (SELECT id FROM versions w WHERE w.path = v.path ORDER BY saved_at DESC, id DESC LIMIT 1)
            ORDER BY saved_at ASC LIMIT 500
            """);
        foreach (var v in candidates)
        {
            DeleteVersion(v);
            if (StoredBytes() <= _opt.QuotaBytes) break;
        }
    }

    private void DeleteVersion(FileVersion v)
    {
        Exec("DELETE FROM versions WHERE id=$i", ("$i", v.Id));
        if (Scalar<long>("SELECT COUNT(*) FROM versions WHERE sha256=$s", ("$s", v.Sha256)) == 0)
            File.Delete(ObjectPath(v.Sha256));
    }

    private string ObjectPath(string sha) => Path.Combine(_root, "objects", sha[..2], sha);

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
            return r is null or DBNull ? default : (T)Convert.ChangeType(r, typeof(T), CultureInfo.InvariantCulture);
        }
    }

    private List<FileVersion> Query(string sql, params (string, object?)[] args)
    {
        lock (_gate)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = sql;
            foreach (var (k, v) in args) cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
            using var r = cmd.ExecuteReader();
            var list = new List<FileVersion>();
            while (r.Read())
                list.Add(new FileVersion(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetInt64(3),
                    DateTimeOffset.Parse(r.GetString(4), CultureInfo.InvariantCulture)));
            return list;
        }
    }

    public void Dispose() => _db.Dispose();
}
