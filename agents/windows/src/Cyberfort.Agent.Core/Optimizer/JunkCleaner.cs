namespace Cyberfort.Agent.Core.Optimizer;

/// <summary>A kind of junk: temporary files or caches that programs recreate when needed.</summary>
public sealed record JunkArea(string Id, string Name, IReadOnlyList<string> Roots, TimeSpan MinAge);

public sealed record JunkSize(string Id, string Name, long Files, long Bytes);

public sealed record CleanResult(long Deleted, long BytesFreed, long Skipped);

/// <summary>
/// One-click optimizer: measures and deletes temporary files and browser caches. Only regular files
/// inside the listed folders and older than the area's minimum age are touched; links and junctions
/// are never followed, and files in use are skipped.
/// </summary>
public static class JunkCleaner
{
    private static readonly EnumerationOptions Walk = new()
    {
        RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
    };

    private static IEnumerable<FileInfo> Candidates(JunkArea area, DateTime nowUtc)
    {
        foreach (var root in area.Roots)
        {
            DirectoryInfo dir;
            try
            {
                dir = new DirectoryInfo(root);
                if (!dir.Exists || dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var f in dir.EnumerateFiles("*", Walk))
                if (nowUtc - f.LastWriteTimeUtc >= area.MinAge)
                    yield return f;
        }
    }

    public static JunkSize Measure(JunkArea area, DateTime? nowUtc = null)
    {
        long n = 0, bytes = 0;
        foreach (var f in Candidates(area, nowUtc ?? DateTime.UtcNow))
        {
            n++;
            try { bytes += f.Length; } catch (IOException) { }
        }
        return new JunkSize(area.Id, area.Name, n, bytes);
    }

    public static CleanResult Clean(JunkArea area, DateTime? nowUtc = null, CancellationToken ct = default)
    {
        long deleted = 0, freed = 0, skipped = 0;
        foreach (var f in Candidates(area, nowUtc ?? DateTime.UtcNow).ToList())
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var len = f.Length;
                if (f.IsReadOnly) f.IsReadOnly = false;
                f.Delete();
                deleted++;
                freed += len;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { skipped++; }
        }
        foreach (var root in area.Roots.Where(Directory.Exists))
            RemoveEmptyDirectories(root, isRoot: true);
        return new CleanResult(deleted, freed, skipped);
    }

    private static void RemoveEmptyDirectories(string dir, bool isRoot)
    {
        try
        {
            if (new DirectoryInfo(dir).Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
            foreach (var d in Directory.EnumerateDirectories(dir)) RemoveEmptyDirectories(d, false);
            if (!isRoot && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>The areas cleaned on Windows, for every user profile.</summary>
    public static IReadOnlyList<JunkArea> WindowsAreas()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var profiles = Profiles();
        var day = TimeSpan.FromDays(1);
        List<string> Each(params string[] rel) => [.. profiles.SelectMany(p => rel.Select(r => Path.Combine(p, r)))];
        List<string> Browsers(string userData, params string[] caches)
        {
            var list = new List<string>();
            foreach (var root in Each(userData).Where(Directory.Exists))
                foreach (var prof in SafeDirs(root))
                    list.AddRange(caches.Select(c => Path.Combine(prof, c)));
            return list;
        }
        return
        [
            new("user_temp", "Temporary files", Each(@"AppData\Local\Temp"), day),
            new("windows_temp", "Windows temporary files", [Path.Combine(windows, "Temp")], day),
            new("error_reports", "Error reports", [Path.Combine(programData, @"Microsoft\Windows\WER\ReportArchive"), Path.Combine(programData, @"Microsoft\Windows\WER\ReportQueue")], day),
            new("chrome_cache", "Google Chrome cache", Browsers(@"AppData\Local\Google\Chrome\User Data", @"Cache\Cache_Data", "Code Cache", "GPUCache"), day),
            new("edge_cache", "Microsoft Edge cache", Browsers(@"AppData\Local\Microsoft\Edge\User Data", @"Cache\Cache_Data", "Code Cache", "GPUCache"), day),
            new("firefox_cache", "Firefox cache", Browsers(@"AppData\Local\Mozilla\Firefox\Profiles", "cache2"), day),
        ];
    }

    private static string[] SafeDirs(string root)
    {
        try { return Directory.GetDirectories(root); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    private static List<string> Profiles()
    {
        // %PUBLIC% is C:\Users\Public for every account, including the service's SYSTEM account.
        var pub = Environment.GetEnvironmentVariable("PUBLIC");
        var users = string.IsNullOrEmpty(pub) ? null : Path.GetDirectoryName(pub);
        if (users is null || !OperatingSystem.IsWindows()) return [];
        return [.. SafeDirs(users).Where(d => Path.GetFileName(d) is not ("Public" or "Default" or "Default User" or "All Users")
                                               && Directory.Exists(Path.Combine(d, "AppData")))];
    }
}
