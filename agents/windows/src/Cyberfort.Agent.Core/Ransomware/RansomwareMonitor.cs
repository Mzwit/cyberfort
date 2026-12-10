using System.Collections.Concurrent;
using Cyberfort.Agent.Core.Native;
using Microsoft.Extensions.Logging;

namespace Cyberfort.Agent.Core.Ransomware;

/// <summary>
/// Watches the protected folders: every settled change is fed to the engine's ransomware detector and
/// then kept in the <see cref="FileSafe"/>. When the detector alerts, <c>onAlert</c> receives the alert,
/// the time the suspicious activity started and every file changed since then, so the app can restore
/// them to the versions saved before the attack.
/// </summary>
public sealed class RansomwareMonitor : IDisposable
{
    private readonly FileSafe _safe;
    private readonly RansomwareDetector _detector;
    private readonly Action<RansomwareAlert, DateTimeOffset, IReadOnlyList<string>> _onAlert;
    private readonly ILogger _log;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<(string Path, DateTimeOffset At)> _changes = new();
    // New name -> protected file it came from, for "encrypt then rename to .locked" (the original
    // name is gone before the write settles, so the content is judged under its new name).
    private readonly ConcurrentDictionary<string, string> _renamedFrom = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _timer;
    private readonly TimeSpan _settle;
    private static readonly TimeSpan Lookback = TimeSpan.FromMinutes(10);

    public RansomwareMonitor(FileSafe safe, RansomwareDetector detector, IEnumerable<string> folders,
        Action<RansomwareAlert, DateTimeOffset, IReadOnlyList<string>> onAlert, ILogger log, TimeSpan? settle = null)
    {
        _safe = safe;
        _detector = detector;
        _onAlert = onAlert;
        _log = log;
        _settle = settle ?? TimeSpan.FromSeconds(2);
        foreach (var f in folders.Where(Directory.Exists))
        {
            var w = new FileSystemWatcher(f)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
            };
            w.Changed += (_, e) => _pending[e.FullPath] = DateTimeOffset.UtcNow;
            w.Created += (_, e) => { Guard(() => Alert(_detector.Create(e.FullPath, DateTimeOffset.UtcNow))); _pending[e.FullPath] = DateTimeOffset.UtcNow; };
            w.Renamed += (_, e) =>
            {
                Guard(() => Alert(_detector.Rename(e.OldFullPath, e.FullPath, DateTimeOffset.UtcNow)));
                Record(e.OldFullPath);
                if (FileSafe.Eligible(e.OldFullPath) && !FileSafe.Eligible(e.FullPath)) _renamedFrom[e.FullPath] = e.OldFullPath;
                _pending[e.FullPath] = DateTimeOffset.UtcNow;
            };
            w.Error += (_, e) => _log.LogWarning(e.GetException(), "Ransomware monitor lost events on {Folder}", f);
            try
            {
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                _log.LogWarning("Cannot watch {Folder} for ransomware: {Message}", f, e.Message);
                w.Dispose();
            }
        }
        _timer = new Timer(_ => Flush(), null, TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500));
    }

    public int WatchedFolders => _watchers.Count;

    private void Record(string path)
    {
        var now = DateTimeOffset.UtcNow;
        _changes.Enqueue((path, now));
        while (_changes.TryPeek(out var c) && (now - c.At > Lookback || _changes.Count > 50_000)) _changes.TryDequeue(out _);
    }

    private void Guard(Action a)
    {
        try { a(); }
        catch (Exception e) when (e is ScanEngineException or ObjectDisposedException) { _log.LogWarning("Ransomware detector: {Message}", e.Message); }
    }

    private void Alert(RansomwareAlert? alert)
    {
        if (alert is null) return;
        // The detector's window is 30 s; look back a little further so the first files are included.
        var since = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(2);
        var files = _changes.Where(c => c.At >= since).Select(c => c.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _log.LogCritical("Possible ransomware activity: {Reasons} ({Count} files changed)", string.Join("; ", alert.Reasons), files.Count);
        try { _onAlert(alert, since, files); }
        catch (Exception e) { _log.LogError(e, "Handling a ransomware alert failed"); }
    }

    private void Flush()
    {
        var cutoff = DateTimeOffset.UtcNow - _settle;
        foreach (var (path, ts) in _pending)
        {
            if (ts > cutoff || !_pending.TryRemove(path, out _)) continue;
            if (_renamedFrom.TryRemove(path, out var original))
            {
                // A protected document now under another extension: judge its content as a write to
                // the original (high entropy where a document used to be is the encryption signal).
                try
                {
                    if (!File.Exists(path)) continue;
                    var e = FileSafe.Entropy(path);
                    var had = _safe.Latest(original) is not null;
                    Guard(() => Alert(_detector.Write(original, e, had, ts)));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                continue;
            }
            if (!File.Exists(path) || !FileSafe.Eligible(path)) continue;
            Record(path);
            try
            {
                var existed = _safe.Latest(path) is not null;
                var entropy = FileSafe.Entropy(path);
                Guard(() => Alert(_detector.Write(path, entropy, existed, ts)));
                _safe.Save(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        foreach (var w in _watchers) w.Dispose();
    }
}
