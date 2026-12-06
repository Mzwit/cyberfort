using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Cyberfort.Agent.Core.Monitoring;

/// <summary>
/// User-mode on-access scanning fallback used until the signed minifilter is installed: watches selected
/// folders and scans files shortly after they are written. Limitation (documented): this detects and
/// quarantines *after* the write; it cannot block a file from being opened. Blocking requires the minifilter.
/// </summary>
public sealed class FileActivityMonitor : IDisposable
{
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Action<string> _onSettled;
    private readonly TimeSpan _settle;
    private readonly ILogger _log;
    private readonly Timer _timer;

    public FileActivityMonitor(IEnumerable<string> folders, Action<string> onSettled, ILogger log, TimeSpan? settle = null)
    {
        _onSettled = onSettled;
        _settle = settle ?? TimeSpan.FromSeconds(2);
        _log = log;
        foreach (var f in folders.Where(Directory.Exists))
        {
            var w = new FileSystemWatcher(f)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
            };
            w.Created += (_, e) => Touch(e.FullPath);
            w.Changed += (_, e) => Touch(e.FullPath);
            w.Renamed += (_, e) => Touch(e.FullPath);
            w.Error += (_, e) => _log.LogWarning(e.GetException(), "File watcher overflow on {Folder}; a full scan of it is recommended", f);
            try
            {
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // One unwatchable folder (broken junction, ACL) must not take down on-access monitoring.
                _log.LogWarning("Cannot watch {Folder}: {Message}", f, e.Message);
                w.Dispose();
            }
        }
        _timer = new Timer(_ => Flush(), null, TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500));
    }

    public int WatchedFolders => _watchers.Count;

    private void Touch(string path) => _pending[path] = DateTimeOffset.UtcNow;

    private void Flush()
    {
        var cutoff = DateTimeOffset.UtcNow - _settle;
        foreach (var (path, ts) in _pending)
        {
            if (ts > cutoff || !_pending.TryRemove(path, out _)) continue;
            if (!File.Exists(path)) continue;
            try { _onSettled(path); }
            catch (Exception e) { _log.LogError(e, "On-access scan of {Path} failed", path); }
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        foreach (var w in _watchers) w.Dispose();
    }
}
