using Cyberfort.Agent.Core.Optimizer;

namespace Cyberfort.Agent.Tests;

public class JunkCleanerTests
{
    [Fact]
    public void Cleans_only_old_files_inside_the_area_and_never_follows_links()
    {
        using var tmp = new TempDir();
        var now = DateTime.UtcNow;
        var old = tmp.Sub("temp/a/old.tmp");
        var fresh = tmp.Sub("temp/fresh.tmp");
        File.WriteAllBytes(old, new byte[1000]);
        File.WriteAllBytes(fresh, new byte[500]);
        File.SetLastWriteTimeUtc(old, now.AddDays(-3));
        var outside = tmp.Sub("documents/keep.docx");
        File.WriteAllBytes(outside, new byte[10]);
        File.SetLastWriteTimeUtc(outside, now.AddDays(-30));
        // A link from the temp folder to documents must not be followed.
        Directory.CreateSymbolicLink(Path.Combine(tmp.Path, "temp", "link"), Path.Combine(tmp.Path, "documents"));

        var area = new JunkArea("t", "Temp", [Path.Combine(tmp.Path, "temp"), Path.Combine(tmp.Path, "missing")], TimeSpan.FromDays(1));
        var m = JunkCleaner.Measure(area, now);
        Assert.Equal(1, m.Files);
        Assert.Equal(1000, m.Bytes);

        var r = JunkCleaner.Clean(area, now);
        Assert.Equal(1, r.Deleted);
        Assert.Equal(1000, r.BytesFreed);
        Assert.False(File.Exists(old));
        Assert.False(Directory.Exists(Path.Combine(tmp.Path, "temp", "a"))); // emptied folder removed
        Assert.True(File.Exists(fresh));
        Assert.True(File.Exists(outside));
        Assert.True(Directory.Exists(Path.Combine(tmp.Path, "temp")));
    }

    [Fact]
    public void Startup_switch_values_match_task_manager()
    {
        Assert.True(StartupValue.IsEnabled(null));
        Assert.True(StartupValue.IsEnabled([2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        Assert.True(StartupValue.IsEnabled([6, 0, 0, 0]));
        Assert.False(StartupValue.IsEnabled([3, 0, 0, 0]));
        var off = StartupValue.Approved(false, new DateTime(2026, 12, 10, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(12, off.Length);
        Assert.Equal(3, off[0]);
        Assert.Equal(new DateTime(2026, 12, 10, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc(), BitConverter.ToInt64(off, 4));
        Assert.Equal(2, StartupValue.Approved(true, DateTime.UtcNow)[0]);
    }
}
