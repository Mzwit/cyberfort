using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Core.Storage;

namespace Cyberfort.Agent.Tests;

public class DashboardTests
{
    [Theory]
    [InlineData(@"C:\Dev\project\bin\tool.exe", true)]
    [InlineData(@"C:\Dev\project", true)]
    [InlineData(@"c:\dev\PROJECT\x.dll", true)]
    [InlineData(@"C:\Dev\project2\x.dll", false)]
    [InlineData(@"C:\Games\game.exe", true)]
    [InlineData(@"C:\Games\game.exe.bak", false)]
    public void ExclusionsMatchFoldersAndFilesOnly(string path, bool excluded) =>
        Assert.Equal(excluded, ScanService.IsExcluded(path, [@"C:\Dev\project\", @"C:\Games\game.exe"]));

    [Fact]
    public void ScanHistoryIsNewestFirstWithoutRealtimeChecks()
    {
        using var store = new AgentStore(":memory:");
        var t = new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
        ScanReport Report(int minutes, long objects) =>
            new(t.AddMinutes(minutes), t.AddMinutes(minutes + 2), objects, "1.0", null, null, []);
        store.RecordScan("a", "quick", Report(0, 10), "{}");
        store.RecordScan("b", "realtime", Report(5, 1), "{}");
        store.RecordScan("c", "full", Report(10, 500), "{}");
        var scans = store.RecentScans(10);
        Assert.Equal(["c", "a"], scans.Select(s => s.Id));
        Assert.Equal(500, scans[0].ObjectsScanned);

        store.RecordDetection(@"C:\x.exe", "Test.Threat", "malicious", "quarantined");
        Assert.Equal(1, store.DetectionCount());
        store.ClearDetections();
        Assert.Equal(0, store.DetectionCount());
    }
}
