using Cyberfort.Agent.Core.WebProtection;
using Xunit;

namespace Cyberfort.Agent.Tests;

public class HostsBudgetTests
{
    private static string[] Names(string prefix, int n) => [.. Enumerable.Range(0, n).Select(i => $"{prefix}{i}.example")];

    [Fact]
    public void BothListsFitTogetherUnderTheCap()
    {
        var (b, t) = HostsFile.Budget(Names("p", 150_000), Names("t", 43_620));
        Assert.Equal(HostsFile.MaxTrackerEntries, t.Length);
        Assert.Equal(HostsFile.MaxEntries - HostsFile.MaxTrackerEntries, b.Length);
    }

    [Fact]
    public void SmallListsAreKeptWhole()
    {
        var (b, t) = HostsFile.Budget(Names("p", 1000), Names("t", 500));
        Assert.Equal(1000, b.Length);
        Assert.Equal(500, t.Length);
    }

    [Fact]
    public void TrackersUseSpacePhishingLeaves()
    {
        var (b, t) = HostsFile.Budget([], Names("t", 70_000));
        Assert.Empty(b);
        Assert.Equal(HostsFile.MaxEntries, t.Length);
        (b, t) = HostsFile.Budget(Names("p", 150_000), []);
        Assert.Equal(HostsFile.MaxEntries, b.Length);
        Assert.Empty(t);
    }

    [Fact]
    public void MicrosoftServicesAreNeverTrackerEntries()
    {
        var (_, t) = HostsFile.Budget([], ["browser.pipe.aria.microsoft.com", "bat.bing.com", "tracker.example", "notmicrosoft.com"]);
        Assert.Equal(["tracker.example", "notmicrosoft.com"], t);
    }
}
