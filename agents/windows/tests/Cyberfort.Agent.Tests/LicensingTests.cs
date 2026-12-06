using Cyberfort.Agent.Core.Licensing;

namespace Cyberfort.Agent.Tests;

public class LicensingTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void TrialProtectsUntilItEndsEvenOffline()
    {
        var e = new EntitlementInfo("trial", true, Now.AddDays(2));
        Assert.True(e.IsProtectedAt(Now));
        Assert.Equal(2, e.DaysLeft(Now));
        Assert.False(e.IsProtectedAt(Now.AddDays(2).AddSeconds(1)));
    }

    [Fact]
    public void LicenceAndManagedStates()
    {
        Assert.True(new EntitlementInfo("managed", true).IsProtectedAt(Now));
        Assert.True(new EntitlementInfo("licensed", true).IsProtectedAt(Now.AddYears(5)));
        Assert.False(new EntitlementInfo("licensed", true, LicenceExpiresAt: Now.AddDays(-1)).IsProtectedAt(Now));
        Assert.False(new EntitlementInfo("expired", false).IsProtectedAt(Now));
        Assert.Null(new EntitlementInfo("managed", true).DaysLeft(Now));
    }

    [Fact]
    public void RoundTripsAndLocalTrial()
    {
        var e = new EntitlementInfo("licensed", true, Now, Now.AddDays(365), "AB12", 1);
        Assert.Equal(e, EntitlementInfo.FromJson(e.ToJson()));
        Assert.Null(EntitlementInfo.FromJson("not json"));
        var local = EntitlementInfo.LocalTrial(Now, 14);
        Assert.Equal("trial", local.State);
        Assert.Equal(14, local.DaysLeft(Now));
    }

    [Fact]
    public void ParsesTheBackendEntitlementShape()
    {
        var json = """{"state":"trial","protected":true,"trial_ends_at":"2026-12-20T09:00:00Z","licence_expires_at":null,"licence_hint":null,"seats":null}""";
        var e = EntitlementInfo.FromJson(json)!;
        Assert.Equal("trial", e.State);
        Assert.Equal(new DateTimeOffset(2026, 12, 20, 9, 0, 0, TimeSpan.Zero), e.TrialEndsAt);
    }

    [Theory]
    [InlineData("To be filled by O.E.M.", true)]
    [InlineData("Default string", true)]
    [InlineData("00000000-0000-0000-0000-000000000000", true)]
    [InlineData("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", true)]
    [InlineData("4C4C4544-0042-3510-8051-B4C04F4B4E32", false)]
    public void HardwarePlaceholdersAreIgnored(string value, bool placeholder) =>
        Assert.Equal(placeholder, HardwareId.IsPlaceholder(value));
}
