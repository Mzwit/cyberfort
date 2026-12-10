using Cyberfort.Agent.Core.Network;

namespace Cyberfort.Agent.Tests;

public class WifiAdvisorTests
{
    private static WifiAssessment Rate(bool sec, int auth, int cipher) => WifiAdvisor.Assess(new WifiConnection("Cafe", "Cafe", sec, auth, cipher, 80));

    [Fact]
    public void Open_and_wep_networks_are_unsafe()
    {
        Assert.Equal(WifiRating.Unsafe, Rate(false, WifiAdvisor.AuthOpen, WifiAdvisor.CipherNone).Rating);
        Assert.Equal("No encryption", Rate(false, WifiAdvisor.AuthOpen, WifiAdvisor.CipherNone).Security);
        Assert.Equal(WifiRating.Unsafe, Rate(true, WifiAdvisor.AuthOpen, WifiAdvisor.CipherWep).Rating);
        Assert.Equal(WifiRating.Unsafe, Rate(true, WifiAdvisor.AuthSharedKey, WifiAdvisor.CipherWep104).Rating);
    }

    [Fact]
    public void Wpa_and_tkip_are_weak_wpa2_good_wpa3_strong()
    {
        Assert.Equal(WifiRating.Weak, Rate(true, WifiAdvisor.AuthWpaPsk, WifiAdvisor.CipherTkip).Rating);
        Assert.Equal(WifiRating.Weak, Rate(true, WifiAdvisor.AuthRsnaPsk, WifiAdvisor.CipherTkip).Rating);
        var wpa2 = Rate(true, WifiAdvisor.AuthRsnaPsk, WifiAdvisor.CipherCcmp);
        Assert.Equal(WifiRating.Good, wpa2.Rating);
        Assert.Equal("WPA2-Personal, AES-CCMP", wpa2.Security);
        Assert.Equal(WifiRating.Strong, Rate(true, WifiAdvisor.AuthWpa3Sae, WifiAdvisor.CipherCcmp).Rating);
        Assert.Equal(WifiRating.Good, Rate(false, WifiAdvisor.AuthOwe, WifiAdvisor.CipherCcmp).Rating);
        Assert.Equal(WifiRating.Weak, Rate(true, 99, WifiAdvisor.CipherCcmp).Rating);
    }
}

public class FirewallRuleTests
{
    [Theory]
    [InlineData(@"C:\Program Files\App\app.exe", true)]
    [InlineData(@"C:\Windows\System32\svchost.exe", false)]
    [InlineData(@"C:\Program Files\CYBERFORT\CyberfortAgent.exe", false)]
    [InlineData(@"C:\Users\sam\notes.txt", false)]
    [InlineData(@"app.exe", false)]
    [InlineData(@"C:\Apps\*.exe", false)]
    [InlineData("", false)]
    public void Only_ordinary_programs_can_be_blocked(string path, bool allowed)
    {
        if (!OperatingSystem.IsWindows() && path.StartsWith(@"C:\", StringComparison.Ordinal)) path = "/" + path[3..].Replace('\\', '/');
        Assert.Equal(allowed, FirewallRules.CanBlock(path, out var why));
        Assert.Equal(allowed, why.Length == 0);
    }

    [Fact]
    public void Rule_names_are_per_direction()
    {
        Assert.NotEqual(FirewallRules.RuleName(@"C:\a.exe", true), FirewallRules.RuleName(@"C:\a.exe", false));
        Assert.StartsWith("CYBERFORT block", FirewallRules.RuleName(@"C:\a.exe", true), StringComparison.Ordinal);
    }
}

public class WindowsNetworkReadTests
{
    [Fact]
    public void Reads_firewall_profiles_and_wifi_on_windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        var profiles = WindowsFirewall.Profiles();
        Assert.Equal(3, profiles.Count);
        Assert.NotNull(WindowsFirewall.BlockedApps());
        Assert.NotNull(WindowsFirewall.ConnectedNetworks());
        Assert.NotNull(WifiReader.Current()); // empty on machines without Wi-Fi
    }
}
