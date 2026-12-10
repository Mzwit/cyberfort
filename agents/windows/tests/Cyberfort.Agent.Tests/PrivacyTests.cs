using Cyberfort.Agent.Core.Privacy;

namespace Cyberfort.Agent.Tests;

public class CapabilityAccessTests
{
    [Fact]
    public void Decodes_desktop_app_keys_and_names()
    {
        var path = CapabilityAccess.DecodeNonPackaged("C:#Program Files#Zoom#bin#Zoom.exe");
        Assert.Equal(@"C:\Program Files\Zoom\bin\Zoom.exe", path);
        Assert.Equal("Zoom", CapabilityAccess.DisplayName(path, packaged: false));
        Assert.Equal("Microsoft.WindowsCamera", CapabilityAccess.DisplayName("Microsoft.WindowsCamera_8wekyb3d8bbwe", packaged: true));
    }

    [Fact]
    public void In_use_when_started_and_not_stopped()
    {
        var t = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
        Assert.True(CapabilityAccess.IsInUse(t, null));
        Assert.True(CapabilityAccess.IsInUse(t, t.AddMinutes(-5)));
        Assert.False(CapabilityAccess.IsInUse(t, t.AddMinutes(5)));
        Assert.False(CapabilityAccess.IsInUse(null, null));
        Assert.Null(CapabilityAccess.FromFileTime(0));
        Assert.Equal(t, CapabilityAccess.FromFileTime(t.ToFileTime()));
    }

    [Fact]
    public void Reads_the_consent_store_on_windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string app = "C:#CyberfortTest#cam-test.exe";
        var key = $@"{CapabilityAccess.ConsentStore}\webcam\NonPackaged\{app}";
        using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(key))
        {
            k.SetValue("LastUsedTimeStart", DateTimeOffset.UtcNow.ToFileTime(), Microsoft.Win32.RegistryValueKind.QWord);
            k.SetValue("LastUsedTimeStop", 0L, Microsoft.Win32.RegistryValueKind.QWord);
        }
        try
        {
            var found = CapabilityAccess.Read(Microsoft.Win32.Registry.CurrentUser, "me").Single(a => a.App == @"C:\CyberfortTest\cam-test.exe");
            Assert.True(found.InUse);
            Assert.Equal("cam-test", found.Name);
        }
        finally
        {
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(key, throwOnMissingSubKey: false);
        }
    }
}
