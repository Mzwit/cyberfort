using Cyberfort.Agent.Core.WebProtection;

namespace Cyberfort.Agent.Tests;

public class HostsFileTests
{
    private const string UserHosts = "# Copyright (c) Microsoft\r\n127.0.0.1 localhost\r\n10.0.0.5 nas.home printer.example.com\r\n";

    [Fact]
    public void Apply_adds_one_managed_section_and_keeps_user_lines()
    {
        var once = HostsFile.Apply(UserHosts, ["evil.example", "phish.co.uk"]);
        var twice = HostsFile.Apply(once, ["evil.example", "other.example"]);
        Assert.StartsWith(UserHosts, twice);
        Assert.Single(twice.Split('\n'), l => l.StartsWith(HostsFile.Begin, StringComparison.Ordinal));
        Assert.Contains("0.0.0.0 other.example\r\n", twice);
        Assert.DoesNotContain("phish.co.uk", twice);
        Assert.Equal(2, HostsFile.CountBlocked(twice));
    }

    [Fact]
    public void Apply_never_writes_unsafe_names_user_entries_or_the_server()
    {
        var text = HostsFile.Apply(UserHosts, [
            "printer.example.com", "cyberfort-dowo.onrender.com", "bad host.com", "x.com\r\n1.2.3.4 google.com",
            "1.2.3.4", "UPPER.example", "ok.example",
        ], neverBlock: ["cyberfort-dowo.onrender.com"]);
        Assert.Equal(1, HostsFile.CountBlocked(text));
        Assert.Contains("0.0.0.0 ok.example\r\n", text);
        Assert.DoesNotContain("google.com", text);
        Assert.Single(text.Split('\n'), l => l.Contains("printer.example.com", StringComparison.Ordinal));
    }

    [Fact]
    public void Remove_restores_the_original_file()
    {
        Assert.Equal(UserHosts, HostsFile.Remove(HostsFile.Apply(UserHosts, ["evil.example"])));
        Assert.Equal(UserHosts, HostsFile.Remove(UserHosts));
        Assert.Equal("", HostsFile.Remove(HostsFile.Apply("", ["evil.example"])));
    }

    [Fact]
    public void Write_replaces_the_file_atomically()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(dir.FullName, "hosts");
            File.WriteAllText(path, UserHosts);
            HostsFile.Write(path, HostsFile.Apply(UserHosts, ["evil.example"]));
            Assert.Equal(1, HostsFile.CountBlocked(File.ReadAllText(path)));
            Assert.False(File.Exists(path + ".cyberfort.tmp"));
        }
        finally { dir.Delete(true); }
    }
}
