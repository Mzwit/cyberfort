using System.Globalization;
using Microsoft.Win32;

namespace Cyberfort.Agent.Core.Status;

/// <summary>
/// Exact Windows version for vulnerability matching. Environment.OSVersion omits the update build
/// revision (UBR), which is what NVD/MSRC fixes are keyed on (e.g. 10.0.19045.4780).
/// </summary>
public sealed record OsInfo(string Name, string Version, string? DisplayVersion)
{
    public static OsInfo Read()
    {
        var v = Environment.OSVersion.Version;
        if (!OperatingSystem.IsWindows())
            return new OsInfo("Windows", v.ToString(), null);
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = k?.GetValue("CurrentBuildNumber") as string ?? v.Build.ToString(CultureInfo.InvariantCulture);
        var ubr = k?.GetValue("UBR") is int u ? u : 0;
        var product = k?.GetValue("ProductName") as string ?? "Windows";
        var installType = k?.GetValue("InstallationType") as string;
        var display = k?.GetValue("DisplayVersion") as string ?? k?.GetValue("ReleaseId") as string;
        return new OsInfo(Normalise(product, build, installType), $"{v.Major}.{v.Minor}.{build}.{ubr}", display);
    }

    /// <summary>Windows 11 still reports "Windows 10" in ProductName; the build number decides.</summary>
    public static string Normalise(string productName, string build, string? installationType)
    {
        if (installationType is not null && installationType.Contains("Server", StringComparison.OrdinalIgnoreCase))
            return productName;
        return int.TryParse(build, NumberStyles.Integer, CultureInfo.InvariantCulture, out var b) && b >= 22000
            ? productName.Replace("Windows 10", "Windows 11", StringComparison.Ordinal)
            : productName;
    }
}
