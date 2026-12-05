using System.Management;
using System.Runtime.Versioning;

namespace Cyberfort.Agent.Core.Status;

/// <summary>Microsoft Defender status as reported by WMI. CYBERFORT never disables Defender.</summary>
public sealed record DefenderStatus(bool? AntivirusEnabled, bool? RealTimeProtectionEnabled, string? SignatureVersion);

[SupportedOSPlatform("windows")]
public static class DefenderStatusReader
{
    public static DefenderStatus Read()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion FROM MSFT_MpComputerStatus");
            foreach (ManagementObject o in searcher.Get())
            {
                return new DefenderStatus(o["AntivirusEnabled"] as bool?, o["RealTimeProtectionEnabled"] as bool?,
                    o["AntivirusSignatureVersion"] as string);
            }
        }
        catch (ManagementException)
        {
            // Defender namespace absent (another AV registered, or Server Core without Defender): unknown, not "off".
        }
        return new DefenderStatus(null, null, null);
    }
}
