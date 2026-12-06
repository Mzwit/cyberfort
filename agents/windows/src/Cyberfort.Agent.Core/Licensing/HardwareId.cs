using System.Management;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Cyberfort.Agent.Core.Licensing;

/// <summary>
/// One-way fingerprint of the computer, stable across Windows reinstalls (SMBIOS UUID and baseboard
/// serial), so a reinstall keeps its trial end and licence. Only the SHA-256 leaves the device.
/// </summary>
[SupportedOSPlatform("windows")]
public static class HardwareId
{
    public static string Fingerprint()
    {
        var parts = new[]
        {
            Wmi("SELECT UUID FROM Win32_ComputerSystemProduct", "UUID"),
            Wmi("SELECT SerialNumber FROM Win32_BaseBoard", "SerialNumber"),
            Wmi("SELECT SerialNumber FROM Win32_BIOS", "SerialNumber"),
        };
        var material = string.Join("|", parts);
        if (parts.All(string.IsNullOrWhiteSpace))
        {
            // Virtual machines without SMBIOS data: fall back to the Windows installation id.
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            material = "machineguid|" + (k?.GetValue("MachineGuid") as string ?? Environment.MachineName);
        }
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("cyberfort-hwid-v1|" + material)));
    }

    private static string Wmi(string query, string prop)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(query);
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    var v = (o[prop] as string)?.Trim();
                    // Placeholder values some OEMs ship would merge unrelated machines.
                    if (!string.IsNullOrEmpty(v) && !IsPlaceholder(v)) return v.ToUpperInvariant();
                }
            }
        }
        catch (ManagementException) { }
        catch (System.Runtime.InteropServices.COMException) { }
        return "";
    }

    public static bool IsPlaceholder(string v)
    {
        var s = v.Trim().ToUpperInvariant();
        return s.Length < 4 || s.Distinct().Count() <= 2 || s.Contains("TO BE FILLED", StringComparison.Ordinal)
               || s.Contains("DEFAULT STRING", StringComparison.Ordinal) || s == "NONE" || s.StartsWith("03000200-0400-0500-0006-000700080009", StringComparison.Ordinal);
    }
}
