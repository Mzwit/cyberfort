using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Cyberfort.Agent.Core.Network;

/// <summary>
/// Reads the current Wi-Fi connection of every wireless adapter through the Native Wifi API
/// (wlanapi.dll). Returns an empty list on PCs without Wi-Fi or with the WLAN service stopped.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class WifiReader
{
    private const int OpcodeCurrentConnection = 7;
    private const int StateConnected = 1;

    // WLAN_CONNECTION_ATTRIBUTES layout (x86 and x64 alike: only 4-byte fields and byte arrays).
    private const int OffState = 0, OffProfile = 8, OffSsidLen = 520, OffSsid = 524, OffSignal = 576,
        OffSecEnabled = 588, OffAuth = 596, OffCipher = 600, MinSize = 604;

    // WLAN_INTERFACE_INFO: GUID (16) + WCHAR[256] (512) + WLAN_INTERFACE_STATE (4).
    private const int InterfaceInfoSize = 532;

    public static IReadOnlyList<WifiConnection> Current()
    {
        var result = new List<WifiConnection>();
        var handle = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(2, IntPtr.Zero, out _, out handle) != 0) return result;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out var list) != 0) return result;
            try
            {
                var count = Marshal.ReadInt32(list);
                for (var i = 0; i < count; i++)
                {
                    var info = list + 8 + i * InterfaceInfoSize;
                    var guid = Marshal.PtrToStructure<Guid>(info);
                    if (Marshal.ReadInt32(info, 16 + 512) != StateConnected) continue;
                    if (WlanQueryInterface(handle, ref guid, OpcodeCurrentConnection, IntPtr.Zero, out var size, out var data, IntPtr.Zero) != 0) continue;
                    try
                    {
                        if (size < MinSize || Marshal.ReadInt32(data, OffState) != StateConnected) continue;
                        var ssidLen = Math.Clamp(Marshal.ReadInt32(data, OffSsidLen), 0, 32);
                        var ssid = new byte[ssidLen];
                        Marshal.Copy(data + OffSsid, ssid, 0, ssidLen);
                        result.Add(new WifiConnection(
                            Encoding.UTF8.GetString(ssid),
                            Marshal.PtrToStringUni(data + OffProfile),
                            Marshal.ReadInt32(data, OffSecEnabled) != 0,
                            Marshal.ReadInt32(data, OffAuth),
                            Marshal.ReadInt32(data, OffCipher),
                            Marshal.ReadInt32(data, OffSignal)));
                    }
                    finally { WlanFreeMemory(data); }
                }
            }
            finally { WlanFreeMemory(list); }
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        finally { if (handle != IntPtr.Zero) _ = WlanCloseHandle(handle, IntPtr.Zero); }
        return result;
    }

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr handle);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanCloseHandle(IntPtr handle, IntPtr reserved);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanQueryInterface(IntPtr handle, ref Guid iface, int opcode, IntPtr reserved, out uint dataSize, out IntPtr data, IntPtr opcodeValueType);

    [LibraryImport("wlanapi.dll")]
    private static partial void WlanFreeMemory(IntPtr memory);
}
