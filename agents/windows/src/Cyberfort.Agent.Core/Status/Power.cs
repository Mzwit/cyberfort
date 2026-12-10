using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Cyberfort.Agent.Core.Status;

[SupportedOSPlatform("windows")]
public static partial class Power
{
    /// <summary>True when the PC runs on battery (AC line offline).</summary>
    public static bool OnBattery() => GetSystemPowerStatus(out var s) && s.AcLineStatus == 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte AcLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public int BatteryLifeTime, BatteryFullLifeTime;
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemPowerStatus(out SystemPowerStatus status);
}
