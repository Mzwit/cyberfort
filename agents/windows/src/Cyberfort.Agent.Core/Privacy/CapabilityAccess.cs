using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Cyberfort.Agent.Core.Privacy;

/// <summary>One app's use of the camera or microphone, as Windows records it.</summary>
public sealed record AppAccess(string Capability, string App, string Name, bool Packaged, DateTimeOffset? LastStart, DateTimeOffset? LastStop, string UserSid)
{
    public bool InUse => CapabilityAccess.IsInUse(LastStart, LastStop);
}

/// <summary>
/// Webcam and microphone protection reads the usage log Windows itself keeps for the privacy indicators
/// (CapabilityAccessManager\ConsentStore, per user): which apps used the camera or microphone, when they
/// started and stopped, and which are using it right now. Windows lets a user block the camera or
/// microphone for all desktop apps, or per Store app; it has no per-desktop-app switch, so neither does CYBERFORT.
/// </summary>
public static class CapabilityAccess
{
    public const string Webcam = "webcam", Microphone = "microphone";
    public const string ConsentStore = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    /// <summary>Desktop apps are stored with '#' in place of '\' ("C:#Program Files#Zoom#bin#Zoom.exe").</summary>
    public static string DecodeNonPackaged(string keyName) => keyName.Replace('#', '\\');

    /// <summary>"Microsoft.WindowsCamera_8wekyb3d8bbwe" → "Microsoft.WindowsCamera"; "C:\…\Zoom.exe" → "Zoom".</summary>
    public static string DisplayName(string app, bool packaged)
    {
        if (packaged)
        {
            var i = app.IndexOf('_', StringComparison.Ordinal);
            return i > 0 ? app[..i] : app;
        }
        var file = app[(app.LastIndexOf('\\') + 1)..];
        return file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? file[..^4] : file;
    }

    public static DateTimeOffset? FromFileTime(long ft) =>
        ft <= 0 || ft > DateTime.MaxValue.ToFileTimeUtc() ? null : DateTimeOffset.FromFileTime(ft).ToUniversalTime();

    /// <summary>Windows sets LastUsedTimeStop to 0 while the app is still using the device.</summary>
    public static bool IsInUse(DateTimeOffset? start, DateTimeOffset? stop) => start is not null && (stop is null || stop < start);

    /// <summary>Every recorded use in every loaded user profile (the service runs as SYSTEM and reads HKEY_USERS).</summary>
    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<AppAccess> ReadAll()
    {
        var list = new List<AppAccess>();
        foreach (var sid in Registry.Users.GetSubKeyNames())
        {
            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.EndsWith("_Classes", StringComparison.Ordinal)) continue;
            try
            {
                using var user = Registry.Users.OpenSubKey(sid);
                if (user is not null) list.AddRange(Read(user, sid));
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }
        return list;
    }

    /// <summary>Uses recorded under one user's registry root (HKCU or HKEY_USERS\SID).</summary>
    [SupportedOSPlatform("windows")]
    public static IEnumerable<AppAccess> Read(RegistryKey userRoot, string sid)
    {
        foreach (var cap in new[] { Webcam, Microphone })
        {
            using var store = userRoot.OpenSubKey($@"{ConsentStore}\{cap}");
            if (store is null) continue;
            foreach (var name in store.GetSubKeyNames())
            {
                using var k = store.OpenSubKey(name);
                if (k is null) continue;
                if (name == "NonPackaged")
                {
                    foreach (var app in k.GetSubKeyNames())
                    {
                        using var a = k.OpenSubKey(app);
                        if (a is null) continue;
                        var path = DecodeNonPackaged(app);
                        yield return new AppAccess(cap, path, DisplayName(path, false), false, Time(a, "LastUsedTimeStart"), Time(a, "LastUsedTimeStop"), sid);
                    }
                }
                else if (k.GetValue("LastUsedTimeStart") is not null)
                {
                    yield return new AppAccess(cap, name, DisplayName(name, true), true, Time(k, "LastUsedTimeStart"), Time(k, "LastUsedTimeStop"), sid);
                }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static DateTimeOffset? Time(RegistryKey k, string value) => k.GetValue(value) is long v ? FromFileTime(v) : null;

    /// <summary>Whether this user has blocked the device for all desktop apps ("Let desktop apps access your camera" off).</summary>
    [SupportedOSPlatform("windows")]
    public static bool DesktopAppsBlocked(RegistryKey userRoot, string cap)
    {
        using var k = userRoot.OpenSubKey($@"{ConsentStore}\{cap}\NonPackaged");
        return string.Equals(k?.GetValue("Value") as string, "Deny", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Same switch as Windows Settings > Privacy > Camera/Microphone > "Let desktop apps access…".</summary>
    [SupportedOSPlatform("windows")]
    public static void SetDesktopAppsBlocked(RegistryKey userRoot, string cap, bool blocked)
    {
        using var k = userRoot.CreateSubKey($@"{ConsentStore}\{cap}\NonPackaged");
        k.SetValue("Value", blocked ? "Deny" : "Allow", RegistryValueKind.String);
    }
}
