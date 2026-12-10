using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Cyberfort.Agent.Core.Optimizer;

/// <summary>The StartupApproved value format Task Manager uses.</summary>
public static class StartupValue
{
    /// <summary>First byte even (2, 6) = enabled, odd (3, 7) = disabled; missing = enabled.</summary>
    public static bool IsEnabled(byte[]? value) => value is not { Length: > 0 } || value[0] % 2 == 0;

    /// <summary>12 bytes: 02 (on) or 03 (off), then for "off" the time it was turned off (FILETIME at offset 4).</summary>
    public static byte[] Approved(bool enabled, DateTime nowUtc)
    {
        var v = new byte[12];
        v[0] = enabled ? (byte)2 : (byte)3;
        if (!enabled) BitConverter.GetBytes(nowUtc.ToFileTimeUtc()).CopyTo(v, 4);
        return v;
    }
}

/// <summary>A program Windows starts at sign-in.</summary>
public sealed record StartupApp(string Name, string Command, string Location, bool Enabled, bool PerUser);

/// <summary>
/// Startup programs, with the same on/off switch Task Manager uses (Explorer\StartupApproved): turning
/// one off keeps its entry, so it can be turned back on. Per-user entries can be changed by the user;
/// entries for all users need administrator rights.
/// </summary>
[SupportedOSPlatform("windows")]
public static class StartupApps
{
    private const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Run32 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    private const string Approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    // Location id -> (hive, Run key or null for a Startup folder, StartupApproved subkey, folder)
    private static (RegistryKey Hive, string? RunKey, string ApprovedKey, string? Folder) Where(string location) => location switch
    {
        "user_run" => (Registry.CurrentUser, Run, "Run", null),
        "machine_run" => (Registry.LocalMachine, Run, "Run", null),
        "machine_run32" => (Registry.LocalMachine, Run32, "Run32", null),
        "user_folder" => (Registry.CurrentUser, null, "StartupFolder", Environment.GetFolderPath(Environment.SpecialFolder.Startup)),
        "machine_folder" => (Registry.LocalMachine, null, "StartupFolder", Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)),
        _ => throw new ArgumentException("Unknown startup location.", nameof(location)),
    };

    public static IReadOnlyList<StartupApp> List(bool includePerUser = true)
    {
        var list = new List<StartupApp>();
        foreach (var loc in new[] { "user_run", "user_folder", "machine_run", "machine_run32", "machine_folder" })
        {
            var perUser = loc.StartsWith("user", StringComparison.Ordinal);
            if (perUser && !includePerUser) continue;
            var (hive, runKey, approved, folder) = Where(loc);
            using var ap = hive.OpenSubKey($@"{Approved}\{approved}");
            if (runKey is not null)
            {
                using var k = hive.OpenSubKey(runKey);
                if (k is null) continue;
                foreach (var name in k.GetValueNames().Where(n => n.Length > 0))
                    list.Add(new StartupApp(name, k.GetValue(name)?.ToString() ?? "", loc, IsEnabled(ap?.GetValue(name) as byte[]), perUser));
            }
            else if (folder is not null && Directory.Exists(folder))
            {
                foreach (var f in Directory.EnumerateFiles(folder).Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                    list.Add(new StartupApp(Path.GetFileName(f), f, loc, IsEnabled(ap?.GetValue(Path.GetFileName(f)) as byte[]), perUser));
            }
        }
        return list;
    }

    private static bool IsEnabled(byte[]? value) => StartupValue.IsEnabled(value);

    public static void SetEnabled(string location, string name, bool enabled)
    {
        var (hive, _, approved, _) = Where(location);
        using var k = hive.CreateSubKey($@"{Approved}\{approved}");
        k.SetValue(name, StartupValue.Approved(enabled, DateTime.UtcNow), RegistryValueKind.Binary);
    }
}
