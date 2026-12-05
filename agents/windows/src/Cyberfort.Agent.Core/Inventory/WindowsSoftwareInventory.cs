using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Cyberfort.Agent.Core.Inventory;

public sealed record SoftwareItem(string Name, string? Vendor, string? Version, string? PackageId, string? InstallSource);

/// <summary>Reads installed programs from the Uninstall registry keys (64-bit, 32-bit and per-user hives).</summary>
[SupportedOSPlatform("windows")]
public static class WindowsSoftwareInventory
{
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string Uninstall32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    public static IReadOnlyList<SoftwareItem> Collect()
    {
        var items = new Dictionary<string, SoftwareItem>(StringComparer.OrdinalIgnoreCase);
        void Read(RegistryKey hive, string path, string source)
        {
            using var root = hive.OpenSubKey(path);
            if (root is null) return;
            foreach (var sub in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sub);
                if (k?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                if (k.GetValue("SystemComponent") is int sc && sc == 1) continue; // hidden components
                if (k.GetValue("ParentKeyName") is string) continue;               // updates/patches of another entry
                var item = new SoftwareItem(name.Trim(), (k.GetValue("Publisher") as string)?.Trim(),
                    (k.GetValue("DisplayVersion") as string)?.Trim(), sub, source);
                items[$"{item.Vendor}|{item.Name}|{item.Version}"] = item;
            }
        }
        Read(Registry.LocalMachine, Uninstall, "registry");
        Read(Registry.LocalMachine, Uninstall32, "registry_wow64");
        using (var users = Registry.Users)
        {
            foreach (var sid in users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !s.EndsWith("_Classes", StringComparison.Ordinal)))
            {
                Read(users, $@"{sid}\{Uninstall}", "registry_user");
            }
        }
        return items.Values.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }
}
