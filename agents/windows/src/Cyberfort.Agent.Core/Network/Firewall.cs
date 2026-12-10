using System.Collections;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Cyberfort.Agent.Core.Network;

public sealed record FirewallProfile(string Name, bool Enabled, bool Current);

public sealed record NetworkInfo(string Name, string Category);

/// <summary>
/// CYBERFORT's firewall module drives the built-in Windows Defender Firewall (HNetCfg.FwPolicy2) rather
/// than installing its own packet filter: it reports and repairs the profiles, and blocks chosen apps
/// with rules in its own rule group, which it removes again on uninstall.
/// </summary>
public static class FirewallRules
{
    public const string Group = "CYBERFORT";
    public const int ProfileDomain = 1, ProfilePrivate = 2, ProfilePublic = 4;

    public static string RuleName(string exePath, bool inbound) => $"CYBERFORT block {(inbound ? "in" : "out")}: {exePath}";

    /// <summary>Only full paths to existing-looking .exe files can be blocked (no wildcards, no system processes).</summary>
    public static bool CanBlock(string? path, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(path) || path.Length > 1024 || !Path.IsPathFullyQualified(path) || path.IndexOfAny(['*', '?', '"', '|', '\r', '\n']) >= 0)
        {
            reason = "Choose a program file (.exe) to block.";
            return false;
        }
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Only programs (.exe files) can be blocked.";
            return false;
        }
        var name = Path.GetFileName(path).ToLowerInvariant();
        string[] critical = ["svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe", "system", "dwm.exe",
            "explorer.exe", "spoolsv.exe", "msmpeng.exe", "cyberfortagent.exe", "cyberforttray.exe", "wuauclt.exe", "usoclient.exe"];
        if (critical.Contains(name))
        {
            reason = $"{Path.GetFileName(path)} is part of Windows or CYBERFORT; blocking it would break updates or protection.";
            return false;
        }
        return true;
    }

    public static string ProfileName(int p) => p switch
    {
        ProfileDomain => "Domain (work)",
        ProfilePrivate => "Private (home)",
        ProfilePublic => "Public",
        _ => "Unknown",
    };
}

[SupportedOSPlatform("windows")]
public static partial class WindowsFirewall
{
    private static dynamic Policy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    public static IReadOnlyList<FirewallProfile> Profiles()
    {
        var policy = Policy();
        int current = policy.CurrentProfileTypes;
        return [.. new[] { FirewallRules.ProfileDomain, FirewallRules.ProfilePrivate, FirewallRules.ProfilePublic }
            .Select(p => new FirewallProfile(FirewallRules.ProfileName(p), (bool)policy.FirewallEnabled[p], (current & p) != 0))];
    }

    /// <summary>Turns the firewall back on for every profile. Needs administrator rights (the service has them).</summary>
    public static void TurnOn()
    {
        var policy = Policy();
        foreach (var p in new[] { FirewallRules.ProfileDomain, FirewallRules.ProfilePrivate, FirewallRules.ProfilePublic })
            if (!(bool)policy.FirewallEnabled[p]) policy.FirewallEnabled[p] = true;
    }

    /// <summary>Adds inbound and outbound block rules for one program (in CYBERFORT's own rule group).</summary>
    public static void Block(string exePath)
    {
        if (!FirewallRules.CanBlock(exePath, out var why)) throw new ArgumentException(why, nameof(exePath));
        exePath = LongPath(exePath);
        var policy = Policy();
        foreach (var inbound in new[] { true, false })
        {
            var name = FirewallRules.RuleName(exePath, inbound);
            RemoveNamed(policy, name);
            dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
            // Each step is labelled so a refusal says which value Windows rejected.
            Step("name", () => rule.Name = name);
            Step("description", () => rule.Description = "Added by CYBERFORT at your request. Remove it from CYBERFORT > Firewall & Wi-Fi.");
            Step("program path", () => rule.ApplicationName = exePath);
            Step("direction", () => rule.Direction = inbound ? 1 : 2); // NET_FW_RULE_DIR_IN / OUT
            Step("action", () => rule.Action = 0); // NET_FW_ACTION_BLOCK
            Step("profiles", () => rule.Profiles = 0x7FFFFFFF); // NET_FW_PROFILE2_ALL
            Step("group", () => rule.Grouping = FirewallRules.Group);
            Step("enabled", () => rule.Enabled = true);
            Step("add rule", () => policy.Rules.Add(rule));
        }
    }

    public static void Unblock(string exePath)
    {
        exePath = LongPath(exePath);
        var policy = Policy();
        RemoveNamed(policy, FirewallRules.RuleName(exePath, true));
        RemoveNamed(policy, FirewallRules.RuleName(exePath, false));
    }

    /// <summary>Programs blocked by CYBERFORT rules (read from the firewall itself).</summary>
    public static IReadOnlyList<string> BlockedApps()
    {
        var apps = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in OwnRules())
            if (r.App is { Length: > 0 } a) apps.Add(a);
        return [.. apps];
    }

    /// <summary>Removes every rule in CYBERFORT's group (uninstall). Returns how many were removed.</summary>
    public static int RemoveAll()
    {
        var policy = Policy();
        var n = 0;
        foreach (var r in OwnRules())
        {
            policy.Rules.Remove(r.Name);
            n++;
        }
        return n;
    }

    private static List<(string Name, string? App)> OwnRules()
    {
        var policy = Policy();
        var list = new List<(string, string?)>();
        foreach (dynamic r in (IEnumerable)policy.Rules)
        {
            string? group = r.Grouping;
            if (group == FirewallRules.Group) list.Add(((string)r.Name, (string?)r.ApplicationName));
        }
        return list;
    }

    /// <summary>
    /// Windows Firewall rejects 8.3 short paths such as C:\Users\RUNNER~1\... (E_INVALIDARG on Rules.Add),
    /// so rules always use the long form. Falls back to the given path if Windows can't expand it.
    /// </summary>
    public static string LongPath(string path)
    {
        var full = Path.GetFullPath(path);
        var buffer = new char[32768];
        var n = GetLongPathNameW(full, buffer, (uint)buffer.Length);
        return n > 0 && n < buffer.Length ? new string(buffer, 0, (int)n) : full;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint GetLongPathNameW(string shortPath, [Out] char[] longPath, uint bufferLength);

    private static void Step(string what, Action set)
    {
        try { set(); }
        catch (Exception e) when (e is ArgumentException or COMException)
        {
            throw new ArgumentException($"{what}: {e.Message} (0x{e.HResult:X8})", e);
        }
    }

    private static void RemoveNamed(dynamic policy, string name)
    {
        // Rules.Remove deletes one rule with that name; repeat in case it was added twice.
        for (var i = 0; i < 10; i++)
        {
            // A missing rule comes back as E_INVALIDARG (ArgumentException) or ERROR_FILE_NOT_FOUND, depending on Windows build.
            try { policy.Rules.Item(name); }
            catch (Exception e) when (e is COMException or FileNotFoundException or ArgumentException) { return; }
            policy.Rules.Remove(name);
        }
    }

    /// <summary>Connected networks and whether Windows treats them as Public, Private or Domain.</summary>
    public static IReadOnlyList<NetworkInfo> ConnectedNetworks()
    {
        var list = new List<NetworkInfo>();
        try
        {
            dynamic nlm = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"), throwOnError: true)!)!;
            foreach (dynamic n in (IEnumerable)nlm.GetNetworks(1)) // NLM_ENUM_NETWORK_CONNECTED
            {
                int cat = n.GetCategory();
                list.Add(new NetworkInfo((string)n.GetName(), cat switch { 0 => "Public", 1 => "Private", 2 => "Domain", _ => "Unknown" }));
            }
        }
        catch (COMException) { }
        return list;
    }
}
