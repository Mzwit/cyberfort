using System.Runtime.InteropServices;
using System.Text;

namespace Cyberfort.Agent.Core.WebProtection;

/// <summary>
/// Web protection on Windows without a network driver: the verified domain list is written to the
/// hosts file as "0.0.0.0 domain" lines inside a section CYBERFORT owns, so every browser and app
/// fails to reach those sites. Lines outside the section (the user's own entries) are never changed.
/// Limits: blocks whole host names, not individual pages; programs that use their own DNS (for
/// example a browser with DNS-over-HTTPS set to a fixed provider) bypass it.
/// </summary>
public static class HostsFile
{
    public const string Begin = "# BEGIN CYBERFORT WEB PROTECTION (managed by CYBERFORT; edits here are replaced)";
    public const string End = "# END CYBERFORT WEB PROTECTION";
    private const string BeginPrefix = "# BEGIN CYBERFORT WEB PROTECTION";

    public static string DefaultPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    /// <summary>Returns <paramref name="existing"/> without the CYBERFORT section.</summary>
    public static string Remove(string existing)
    {
        var lines = existing.Replace("\r\n", "\n").Split('\n');
        var kept = new List<string>(lines.Length);
        var inside = false;
        foreach (var l in lines)
        {
            if (!inside && l.StartsWith(BeginPrefix, StringComparison.Ordinal)) { inside = true; continue; }
            if (inside) { if (l.StartsWith(End, StringComparison.Ordinal)) inside = false; continue; }
            kept.Add(l);
        }
        var text = string.Join("\r\n", kept).TrimEnd('\r', '\n');
        return text.Length == 0 ? "" : text + "\r\n";
    }

    /// <summary>
    /// Replaces the CYBERFORT section with one blocking <paramref name="domains"/>. Domains the user's
    /// own lines already map, and <paramref name="neverBlock"/> (the CYBERFORT server), are left out.
    /// Every name is re-checked so nothing but "0.0.0.0 name" can be written.
    /// </summary>
    public static string Apply(string existing, IEnumerable<string> domains, IEnumerable<string>? neverBlock = null)
    {
        var baseText = Remove(existing);
        var userNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var l in baseText.Split('\n'))
        {
            var t = l.Split('#', 2)[0].Trim();
            var parts = t.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (var i = 1; i < parts.Length; i++) userNames.Add(parts[i]);
        }
        var skip = new HashSet<string>(neverBlock ?? [], StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(baseText);
        sb.Append(Begin).Append("\r\n");
        foreach (var d in domains)
        {
            if (!IsSafeName(d) || userNames.Contains(d) || skip.Contains(d)) continue;
            sb.Append("0.0.0.0 ").Append(d).Append("\r\n");
        }
        sb.Append(End).Append("\r\n");
        return sb.ToString();
    }

    /// <summary>Number of names in the CYBERFORT section.</summary>
    public static int CountBlocked(string existing)
    {
        var n = 0;
        var inside = false;
        foreach (var l in existing.Replace("\r\n", "\n").Split('\n'))
        {
            if (l.StartsWith(BeginPrefix, StringComparison.Ordinal)) inside = true;
            else if (l.StartsWith(End, StringComparison.Ordinal)) inside = false;
            else if (inside && l.StartsWith("0.0.0.0 ", StringComparison.Ordinal)) n++;
        }
        return n;
    }

    internal static bool IsSafeName(string d)
    {
        if (d.Length is < 4 or > 253 || !d.Contains('.') || d.StartsWith('.') || d.EndsWith('.')) return false;
        foreach (var label in d.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-') return false;
            foreach (var c in label)
                if (!(c is >= 'a' and <= 'z' || c is >= '0' and <= '9' || c == '-')) return false;
        }
        var tld = d[(d.LastIndexOf('.') + 1)..];
        return tld.Length >= 2 && tld.All(char.IsAsciiLetterLower);
    }

    /// <summary>
    /// Most host names CYBERFORT writes. Windows' DNS Client re-reads the whole hosts file on every change and slows
    /// down, or stops resolving names for minutes, with very large files (on CI ~190,000 lines froze the
    /// machine's networking), so the section is kept well below that.
    /// </summary>
    public const int MaxEntries = 60_000;

    /// <summary>Of <see cref="MaxEntries"/>, how many may be tracker domains when both lists are on.</summary>
    public const int MaxTrackerEntries = 15_000;

    /// <summary>
    /// Microsoft's own services. Tracker entries for them are dropped: Microsoft Defender reports a hosts file that
    /// redirects them as SettingsModifier:Win32/HostsFileHijack and blocks further changes to the file
    /// (which would stop CYBERFORT from updating or removing its own section).
    /// </summary>
    private static readonly string[] OsOwned = ["microsoft.com", "microsoftonline.com", "windows.com", "windows.net", "windowsupdate.com", "msn.com", "bing.com", "live.com", "office.com", "office.net", "msedge.net", "azureedge.net", "azure.com", "skype.com", "xbox.com", "visualstudio.com", "msftncsi.com", "msauth.net", "clarity.ms", "linkedin.com", "github.com", "githubusercontent.com"];

    public static bool IsOsOwned(string name) =>
        OsOwned.Any(o => name.Equals(o, StringComparison.OrdinalIgnoreCase) || name.EndsWith("." + o, StringComparison.OrdinalIgnoreCase));

    /// <summary>Phishing and malware domains first, then trackers (minus Microsoft's own services), within <see cref="MaxEntries"/>.</summary>
    public static (string[] Blocked, string[] Trackers) Budget(IReadOnlyList<string> blocked, IReadOnlyList<string> trackers)
    {
        trackers = [.. trackers.Where(t => !IsOsOwned(t))];
        var t = Math.Min(trackers.Count, Math.Min(MaxTrackerEntries, MaxEntries));
        var b = Math.Min(blocked.Count, MaxEntries - t);
        t = Math.Min(trackers.Count, MaxEntries - b);
        return ([.. blocked.Take(b)], [.. trackers.Take(t)]);
    }

    /// <summary>
    /// Writes the hosts file in place of the old one (same folder, so the file's permissions are kept).
    /// The DNS Client can hold the file open for a moment while it re-reads it, so a busy file is retried.
    /// </summary>
    public static void Write(string path, string content)
    {
        var tmp = path + ".cyberfort.tmp";
        File.WriteAllText(tmp, content, new UTF8Encoding(false));
        Exception? last = null;
        for (var attempt = 1; attempt <= 60; attempt++)
        {
            try
            {
                if (File.Exists(path)) File.Replace(tmp, path, null, ignoreMetadataErrors: true);
                else File.Move(tmp, path);
                last = null;
                break;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                last = e;
                // Replacing needs the file free; overwriting in place only needs other readers to allow writes.
                if (attempt % 4 == 0 && TryOverwrite(path, content)) { last = null; File.Delete(tmp); break; }
                Thread.Sleep(500);
            }
        }
        if (last is not null) throw new IOException($"The hosts file stayed in use for 30 seconds: {last.Message}", last);
        if (OperatingSystem.IsWindows()) _ = DnsFlushResolverCache();
    }

    private static bool TryOverwrite(string path, string content)
    {
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            var bytes = new UTF8Encoding(false).GetBytes(content);
            f.SetLength(0);
            f.Write(bytes);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    [DllImport("dnsapi.dll")]
    private static extern bool DnsFlushResolverCache();
}
