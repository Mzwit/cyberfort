namespace Cyberfort.Agent.Core.Scanning;

/// <summary>Locations scanned by each scan type on Windows.</summary>
public static class ScanTargets
{
    public static IReadOnlyList<string> Quick()
    {
        var list = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is var pd && pd.Length > 0
                ? Path.Combine(pd, "Microsoft", "Windows", "Start Menu", "Programs", "Startup") : "",
            Path.GetTempPath(),
        };
        // Per-user locations for every profile (the service runs as SYSTEM).
        var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (Directory.Exists(users))
        {
            foreach (var profile in Directory.EnumerateDirectories(users))
            {
                // "All Users" / "Default User" are compatibility junctions, not real profiles.
                if (new DirectoryInfo(profile).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                list.Add(Path.Combine(profile, "Downloads"));
                list.Add(Path.Combine(profile, "Desktop"));
                list.Add(Path.Combine(profile, "AppData", "Local", "Temp"));
                list.Add(Path.Combine(profile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
            }
        }
        return list.Where(p => p.Length > 0 && Directory.Exists(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static IReadOnlyList<string> Full() =>
        DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.RootDirectory.FullName).ToList();

    public static IReadOnlyList<string> Removable() =>
        DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Removable).Select(d => d.RootDirectory.FullName).ToList();
}
