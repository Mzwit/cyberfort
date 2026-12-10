using System.Drawing.Drawing2D;
using System.Globalization;

namespace Cyberfort.Tray;

/// <summary>Colours, fonts and small drawing helpers shared by the app window.</summary>
internal static class Theme
{
    public static readonly Color Sidebar = Color.FromArgb(11, 18, 32);
    public static readonly Color SidebarHover = Color.FromArgb(22, 32, 52);
    public static readonly Color SidebarActive = Color.FromArgb(30, 41, 66);
    public static readonly Color SidebarText = Color.FromArgb(203, 213, 225);
    public static readonly Color Page = Color.FromArgb(245, 247, 251);
    public static readonly Color Card = Color.White;
    public static readonly Color Border = Color.FromArgb(226, 232, 240);
    public static readonly Color Text = Color.FromArgb(15, 23, 42);
    public static readonly Color Muted = Color.FromArgb(100, 116, 139);
    public static readonly Color Accent = Color.FromArgb(37, 99, 235);
    public static readonly Color AccentDark = Color.FromArgb(29, 78, 216);
    public static readonly Color Green = Color.FromArgb(22, 163, 74);
    public static readonly Color GreenSoft = Color.FromArgb(220, 252, 231);
    public static readonly Color Amber = Color.FromArgb(217, 119, 6);
    public static readonly Color AmberSoft = Color.FromArgb(254, 243, 199);
    public static readonly Color Red = Color.FromArgb(220, 38, 38);
    public static readonly Color RedSoft = Color.FromArgb(254, 226, 226);

    public static readonly Font Body = new("Segoe UI", 9.75f);
    public static readonly Font Small = new("Segoe UI", 8.75f);
    public static readonly Font Bold = new("Segoe UI Semibold", 9.75f);
    public static readonly Font H1 = new("Segoe UI Semibold", 18f);
    public static readonly Font H2 = new("Segoe UI Semibold", 12.5f);
    public static readonly Font Big = new("Segoe UI Semibold", 15f);

    /// <summary>Icon font shipped with Windows 10 and 11.</summary>
    public static Font Glyph(float size) => new("Segoe MDL2 Assets", size);

    public static class G
    {
        public const string Home = "", Scan = "", Lock = "", History = "", Settings = "",
            Key = "", Help = "", Sync = "", Folder = "", File = "", Delete = "",
            Refresh = "", Shield = "", Check = "", Warning = "", Clock = "",
            Bug = "", Drive = "", Restore = "", Cart = "", Globe = "",
            Camera = "\uE722", Mic = "\uE720";
    }

    public static GraphicsPath Rounded(RectangleF r, float radius)
    {
        var d = radius * 2;
        var p = new GraphicsPath();
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    /// <summary>"Just now", "12 min ago", "Today, 14:05" or "3 Dec 2026, 09:10".</summary>
    public static string When(DateTimeOffset? d)
    {
        if (d is null) return "Never";
        var local = d.Value.ToLocalTime();
        var ago = DateTimeOffset.Now - local;
        if (ago.TotalMinutes < 1) return "Just now";
        if (ago.TotalHours < 1) return $"{(int)ago.TotalMinutes} min ago";
        if (local.Date == DateTime.Today) return "Today, " + local.ToString("HH:mm", CultureInfo.CurrentCulture);
        if (local.Date == DateTime.Today.AddDays(-1)) return "Yesterday, " + local.ToString("HH:mm", CultureInfo.CurrentCulture);
        return local.ToString("d MMM yyyy, HH:mm", CultureInfo.CurrentCulture);
    }

    public static string Duration(TimeSpan t) =>
        t.TotalSeconds < 60 ? $"{Math.Max(1, (int)t.TotalSeconds)} s"
        : t.TotalMinutes < 60 ? $"{(int)t.TotalMinutes} min {t.Seconds} s"
        : $"{(int)t.TotalHours} h {t.Minutes} min";

    public static string Size(long bytes) =>
        bytes < 1024 ? $"{bytes} B"
        : bytes < 1024 * 1024 ? $"{bytes / 1024.0:0.#} KB"
        : $"{bytes / 1024.0 / 1024.0:0.#} MB";

    public static string Number(long n) => n.ToString("N0", CultureInfo.CurrentCulture);

    public static string ScanName(string? type) => type switch
    {
        "quick" => "Quick scan",
        "full" => "Full scan",
        "custom" => "Custom scan",
        "removable" => "USB drive scan",
        "scheduled" => "Scheduled scan",
        "download" => "Download scan",
        _ => "Scan",
    };
}
