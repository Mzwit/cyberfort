using Cronos;

namespace Cyberfort.Agent.Core.Scanning;

public static class Schedule
{
    /// <summary>True when a cron occurrence lies in (lastRun, now]. A never-run schedule is due at its first occurrence after install.</summary>
    public static bool IsDue(string? cron, DateTimeOffset? lastRun, DateTimeOffset installedAt, DateTimeOffset now, TimeZoneInfo? tz = null)
    {
        if (string.IsNullOrWhiteSpace(cron)) return false;
        var expr = CronExpression.Parse(cron);
        var from = lastRun ?? installedAt;
        var next = expr.GetNextOccurrence(from, tz ?? TimeZoneInfo.Local);
        return next is not null && next <= now;
    }
}
