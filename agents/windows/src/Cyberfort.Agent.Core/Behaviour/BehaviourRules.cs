using System.Text.RegularExpressions;

namespace Cyberfort.Agent.Core.Behaviour;

/// <summary>A process start as the service saw it. CommandLine is null when the process exited before it could be read.</summary>
public sealed record ProcessStart(int Pid, string Image, string? CommandLine, int ParentPid, string? ParentImage);

public enum BehaviourAction { Alert, Stop }

public sealed record BehaviourMatch(string RuleId, string Title, string Severity, BehaviourAction Action, string Explanation);

/// <summary>
/// Behaviour monitoring rules: well-documented attacker techniques (MITRE ATT&amp;CK ids in the rule ids)
/// that ordinary programs don't need. "Stop" is reserved for actions with no everyday use and severe
/// harm (deleting the backups Windows keeps, disabling recovery); everything else is reported.
/// Rules look only at what started, its command line and its parent; they never guess from file names alone.
/// </summary>
public static partial class BehaviourRules
{
    private static string Name(string? path) => string.IsNullOrEmpty(path) ? "" : path[(path.LastIndexOfAny(['\\', '/']) + 1)..].ToLowerInvariant();

    private static readonly HashSet<string> OfficeApps = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe"];
    private static readonly HashSet<string> Shells = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"];
    private static readonly HashSet<string> PdfAndBrowsers = ["acrord32.exe", "acrobat.exe", "foxitpdfreader.exe"];

    public static IReadOnlyList<BehaviourMatch> Evaluate(ProcessStart p)
    {
        var list = new List<BehaviourMatch>();
        var img = Name(p.Image);
        var parent = Name(p.ParentImage);
        var cmd = (p.CommandLine ?? "").ToLowerInvariant();
        cmd = Squash().Replace(cmd, " ");

        // T1490 Inhibit system recovery: ransomware deletes Volume Shadow Copies and backups first.
        if ((img == "vssadmin.exe" && ShadowDelete().IsMatch(cmd))
            || (img == "wmic.exe" && cmd.Contains("shadowcopy", StringComparison.Ordinal) && cmd.Contains("delete", StringComparison.Ordinal))
            || (img is "powershell.exe" or "pwsh.exe" && cmd.Contains("win32_shadowcopy", StringComparison.Ordinal) && (cmd.Contains("delete", StringComparison.Ordinal) || cmd.Contains("remove-", StringComparison.Ordinal))))
            list.Add(new("T1490.shadow-delete", "Deleting Windows backups (shadow copies)", "critical", BehaviourAction.Stop,
                "Ransomware deletes the restore copies Windows keeps so files can't be recovered. Nothing ordinary does this without you asking."));
        if (img == "wbadmin.exe" && cmd.Contains("delete", StringComparison.Ordinal) && (cmd.Contains("catalog", StringComparison.Ordinal) || cmd.Contains("systemstatebackup", StringComparison.Ordinal) || cmd.Contains("backup", StringComparison.Ordinal)))
            list.Add(new("T1490.backup-delete", "Deleting the Windows backup catalog", "critical", BehaviourAction.Stop,
                "Deleting backups is a step ransomware takes before encrypting files."));
        if (img == "bcdedit.exe" && (cmd.Contains("recoveryenabled no", StringComparison.Ordinal) || cmd.Contains("bootstatuspolicy ignoreallfailures", StringComparison.Ordinal)))
            list.Add(new("T1490.recovery-off", "Turning off Windows recovery", "critical", BehaviourAction.Stop,
                "Disabling the recovery environment stops you repairing the PC after an attack."));

        // T1070.001 Clear Windows event logs (covering tracks).
        if (img == "wevtutil.exe" && ClearLog().IsMatch(cmd))
            list.Add(new("T1070.001.clear-logs", "Clearing Windows event logs", "high", BehaviourAction.Alert,
                "Attackers clear the event logs to hide what they did."));

        // T1204 / T1566: documents and PDFs starting scripting tools (macro and exploit droppers).
        if ((OfficeApps.Contains(parent) || PdfAndBrowsers.Contains(parent)) && Shells.Contains(img))
            list.Add(new("T1204.office-child", $"{Pretty(parent)} started {img}", "high", BehaviourAction.Alert,
                "A document opening a command shell or script host is how most malicious attachments install malware."));

        // T1059.001 PowerShell with an encoded or hidden, downloading command.
        if (img is "powershell.exe" or "pwsh.exe")
        {
            if (EncodedCommand().IsMatch(cmd))
                list.Add(new("T1059.001.encoded", "PowerShell running a hidden (encoded) command", "medium", BehaviourAction.Alert,
                    "Encoding the command hides what it does. Some admin tools do this; malware does it often."));
            if (Download().IsMatch(cmd) && (cmd.Contains("iex", StringComparison.Ordinal) || cmd.Contains("invoke-expression", StringComparison.Ordinal)))
                list.Add(new("T1059.001.download-exec", "PowerShell downloading and running code", "high", BehaviourAction.Alert,
                    "Downloading a script and running it straight from memory is a common way to install malware without leaving a file."));
        }

        // T1105 / T1218: Windows tools abused to download or run code (living off the land).
        if (img == "certutil.exe" && (cmd.Contains("-urlcache", StringComparison.Ordinal) || cmd.Contains("/urlcache", StringComparison.Ordinal)) && cmd.Contains("http", StringComparison.Ordinal))
            list.Add(new("T1105.certutil-download", "certutil downloading a file", "high", BehaviourAction.Alert,
                "certutil is a certificate tool; downloading files with it is a well-known malware trick."));
        if (img == "bitsadmin.exe" && cmd.Contains("/transfer", StringComparison.Ordinal) && cmd.Contains("http", StringComparison.Ordinal))
            list.Add(new("T1197.bitsadmin-download", "bitsadmin downloading a file", "medium", BehaviourAction.Alert,
                "Background transfers started from the command line are a known way to fetch malware."));
        if (img == "mshta.exe" && (cmd.Contains("http", StringComparison.Ordinal) || cmd.Contains("javascript:", StringComparison.Ordinal) || cmd.Contains("vbscript:", StringComparison.Ordinal)))
            list.Add(new("T1218.005.mshta", "mshta running a script from the web or command line", "high", BehaviourAction.Alert,
                "mshta runs HTML applications with full access to your PC; running one from a web address is a common attack."));
        if (img == "regsvr32.exe" && cmd.Contains("/i:http", StringComparison.Ordinal) || img == "regsvr32.exe" && cmd.Contains("scrobj.dll", StringComparison.Ordinal))
            list.Add(new("T1218.010.regsvr32", "regsvr32 running a script (\"Squiblydoo\")", "high", BehaviourAction.Alert,
                "Using regsvr32 to run a remote script bypasses application controls."));
        if (img == "rundll32.exe" && (cmd.Contains("javascript:", StringComparison.Ordinal) || cmd.Contains("http", StringComparison.Ordinal)))
            list.Add(new("T1218.011.rundll32", "rundll32 running a script or web address", "high", BehaviourAction.Alert,
                "rundll32 should load DLLs from disk; scripts and URLs in its command line are an attack technique."));

        // T1562.001 Turning off Microsoft Defender from the command line.
        if (img is "powershell.exe" or "pwsh.exe" && cmd.Contains("set-mppreference", StringComparison.Ordinal) && DefenderOff().IsMatch(cmd))
            list.Add(new("T1562.001.defender-off", "Turning off Microsoft Defender protection", "high", BehaviourAction.Alert,
                "Malware tries to switch off other security software before it acts."));

        // T1053.005: script hosts creating scheduled tasks (persistence).
        if (img == "schtasks.exe" && cmd.Contains("/create", StringComparison.Ordinal) && parent is "wscript.exe" or "cscript.exe" or "mshta.exe")
            list.Add(new("T1053.005.script-task", "A script created a scheduled task", "medium", BehaviourAction.Alert,
                "Scripts that schedule themselves to run again are a common way for malware to survive a restart."));

        return list;
    }

    private static string Pretty(string exe) => exe switch
    {
        "winword.exe" => "Word", "excel.exe" => "Excel", "powerpnt.exe" => "PowerPoint", "outlook.exe" => "Outlook",
        "acrord32.exe" or "acrobat.exe" => "Adobe Reader", _ => exe,
    };

    [GeneratedRegex(@"\bdelete\s+shadows\b")]
    private static partial Regex ShadowDelete();

    [GeneratedRegex(@"\b(cl|clear-log)\s+(""?)(security|system|application)\2")]
    private static partial Regex ClearLog();

    [GeneratedRegex(@"\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[a-z0-9+/=]{16,}")]
    private static partial Regex EncodedCommand();

    [GeneratedRegex(@"downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|start-bitstransfer")]
    private static partial Regex Download();

    [GeneratedRegex(@"-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)\s+(\$true|1)")]
    private static partial Regex DefenderOff();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Squash();
}
