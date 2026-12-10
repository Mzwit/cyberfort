using System.Security.Cryptography;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Ransomware;

namespace Cyberfort.Agent.Tests;

public class FileSafeTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    private static void Encrypt(string path) => File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(64 * 1024));

    [Fact]
    public void Save_stores_changes_once_and_skips_other_types()
    {
        using var tmp = new TempDir();
        using var safe = new FileSafe(tmp.Sub("safe"));
        var doc = tmp.Sub("report.txt");
        File.WriteAllText(doc, "quarterly numbers, version one");
        Assert.Equal(FileSafe.Outcome.Stored, safe.Save(doc, T0));
        Assert.Equal(FileSafe.Outcome.Unchanged, safe.Save(doc, T0.AddMinutes(1)));
        File.WriteAllText(doc, "quarterly numbers, version two");
        Assert.Equal(FileSafe.Outcome.Stored, safe.Save(doc, T0.AddMinutes(2)));
        Assert.Equal(2, safe.Versions(doc).Count);

        File.WriteAllText(tmp.Sub("tool.exe"), "MZ");
        Assert.Equal(FileSafe.Outcome.Skipped, safe.Save(tmp.Sub("tool.exe")));
        File.WriteAllText(tmp.Sub("~$report.docx"), "lock file");
        Assert.Equal(FileSafe.Outcome.Skipped, safe.Save(tmp.Sub("~$report.docx")));
        var st = safe.Stats();
        Assert.Equal(1, st.Files);
        Assert.Equal(2, st.Versions);
    }

    [Fact]
    public void Encrypted_overwrite_is_not_stored_and_clean_copy_restores()
    {
        using var tmp = new TempDir();
        using var safe = new FileSafe(tmp.Sub("safe"));
        var doc = tmp.Sub("letter.txt");
        const string original = "Dear Sam, here is the plan for next year. ";
        File.WriteAllText(doc, string.Concat(Enumerable.Repeat(original, 200)));
        safe.Save(doc, T0);

        Encrypt(doc);
        Assert.Equal(FileSafe.Outcome.LooksEncrypted, safe.Save(doc, T0.AddHours(1)));
        Assert.Single(safe.Versions(doc));

        var clean = safe.CleanVersionsBefore(T0.AddMinutes(30), [doc, tmp.Sub("never-saved.txt")]);
        var v = Assert.Single(clean);
        Assert.Equal(doc, safe.Restore(v.Id));
        Assert.StartsWith(original, File.ReadAllText(doc));
        // The encrypted file is kept beside it rather than destroyed.
        Assert.True(File.Exists(tmp.Sub("letter.before-restore.txt")));
        // Restoring again when the file already matches changes nothing.
        Assert.Equal(doc, safe.Restore(v.Id));
    }

    [Fact]
    public void Restore_refuses_a_damaged_copy()
    {
        using var tmp = new TempDir();
        using var safe = new FileSafe(tmp.Sub("safe"));
        var doc = tmp.Sub("notes.md");
        File.WriteAllText(doc, "# notes");
        safe.Save(doc, T0);
        var v = safe.Versions(doc)[0];
        var obj = Path.Combine(tmp.Sub("safe"), "objects", v.Sha256[..2], v.Sha256);
        File.WriteAllText(obj, "tampered");
        Assert.Throws<InvalidDataException>(() => safe.Restore(v.Id));
    }

    [Fact]
    public void Keeps_a_bounded_number_of_versions_and_respects_the_quota()
    {
        using var tmp = new TempDir();
        using var safe = new FileSafe(tmp.Sub("safe"), new FileSafeOptions(QuotaBytes: 2500, VersionsPerFile: 3));
        var a = tmp.Sub("a.txt");
        for (var i = 0; i < 6; i++)
        {
            File.WriteAllText(a, new string((char)('a' + i), 1000));
            safe.Save(a, T0.AddMinutes(i));
        }
        var versions = safe.Versions(a);
        Assert.True(versions.Count <= 3);
        Assert.Equal(new string('f', 1000), File.ReadAllText(a));
        Assert.Equal(T0.AddMinutes(5), versions[0].SavedAt);
        Assert.True(safe.Stats().BytesStored <= 2500);
        var objects = Directory.EnumerateFiles(Path.Combine(tmp.Sub("safe"), "objects"), "*", SearchOption.AllDirectories).Count();
        Assert.Equal(versions.Count, objects);
    }
}

public class RansomwareDetectorTests
{
    [Fact]
    public void Mass_encryption_with_renames_raises_one_alert()
    {
        using var d = new RansomwareDetector();
        var t = DateTimeOffset.UtcNow;
        var alerts = new List<RansomwareAlert>();
        for (var i = 0; i < 40; i++)
        {
            var p = $@"C:\Users\sam\Documents\file{i}.docx";
            if (d.Write(p, 7.95, existed: true, t.AddMilliseconds(i * 50)) is { } a) alerts.Add(a);
            if (d.Rename(p, p + ".locked", t.AddMilliseconds(i * 50 + 10)) is { } b) alerts.Add(b);
        }
        var alert = Assert.Single(alerts);
        Assert.True(alert.Confidence >= 0.7);
        Assert.NotEmpty(alert.Reasons);
    }

    [Fact]
    public void Ordinary_editing_does_not_alert()
    {
        using var d = new RansomwareDetector();
        var t = DateTimeOffset.UtcNow;
        for (var i = 0; i < 10; i++)
            Assert.Null(d.Write($@"C:\Users\sam\Documents\file{i}.txt", 4.2, existed: true, t.AddSeconds(i * 20)));
    }
}

public class RansomwareMonitorTests
{
    [Fact]
    public async Task Simulated_encrypt_and_rename_attack_alerts_and_files_restore()
    {
        using var tmp = new TempDir();
        var docs = tmp.Sub("Documents/x");
        docs = Path.GetDirectoryName(docs)!;
        using var safe = new FileSafe(tmp.Sub("safe/x") is var s ? Path.GetDirectoryName(s)! : "");
        var originals = new Dictionary<string, string>();
        for (var i = 0; i < 25; i++)
        {
            var p = Path.Combine(docs, $"note{i}.txt");
            var text = string.Concat(Enumerable.Repeat($"Shopping list {i}: bread, milk, eggs. ", 100));
            File.WriteAllText(p, text);
            originals[p] = text;
        }
        Assert.Equal(25, safe.Baseline([docs]));

        var alerts = new List<(RansomwareAlert Alert, DateTimeOffset Since, IReadOnlyList<string> Files)>();
        using var detector = new RansomwareDetector();
        using (new RansomwareMonitor(safe, detector, [docs], (a, since, files) => { lock (alerts) alerts.Add((a, since, files)); },
                   Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, TimeSpan.FromMilliseconds(200)))
        {
            await Task.Delay(300);
            // Harmless simulation: overwrite our own test files with random bytes and rename them.
            foreach (var p in originals.Keys)
            {
                File.WriteAllBytes(p, RandomNumberGenerator.GetBytes(16 * 1024));
                File.Move(p, p + ".locked");
            }
            for (var i = 0; i < 50; i++)
            {
                lock (alerts) if (alerts.Count > 0) break;
                await Task.Delay(100);
            }
        }
        var (alert, since, changed) = Assert.Single(alerts);
        Assert.True(alert.Confidence >= 0.7, string.Join("; ", alert.Reasons));
        var clean = safe.CleanVersionsBefore(since, changed, DateTimeOffset.UtcNow);
        Assert.Equal(25, clean.Count);
        foreach (var v in clean) safe.Restore(v.Id);
        foreach (var (p, text) in originals) Assert.Equal(text, File.ReadAllText(p));
    }
}
