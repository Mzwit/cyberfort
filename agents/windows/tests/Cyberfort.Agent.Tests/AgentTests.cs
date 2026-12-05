using System.Text.Json.Nodes;
using Cyberfort.Agent.Core.Native;
using Cyberfort.Agent.Core.Scanning;
using Cyberfort.Agent.Core.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cyberfort.Agent.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("cf-test-").FullName;
    public string Sub(string name) { var p = System.IO.Path.GetFullPath(System.IO.Path.Combine(Path, name)); Directory.CreateDirectory(System.IO.Path.GetDirectoryName(p)!); return p; }
    public void Dispose() => Directory.Delete(Path, recursive: true);
}

internal static class Fixtures
{
    private static string Dir => Path.Combine(AppContext.BaseDirectory, "fixtures");
    public static readonly byte[] Eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"u8.ToArray();
    public static Dictionary<string, string> Keys => new() { ["test"] = File.ReadAllText(Path.Combine(Dir, "test-key.pub")).Trim() };
    public static byte[] Package(string name) => File.ReadAllBytes(Path.Combine(Dir, name + ".pkg"));

    public static ScanEngine LoadedEngine()
    {
        var e = new ScanEngine(Keys);
        e.LoadPackage("signatures", Package("signatures"));
        e.LoadPackage("yara", Package("yara"));
        return e;
    }
}

public class ScanEngineTests
{
    [Fact]
    public void Detects_eicar_through_native_engine()
    {
        using var tmp = new TempDir();
        File.WriteAllBytes(tmp.Sub("eicar.com"), Fixtures.Eicar);
        File.WriteAllText(tmp.Sub("clean.txt"), "hello");
        using var engine = Fixtures.LoadedEngine();
        var report = engine.Scan(tmp.Path);
        Assert.Equal(2, report.ObjectsScanned);
        var r = Assert.Single(report.Results);
        Assert.Equal(Verdict.Malicious, r.Verdict);
        Assert.Equal("signature", r.Primary!.Method);
        Assert.Equal("EICAR-Test-File", r.Primary.ThreatName);
        Assert.Equal(1, report.SignatureVersion);
    }

    [Fact]
    public void Rejects_untrusted_and_tampered_packages()
    {
        using var engine = new ScanEngine(new Dictionary<string, string> { ["test"] = new string('a', 64) });
        Assert.Throws<ScanEngineException>(() => engine.LoadPackage("signatures", Fixtures.Package("signatures")));
        using var trusted = new ScanEngine(Fixtures.Keys);
        var pkg = Fixtures.Package("yara");
        pkg[pkg.Length / 2] ^= 0x01;
        var ex = Assert.Throws<ScanEngineException>(() => trusted.LoadPackage("yara", pkg));
        Assert.Contains("yara", ex.Message);
        Assert.Throws<ScanEngineException>(() => trusted.LoadPackage("yara", Fixtures.Package("signatures")));
    }

    [Fact]
    public void Engine_requires_trusted_keys()
    {
        Assert.Throws<ScanEngineException>(() => new ScanEngine(new Dictionary<string, string>()));
    }
}

public class ScanServiceTests
{
    private static (ScanService, AgentStore, QuarantineVault, ScanEngine) Make(TempDir tmp)
    {
        var engine = Fixtures.LoadedEngine();
        var vault = new QuarantineVault(System.IO.Path.GetDirectoryName(tmp.Sub("vault/x"))!, new byte[32]);
        var store = new AgentStore(tmp.Sub("db/agent.db"));
        return (new ScanService(engine, vault, store, NullLogger<ScanService>.Instance), store, vault, engine);
    }

    [Fact]
    public void Auto_quarantines_definitive_detection_and_queues_report()
    {
        using var tmp = new TempDir();
        var (svc, store, vault, engine) = Make(tmp);
        using (store) using (engine)
        {
            var victim = tmp.Sub("scan/Downloads/eicar.com");
            File.WriteAllBytes(victim, Fixtures.Eicar);
            var outcome = svc.Scan(ScanType.Custom, [System.IO.Path.GetDirectoryName(tmp.Sub("scan/x"))!]);
            var action = Assert.Single(outcome.Actions);
            Assert.Equal("quarantined", action.ActionTaken);
            Assert.False(File.Exists(victim));
            Assert.Single(vault.List());
            Assert.Equal(2, store.OutboxCount()); // scan report + security event
            var due = store.DueOutbox(10, DateTimeOffset.UtcNow);
            var scan = JsonNode.Parse(due.Single(i => i.Kind == "scan").Body)!;
            Assert.Equal("custom", scan["scan_type"]!.GetValue<string>());
            Assert.Equal("quarantined", scan["results"]![0]!["threat"]!["action_taken"]!.GetValue<string>());
            var ev = JsonNode.Parse(due.Single(i => i.Kind == "events").Body)!;
            Assert.Equal("threat.quarantined", ev["events"]![0]!["event_type"]!.GetValue<string>());
            // restore puts the original bytes back
            var restored = vault.Restore(action.QuarantineId!);
            Assert.Equal(Fixtures.Eicar, File.ReadAllBytes(restored));
        }
    }

    [Fact]
    public void Clean_scan_reports_nothing_but_is_still_recorded()
    {
        using var tmp = new TempDir();
        var (svc, store, _, engine) = Make(tmp);
        using (store) using (engine)
        {
            File.WriteAllText(tmp.Sub("scan/a.txt"), "just text");
            var outcome = svc.Scan(ScanType.Quick, [System.IO.Path.GetDirectoryName(tmp.Sub("scan/x"))!]);
            Assert.Empty(outcome.Actions);
            Assert.Equal(1, store.OutboxCount());
            Assert.NotNull(store.LastScanFinished("quick"));
        }
    }

    [Fact]
    public void Policy_can_disable_auto_quarantine()
    {
        using var tmp = new TempDir();
        var (svc, store, vault, engine) = Make(tmp);
        using (store) using (engine)
        {
            svc.Policy = new ScanPolicy(AutoQuarantine: false);
            var victim = tmp.Sub("scan/eicar.com");
            File.WriteAllBytes(victim, Fixtures.Eicar);
            var outcome = svc.Scan(ScanType.Custom, [victim]);
            Assert.Equal("none", outcome.Actions.Single().ActionTaken);
            Assert.True(File.Exists(victim));
            Assert.Empty(vault.List());
        }
    }
}

public class StoreAndScheduleTests
{
    [Fact]
    public void Outbox_backs_off_and_survives_restart()
    {
        using var tmp = new TempDir();
        var db = tmp.Sub("db/agent.db");
        DateTimeOffset now;
        using (var s = new AgentStore(db))
        {
            s.Enqueue("events", "{}");
            now = DateTimeOffset.UtcNow;
            var item = Assert.Single(s.DueOutbox(10, now));
            s.MarkFailed(item.Id, item.Attempts, "offline", now);
            Assert.Empty(s.DueOutbox(10, now));
            Assert.Single(s.DueOutbox(10, now.AddMinutes(1)));
        }
        using (var s = new AgentStore(db))
        {
            Assert.Equal(1, s.OutboxCount());
            var item = s.DueOutbox(10, now.AddHours(2)).Single();
            Assert.Equal(1, item.Attempts);
            s.MarkSent(item.Id);
            Assert.Equal(0, s.OutboxCount());
        }
    }

    [Fact]
    public void Cron_schedule_due_logic()
    {
        var utc = TimeZoneInfo.Utc;
        var installed = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        Assert.False(Schedule.IsDue("0 12 * * *", null, installed, installed.AddHours(3), utc));
        Assert.True(Schedule.IsDue("0 12 * * *", null, installed, installed.AddHours(4), utc));
        var ran = installed.AddHours(4);
        Assert.False(Schedule.IsDue("0 12 * * *", ran, installed, ran.AddHours(23), utc));
        Assert.True(Schedule.IsDue("0 12 * * *", ran, installed, ran.AddHours(24), utc));
        Assert.False(Schedule.IsDue(null, null, installed, installed.AddDays(9), utc));
    }

    [Fact]
    public async Task File_monitor_scans_new_files_after_they_settle()
    {
        using var tmp = new TempDir();
        var seen = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var m = new Cyberfort.Agent.Core.Monitoring.FileActivityMonitor([tmp.Path], seen.Add, NullLogger.Instance, TimeSpan.FromMilliseconds(300));
        Assert.Equal(1, m.WatchedFolders);
        var f = tmp.Sub("dl/new.exe");
        await File.WriteAllTextAsync(f, "x");
        for (var i = 0; i < 40 && !seen.Contains(f); i++) await Task.Delay(100);
        Assert.Contains(f, seen);
    }
}

public class FilterProtocolTests
{
    [Fact]
    public void Parses_driver_message_layout()
    {
        var buf = new byte[Cyberfort.Agent.Core.Monitoring.FilterProtocol.MessageSize];
        BitConverter.TryWriteBytes(buf.AsSpan(0), 20u);          // ReplyLength
        BitConverter.TryWriteBytes(buf.AsSpan(8), 0xABCDEFul);    // MessageId
        var n = buf.AsSpan(16);
        BitConverter.TryWriteBytes(n[0..], 1u);                   // Version
        BitConverter.TryWriteBytes(n[4..], 1u);                   // ScanBeforeExecute
        BitConverter.TryWriteBytes(n[8..], 4242u);                // pid
        var path = System.Text.Encoding.Unicode.GetBytes(@"\Device\HarddiskVolume3\Users\a\Downloads\setup.exe");
        BitConverter.TryWriteBytes(n[12..], (uint)path.Length);
        BitConverter.TryWriteBytes(n[16..], 0ul);
        path.CopyTo(n[24..]);
        var msg = Cyberfort.Agent.Core.Monitoring.FilterProtocol.Parse(buf);
        Assert.Equal(0xABCDEFul, msg.MessageId);
        Assert.Equal(Cyberfort.Agent.Core.Monitoring.FilterMessageType.ScanBeforeExecute, msg.Type);
        Assert.Equal(4242u, msg.ProcessId);
        Assert.EndsWith(@"Downloads\setup.exe", msg.NtPath);
        var reply = Cyberfort.Agent.Core.Monitoring.FilterProtocol.Reply(msg.MessageId, allow: false);
        Assert.Equal(20, reply.Length);
        Assert.Equal(0xABCDEFul, BitConverter.ToUInt64(reply, 8));
        Assert.Equal(0u, BitConverter.ToUInt32(reply, 16));
    }

    [Fact]
    public void Rejects_unknown_protocol_version()
    {
        var buf = new byte[Cyberfort.Agent.Core.Monitoring.FilterProtocol.MessageSize];
        BitConverter.TryWriteBytes(buf.AsSpan(16), 99u);
        Assert.Throws<InvalidDataException>(() => Cyberfort.Agent.Core.Monitoring.FilterProtocol.Parse(buf));
    }
}

public class RealtimeNoiseTests
{
    [Fact]
    public void Clean_realtime_checks_are_not_uploaded()
    {
        using var tmp = new TempDir();
        using var engine = Fixtures.LoadedEngine();
        using var store = new AgentStore(tmp.Sub("db/agent.db"));
        var svc = new ScanService(engine, new QuarantineVault(System.IO.Path.GetDirectoryName(tmp.Sub("v/x"))!, new byte[32]), store,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ScanService>.Instance);
        var f = tmp.Sub("app.exe");
        File.WriteAllText(f, "not really an exe");
        svc.Scan(ScanType.Realtime, [f]);
        Assert.Equal(0, store.OutboxCount());
    }
}

public class OsInfoTests
{
    [Fact]
    public void Windows_11_is_detected_from_the_build_number()
    {
        Assert.Equal("Windows 11 Pro", Cyberfort.Agent.Core.Status.OsInfo.Normalise("Windows 10 Pro", "22631", "Client"));
        Assert.Equal("Windows 10 Pro", Cyberfort.Agent.Core.Status.OsInfo.Normalise("Windows 10 Pro", "19045", "Client"));
        Assert.Equal("Windows Server 2022 Standard", Cyberfort.Agent.Core.Status.OsInfo.Normalise("Windows Server 2022 Standard", "20348", "Server"));
        var os = Cyberfort.Agent.Core.Status.OsInfo.Read();
        Assert.Matches(@"^\d+\.\d+\.\d+\.\d+$", os.Version);
    }
}
