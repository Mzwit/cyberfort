using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Cyberfort.Agent.Core.Monitoring;

public enum FilterMessageType : uint { ScanBeforeExecute = 1, FileModified = 2 }

public sealed record FilterNotification(ulong MessageId, FilterMessageType Type, uint ProcessId, ulong BytesWritten, string NtPath);

/// <summary>
/// User-mode side of the minifilter port (mirrors driver/CyberfortShared.h, protocol v1).
/// Layout: FILTER_MESSAGE_HEADER (16) + CF_NOTIFICATION (4×u32, u64, wchar[1024]).
/// </summary>
public static class FilterProtocol
{
    public const string PortName = "\\CyberfortPort";
    public const uint Version = 1;
    public const int MaxPathChars = 1024;
    public const int HeaderSize = 16;
    public const int NotificationSize = 4 * 4 + 8 + MaxPathChars * 2;
    public const int MessageSize = HeaderSize + NotificationSize;
    public const int ReplySize = 16 + 4; // FILTER_REPLY_HEADER + CF_REPLY

    public static FilterNotification Parse(ReadOnlySpan<byte> buf)
    {
        if (buf.Length < MessageSize) throw new InvalidDataException("short filter message");
        var messageId = BinaryPrimitives.ReadUInt64LittleEndian(buf[8..]);
        var n = buf[HeaderSize..];
        var version = BinaryPrimitives.ReadUInt32LittleEndian(n);
        if (version != Version) throw new InvalidDataException($"filter protocol v{version} not supported");
        var type = (FilterMessageType)BinaryPrimitives.ReadUInt32LittleEndian(n[4..]);
        var pid = BinaryPrimitives.ReadUInt32LittleEndian(n[8..]);
        var len = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(n[12..]), (uint)(MaxPathChars - 1) * 2);
        var written = BinaryPrimitives.ReadUInt64LittleEndian(n[16..]);
        var path = Encoding.Unicode.GetString(n.Slice(24, len & ~1));
        return new FilterNotification(messageId, type, pid, written, path);
    }

    public static byte[] Reply(ulong messageId, bool allow)
    {
        var b = new byte[ReplySize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), messageId); // Status (0) at 0, MessageId at 8
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(16), allow ? 1u : 0u);
        return b;
    }
}

/// <summary>Maps NT device paths (\Device\HarddiskVolume3\x) to DOS paths (C:\x).</summary>
[SupportedOSPlatform("windows")]
public static partial class DevicePathMapper
{
    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint QueryDosDevice(string deviceName, [Out] char[] targetPath, uint max);

    public static string ToDosPath(string ntPath)
    {
        var buf = new char[1024];
        foreach (var drive in DriveInfo.GetDrives())
        {
            var letter = drive.Name[..2]; // "C:"
            var n = QueryDosDevice(letter, buf, (uint)buf.Length);
            if (n == 0) continue;
            var device = new string(buf, 0, Array.IndexOf(buf, '\0'));
            if (ntPath.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase))
                return letter + ntPath[device.Length..];
        }
        return ntPath;
    }
}

/// <summary>Connects to the minifilter and serves verdict requests. Absent driver ⇒ <see cref="TryConnect"/> returns null.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class FilterPortClient : IDisposable
{
    [LibraryImport("fltlib.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int FilterConnectCommunicationPort(string portName, uint options, IntPtr context, ushort sizeOfContext, IntPtr securityAttributes, out SafeFileHandle port);

    [LibraryImport("fltlib.dll")]
    private static partial int FilterGetMessage(SafeFileHandle port, [Out] byte[] buffer, uint size, IntPtr overlapped);

    [LibraryImport("fltlib.dll")]
    private static partial int FilterReplyMessage(SafeFileHandle port, byte[] reply, uint size);

    private readonly SafeFileHandle _port;

    private FilterPortClient(SafeFileHandle port) => _port = port;

    public static FilterPortClient? TryConnect()
    {
        var hr = FilterConnectCommunicationPort(FilterProtocol.PortName, 0, IntPtr.Zero, 0, IntPtr.Zero, out var port);
        if (hr != 0)
        {
            port.Dispose();
            return null;
        }
        return new FilterPortClient(port);
    }

    /// <summary>
    /// Blocking loop (run on a dedicated thread). <paramref name="decide"/> returns allow/deny for execute
    /// requests and is also called for modified-file notifications (return value ignored). It must finish well
    /// within the driver's 3 s timeout; on timeout the driver allows the I/O.
    /// </summary>
    public void Serve(Func<FilterNotification, bool> decide, CancellationToken ct)
    {
        var buf = new byte[FilterProtocol.MessageSize];
        while (!ct.IsCancellationRequested)
        {
            var hr = FilterGetMessage(_port, buf, (uint)buf.Length, IntPtr.Zero);
            if (hr != 0) break; // port closed (driver unloaded or service stopping)
            var n = FilterProtocol.Parse(buf);
            var allow = true;
            try { allow = decide(n); }
            catch (Exception) when (!ct.IsCancellationRequested) { allow = true; } // fail open
            if (n.Type == FilterMessageType.ScanBeforeExecute)
            {
                var reply = FilterProtocol.Reply(n.MessageId, allow);
                _ = FilterReplyMessage(_port, reply, (uint)reply.Length);
            }
        }
    }

    public void Dispose() => _port.Dispose();
}
