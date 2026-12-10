using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Cyberfort.Agent.Core.Behaviour;

/// <summary>
/// Reports every new process with its full path, command line and parent, using the kernel's process
/// start events (WMI Win32_ProcessStartTrace, needs administrator rights). The command line is read
/// from the live process (NtQueryInformationProcess), so a process that exits within a few milliseconds
/// may be reported without one.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class ProcessWatcher : IDisposable
{
    private readonly ManagementEventWatcher _watcher;

    public ProcessWatcher(Action<ProcessStart> onStart)
    {
        // WqlEventQuery only parses "SELECT *" event queries; a property list fails at Start() with "Invalid parameter".
        _watcher = new ManagementEventWatcher(new ManagementScope(@"\\.\root\CIMV2"), new WqlEventQuery("Win32_ProcessStartTrace"));
        _watcher.EventArrived += (_, e) =>
        {
            var pid = Convert.ToInt32(e.NewEvent["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
            var ppid = Convert.ToInt32(e.NewEvent["ParentProcessID"], System.Globalization.CultureInfo.InvariantCulture);
            var image = ImagePath(pid) ?? (e.NewEvent["ProcessName"] as string ?? "");
            onStart(new ProcessStart(pid, image, CommandLine(pid), ppid, ImagePath(ppid)));
        };
        _watcher.Start();
    }

    private const uint QueryLimited = 0x1000;

    public static string? ImagePath(int pid)
    {
        if (pid <= 4) return null;
        var h = OpenProcess(QueryLimited, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buf = new char[1024];
            var size = (uint)buf.Length;
            unsafe
            {
                fixed (char* p = buf)
                    return QueryFullProcessImageNameW(h, 0, p, ref size) ? new string(buf, 0, (int)size) : null;
            }
        }
        finally { _ = CloseHandle(h); }
    }

    public static string? CommandLine(int pid)
    {
        if (pid <= 4) return null;
        var h = OpenProcess(QueryLimited, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            // ProcessCommandLineInformation (60): a UNICODE_STRING followed by its buffer.
            var buf = Marshal.AllocHGlobal(8192);
            try
            {
                if (NtQueryInformationProcess(h, 60, buf, 8192, out _) != 0) return null;
                var len = (ushort)Marshal.ReadInt16(buf);
                var str = Marshal.ReadIntPtr(buf, IntPtr.Size);
                return len == 0 || str == IntPtr.Zero ? "" : Marshal.PtrToStringUni(str, len / 2);
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally { _ = CloseHandle(h); }
    }

    public void Dispose()
    {
        _watcher.Stop();
        _watcher.Dispose();
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(IntPtr process, uint flags, char* name, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr h);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr info, int length, out int returned);
}
