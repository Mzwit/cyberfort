using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Cyberfort.Tray;

/// <summary>
/// Safe browser for banking and shopping: opens Microsoft Edge (or Chrome) with a brand-new, empty
/// profile on a separate Windows desktop. Keyloggers that use Windows hooks, and programs that read
/// or capture other windows, only see the desktop they run on, so they can't see what you type or
/// show there. Extensions, saved cookies and other tabs are not carried over, and the profile is
/// deleted when you close it.
/// </summary>
internal static partial class SafeBrowser
{
    private const string DesktopName = "CyberfortSafeBrowser";
    private const uint GenericAll = 0x10000000;
    private static int _running;

    public static string? FindBrowser()
    {
        string[] roots = [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)];
        foreach (var rel in new[] { @"Microsoft\Edge\Application\msedge.exe", @"Google\Chrome\Application\chrome.exe" })
            foreach (var r in roots.Where(r => r.Length > 0))
                if (File.Exists(Path.Combine(r, rel))) return Path.Combine(r, rel);
        return null;
    }

    /// <summary>Runs the safe browser and returns when it has been closed (or fails).</summary>
    public static async Task<string?> RunAsync(string? url)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1) return "The safe browser is already open.";
        try
        {
            var browser = FindBrowser();
            if (browser is null) return "Microsoft Edge or Google Chrome is needed for the safe browser.";
            var profile = Path.Combine(Path.GetTempPath(), "cyberfort-safe-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(profile);
            var original = GetThreadDesktop(GetCurrentThreadId());
            var desk = CreateDesktopW(DesktopName, IntPtr.Zero, IntPtr.Zero, 0, GenericAll, IntPtr.Zero);
            if (desk == IntPtr.Zero) return $"Couldn't create the safe desktop ({new Win32Exception().Message}).";
            var job = CreateJobObjectW(IntPtr.Zero, null);
            try
            {
                KillOnClose(job);
                var args = $"\"{browser}\" --user-data-dir=\"{profile}\" --no-first-run --no-default-browser-check --disable-extensions --disable-sync " +
                           $"--disable-background-mode --new-window \"{(Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? u.AbsoluteUri : "about:blank")}\"";
                var proc = Start(args, $@"WinSta0\{DesktopName}", out var error);
                if (proc == IntPtr.Zero) return $"Couldn't start the browser ({error}).";
                _ = AssignProcessToJobObject(job, proc);

                var done = new TaskCompletionSource();
                var bar = new Thread(() =>
                {
                    // Windows belong to the desktop of the thread that creates them.
                    if (!SetThreadDesktop(desk)) { done.TrySetResult(); return; }
                    using var form = new SafeBar(() => _ = TerminateJobObject(job, 0));
                    var wait = new System.Windows.Forms.Timer { Interval = 500 };
                    wait.Tick += (_, _) => { if (WaitForSingleObject(proc, 0) == 0) form.Close(); };
                    wait.Start();
                    if (!SwitchDesktop(desk)) { form.Close(); }
                    else Application.Run(form);
                    wait.Dispose();
                    done.TrySetResult();
                }) { IsBackground = true };
                bar.SetApartmentState(ApartmentState.STA);
                bar.Start();
                await done.Task;
                _ = TerminateJobObject(job, 0);
                _ = CloseHandle(proc);
                return null;
            }
            finally
            {
                _ = SwitchDesktop(original); // always bring the user back
                _ = CloseHandle(job);
                _ = CloseDesktop(desk);
                for (var i = 0; i < 10; i++)
                {
                    try { Directory.Delete(profile, recursive: true); break; }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { await Task.Delay(500); }
                }
            }
        }
        finally { _running = 0; }
    }

    /// <summary>CI check: creates the separate desktop and runs a program on it, without switching the screen.</summary>
    public static int SelfTest()
    {
        var desk = CreateDesktopW(DesktopName + "Test", IntPtr.Zero, IntPtr.Zero, 0, GenericAll, IntPtr.Zero);
        if (desk == IntPtr.Zero) { Console.Error.WriteLine($"CreateDesktop failed: {new Win32Exception().Message}"); return 1; }
        try
        {
            var p = Start($"\"{Path.Combine(Environment.SystemDirectory, "whoami.exe")}\"", $@"WinSta0\{DesktopName}Test", out var error);
            if (p == IntPtr.Zero) { Console.Error.WriteLine($"CreateProcess failed: {error}"); return 1; }
            var ok = WaitForSingleObject(p, 20000) == 0 && GetExitCodeProcess(p, out var code) && code == 0;
            _ = CloseHandle(p);
            Console.WriteLine(ok ? $"safe desktop OK; browser: {FindBrowser() ?? "none"}" : "program on the safe desktop failed");
            return ok ? 0 : 1;
        }
        finally { _ = CloseDesktop(desk); }
    }

    private static IntPtr Start(string commandLine, string desktop, out string error)
    {
        var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>(), lpDesktop = desktop };
        var cmd = (commandLine + "\0").ToCharArray(); // CreateProcessW may write to the buffer
        if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, null, ref si, out var pi))
        {
            error = new Win32Exception().Message;
            return IntPtr.Zero;
        }
        error = "";
        _ = CloseHandle(pi.hThread);
        return pi.hProcess;
    }

    private static void KillOnClose(IntPtr job)
    {
        var info = new JobExtendedLimit { BasicLimitInformation = new JobBasicLimit { LimitFlags = 0x2000 } }; // KILL_ON_JOB_CLOSE
        var size = Marshal.SizeOf<JobExtendedLimit>();
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            _ = SetInformationJobObject(job, 9, ptr, (uint)size); // JobObjectExtendedLimitInformation
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    /// <summary>The thin bar shown on the safe desktop: what this is, and the way back.</summary>
    private sealed class SafeBar : Form
    {
        public SafeBar(Action close)
        {
            FormBorderStyle = FormBorderStyle.None;
            TopMost = true;
            ShowInTaskbar = false;
            BackColor = Color.FromArgb(15, 118, 110);
            var screen = Screen.PrimaryScreen!.WorkingArea;
            Bounds = new Rectangle(screen.Left + screen.Width / 2 - 260, screen.Top, 520, 34);
            var text = new Label
            {
                Text = "CYBERFORT Safe Browser: separate desktop, fresh profile", ForeColor = Color.White, AutoSize = false,
                Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 0, 0), Font = new Font("Segoe UI Semibold", 9.5f),
            };
            var exit = new Button
            {
                Text = "Close and go back", Dock = DockStyle.Right, Width = 150, FlatStyle = FlatStyle.Flat, ForeColor = Color.White,
                BackColor = Color.FromArgb(17, 94, 89), Cursor = Cursors.Hand,
            };
            exit.FlatAppearance.BorderSize = 0;
            exit.Click += (_, _) => { close(); Close(); };
            Controls.Add(text);
            Controls.Add(exit);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobBasicLimit
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobExtendedLimit
    {
        public JobBasicLimit BasicLimitInformation;
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

#pragma warning disable SYSLIB1054 // structs with string fields are simplest with DllImport
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string? app, [In, Out] char[] cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags,
        IntPtr env, string? dir, ref StartupInfo si, out ProcessInformation pi);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr devmode, uint flags, uint access, IntPtr sa);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr sa, string? name);
#pragma warning restore SYSLIB1054

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SwitchDesktop(IntPtr desk);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetThreadDesktop(IntPtr desk);

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetThreadDesktop(uint threadId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseDesktop(IntPtr desk);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr h);

    [LibraryImport("kernel32.dll")]
    private static partial uint WaitForSingleObject(IntPtr h, uint ms);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(IntPtr h, out uint code);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateJobObject(IntPtr job, uint exitCode);
}
