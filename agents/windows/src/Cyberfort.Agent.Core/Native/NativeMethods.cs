using System.Runtime.InteropServices;

namespace Cyberfort.Agent.Core.Native;

/// <summary>P/Invoke surface of engines/scan-core (cyberfort_scan_core.dll / libcyberfort_scan_core.so).</summary>
internal static partial class NativeMethods
{
    private const string Lib = "cyberfort_scan_core";

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_engine_new(string configJson);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial long cf_engine_load_package(IntPtr engine, string component, byte[] data, nuint len);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_engine_scan_path(IntPtr engine, string path);

    [LibraryImport(Lib)]
    internal static partial IntPtr cf_engine_blocked_domains(IntPtr engine);

    [LibraryImport(Lib)]
    internal static partial IntPtr cf_engine_tracker_domains(IntPtr engine);

    [LibraryImport(Lib)]
    internal static partial IntPtr cf_ransom_new();

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_ransom_observe(IntPtr det, string eventJson);

    [LibraryImport(Lib)]
    internal static partial void cf_ransom_reset(IntPtr det, uint pid);

    [LibraryImport(Lib)]
    internal static partial void cf_ransom_free(IntPtr det);

    [LibraryImport(Lib)]
    internal static partial IntPtr cf_last_error();

    [LibraryImport(Lib)]
    internal static partial void cf_string_free(IntPtr s);

    [LibraryImport(Lib)]
    internal static partial void cf_engine_free(IntPtr engine);

    [LibraryImport(Lib)]
    internal static partial IntPtr cf_engine_version();

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_vault_quarantine(string dir, byte[] key, string path, string threat);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_vault_restore(string dir, byte[] key, string id, [MarshalAs(UnmanagedType.U1)] bool overwrite);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr cf_vault_list(string dir, byte[] key);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int cf_vault_delete(string dir, byte[] key, string id);

    /// <summary>Copies and frees a string returned by the engine; throws with the engine's error when NULL.</summary>
    internal static string TakeString(IntPtr p, string operation)
    {
        if (p == IntPtr.Zero)
        {
            throw new ScanEngineException($"{operation} failed: {LastError()}");
        }
        try
        {
            return Marshal.PtrToStringUTF8(p) ?? string.Empty;
        }
        finally
        {
            cf_string_free(p);
        }
    }

    internal static string LastError()
    {
        var p = cf_last_error();
        if (p == IntPtr.Zero) return "unknown error";
        try { return Marshal.PtrToStringUTF8(p) ?? "unknown error"; }
        finally { cf_string_free(p); }
    }
}

public sealed class ScanEngineException(string message) : Exception(message);
