using System.Text.Json;

namespace Cyberfort.Agent.Core.Native;

/// <summary>Encrypted quarantine (AES-256-GCM in the Rust engine). The key comes from <see cref="Security.ISecretProtector"/>.</summary>
public sealed class QuarantineVault(string directory, byte[] key)
{
    private readonly byte[] _key = key.Length == 32 ? key : throw new ArgumentException("vault key must be 32 bytes");

    public QuarantineRecord Quarantine(string path, string threatName) =>
        JsonSerializer.Deserialize<QuarantineRecord>(
            NativeMethods.TakeString(NativeMethods.cf_vault_quarantine(directory, _key, path, threatName), "quarantine"),
            Json.Options)!;

    public string Restore(string id, bool overwrite = false) =>
        JsonSerializer.Deserialize<string>(
            NativeMethods.TakeString(NativeMethods.cf_vault_restore(directory, _key, id, overwrite), "restore"))!;

    public IReadOnlyList<QuarantineRecord> List() =>
        JsonSerializer.Deserialize<List<QuarantineRecord>>(
            NativeMethods.TakeString(NativeMethods.cf_vault_list(directory, _key), "list"), Json.Options)!;

    public void Delete(string id)
    {
        if (NativeMethods.cf_vault_delete(directory, _key, id) != 0)
            throw new ScanEngineException($"delete failed: {NativeMethods.LastError()}");
    }
}
