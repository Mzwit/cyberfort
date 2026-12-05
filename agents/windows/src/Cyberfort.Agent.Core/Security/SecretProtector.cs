using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Cyberfort.Agent.Core.Security;

/// <summary>Protects secrets at rest (device credential, vault key).</summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plaintext);
    byte[] Unprotect(byte[] protectedData);
}

/// <summary>
/// DPAPI with LocalMachine scope plus per-purpose entropy. Files holding protected blobs are created under
/// %ProgramData%\CYBERFORT with an ACL granting access to SYSTEM and Administrators only (see installer),
/// so a standard user can neither read nor decrypt them.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiSecretProtector(string purpose) : ISecretProtector
{
    private readonly byte[] _entropy = System.Text.Encoding.UTF8.GetBytes("CYBERFORT/" + purpose);

    public byte[] Protect(byte[] plaintext) =>
        ProtectedData.Protect(plaintext, _entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] protectedData) =>
        ProtectedData.Unprotect(protectedData, _entropy, DataProtectionScope.LocalMachine);
}

/// <summary>Stores a protected secret in a file, generating it on first use.</summary>
public sealed class ProtectedSecretFile(string path, ISecretProtector protector)
{
    public byte[] GetOrCreate(int length)
    {
        if (File.Exists(path))
        {
            return protector.Unprotect(File.ReadAllBytes(path));
        }
        var secret = RandomNumberGenerator.GetBytes(length);
        Write(secret);
        return secret;
    }

    public byte[]? Read() => File.Exists(path) ? protector.Unprotect(File.ReadAllBytes(path)) : null;

    public void Write(byte[] secret)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, protector.Protect(secret));
        File.Move(tmp, path, overwrite: true);
    }
}
