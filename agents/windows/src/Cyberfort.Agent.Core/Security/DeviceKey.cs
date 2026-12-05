using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Cyberfort.Agent.Core.Security;

/// <summary>
/// Device-held EC P-256 key used to sign device token requests (proof of possession). The service uses
/// <see cref="CngDeviceKey"/>; <see cref="SoftwareDeviceKey"/> is for tests and development only.
/// </summary>
public interface IDeviceKeySigner
{
    /// <summary>Base64 X.509 SubjectPublicKeyInfo.</summary>
    string PublicKeySpki();

    /// <summary>DER-encoded ECDSA-SHA256 signature.</summary>
    byte[] Sign(byte[] message);
}

public sealed record DeviceProof(long TimestampMs, string Signature);

public static class DeviceProofs
{
    public const string Context = "cyberfort-device-token-v1";
    private static long _last;
    private static readonly Lock Gate = new();

    public static byte[] Message(Guid deviceId, long timestampMs) =>
        Encoding.UTF8.GetBytes($"{Context}\n{deviceId:D}\n{timestampMs}");

    /// <summary>The server rejects a timestamp that is not newer than the last accepted one, so never reuse one.</summary>
    public static DeviceProof Next(IDeviceKeySigner signer, Guid deviceId, long? nowMs = null)
    {
        long ts;
        lock (Gate)
        {
            ts = Math.Max(nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), _last + 1);
            _last = ts;
        }
        return new DeviceProof(ts, Convert.ToBase64String(signer.Sign(Message(deviceId, ts))));
    }
}

public sealed class SoftwareDeviceKey : IDeviceKeySigner, IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public string PublicKeySpki() => Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo());
    public byte[] Sign(byte[] message) =>
        _key.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    public void Dispose() => _key.Dispose();
}

/// <summary>
/// Persisted, non-exportable machine key in CNG. Uses the Microsoft Platform Crypto Provider (TPM) when
/// a usable TPM is present, otherwise the Microsoft Software Key Storage Provider (still non-exportable,
/// but protected only by the OS, which <see cref="HardwareBacked"/> reports honestly).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CngDeviceKey : IDeviceKeySigner, IDisposable
{
    public const string DefaultName = "CYBERFORT-device-binding";
    private static readonly CngProvider PlatformProvider = new("Microsoft Platform Crypto Provider");
    private readonly CngKey _key;
    private readonly ECDsaCng _ecdsa;

    public bool HardwareBacked { get; }

    private CngDeviceKey(CngKey key, bool hardware)
    {
        _key = key;
        _ecdsa = new ECDsaCng(key);
        HardwareBacked = hardware;
    }

    public static CngDeviceKey? Open(string name = DefaultName)
    {
        foreach (var (provider, hw) in new[] { (PlatformProvider, true), (CngProvider.MicrosoftSoftwareKeyStorageProvider, false) })
        {
            try
            {
                if (CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey))
                    return new CngDeviceKey(CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey), hw);
            }
            catch (CryptographicException) { /* provider unavailable on this machine */ }
        }
        return null;
    }

    public static CngDeviceKey OpenOrCreate(string name = DefaultName, bool allowSoftware = true)
    {
        var existing = Open(name);
        if (existing is not null) return existing;
        try
        {
            return new CngDeviceKey(Create(name, PlatformProvider), true);
        }
        catch (CryptographicException) when (allowSoftware)
        {
            return new CngDeviceKey(Create(name, CngProvider.MicrosoftSoftwareKeyStorageProvider), false);
        }
    }

    private static CngKey Create(string name, CngProvider provider) =>
        CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
        {
            Provider = provider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
        });

    /// <summary>Removes the key (used on unenrol and by tests).</summary>
    public void Delete() => _key.Delete();

    public string PublicKeySpki() => Convert.ToBase64String(_ecdsa.ExportSubjectPublicKeyInfo());
    public byte[] Sign(byte[] message) =>
        _ecdsa.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public void Dispose()
    {
        _ecdsa.Dispose();
        _key.Dispose();
    }
}
