using System.Security.Cryptography;
using Cyberfort.Agent.Core.Security;

namespace Cyberfort.Agent.Tests;

public class DeviceKeyTests
{
    private static bool Verifies(IDeviceKeySigner key, Guid id, DeviceProof p)
    {
        using var pub = ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key.PublicKeySpki()), out _);
        return pub.VerifyData(DeviceProofs.Message(id, p.TimestampMs), Convert.FromBase64String(p.Signature),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    [Fact]
    public void Software_key_proofs_verify_and_timestamps_increase()
    {
        using var key = new SoftwareDeviceKey();
        var id = Guid.NewGuid();
        var a = DeviceProofs.Next(key, id, nowMs: 1_000);
        var b = DeviceProofs.Next(key, id, nowMs: 1_000);
        Assert.True(b.TimestampMs > a.TimestampMs);
        Assert.True(Verifies(key, id, a));
        Assert.False(Verifies(key, Guid.NewGuid(), a));
        Assert.Equal($"cyberfort-device-token-v1\n{id:D}\n{a.TimestampMs}", System.Text.Encoding.UTF8.GetString(DeviceProofs.Message(id, a.TimestampMs)));
    }

    /// <summary>Real CNG machine key (TPM if the machine has one). Windows only; needs admin for machine keys.</summary>
    [Fact]
    public void Cng_key_is_persisted_non_exportable_and_signs()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = "CYBERFORT-test-" + Guid.NewGuid().ToString("N");
        using var key = CngDeviceKey.OpenOrCreate(name);
        try
        {
            var id = Guid.NewGuid();
            Assert.True(Verifies(key, id, DeviceProofs.Next(key, id)));
            using (var again = CngDeviceKey.Open(name))
            {
                Assert.NotNull(again);
                Assert.Equal(key.PublicKeySpki(), again!.PublicKeySpki());
            }
            AssertNotExportable(name, key.HardwareBacked);
            Console.WriteLine($"CNG device key hardware-backed: {key.HardwareBacked}");
        }
        finally
        {
            key.Delete();
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void AssertNotExportable(string name, bool hardware)
    {
        var provider = hardware ? new CngProvider("Microsoft Platform Crypto Provider") : CngProvider.MicrosoftSoftwareKeyStorageProvider;
        using var raw = CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey);
        Assert.ThrowsAny<CryptographicException>(() => raw.Export(CngKeyBlobFormat.EccPrivateBlob));
    }
}
