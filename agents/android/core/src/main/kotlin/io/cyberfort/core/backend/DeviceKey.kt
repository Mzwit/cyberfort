package io.cyberfort.core.backend

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * A device-held EC P-256 key used to prove possession when requesting device tokens.
 * The app implements this with a non-exportable Android Keystore key; [SoftwareDeviceKey] exists for
 * tests and development only.
 */
interface DeviceKeySigner {
    /** Base64 X.509 SubjectPublicKeyInfo (what `PublicKey.getEncoded()` returns for EC keys). */
    fun publicKeySpki(): String

    /** DER-encoded ECDSA-SHA256 signature (what `Signature("SHA256withECDSA")` produces). */
    fun sign(message: ByteArray): ByteArray
}

object DeviceProofs {
    const val CONTEXT = "cyberfort-device-token-v1"

    fun message(deviceId: String, timestampMs: Long): ByteArray = "$CONTEXT\n$deviceId\n$timestampMs".toByteArray()

    private var lastMs = 0L

    /** Timestamps must strictly increase per device (the server rejects replays), so never reuse one. */
    @Synchronized
    fun next(signer: DeviceKeySigner, deviceId: String, nowMs: Long = System.currentTimeMillis()): DeviceProof {
        val ts = maxOf(nowMs, lastMs + 1)
        lastMs = ts
        return DeviceProof(ts, Base64.getEncoder().encodeToString(signer.sign(message(deviceId, ts))))
    }
}

class SoftwareDeviceKey(private val pair: KeyPair = generate()) : DeviceKeySigner {
    override fun publicKeySpki(): String = Base64.getEncoder().encodeToString(pair.public.encoded)
    override fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(message); sign() }

    companion object {
        fun generate(): KeyPair = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
    }
}
