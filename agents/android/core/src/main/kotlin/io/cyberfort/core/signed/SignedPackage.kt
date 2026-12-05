package io.cyberfort.core.signed

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

/**
 * Verifier for CYBERFORT signed content envelopes. Byte-for-byte compatible with
 * `engines/scan-core/src/signed.rs`: the Ed25519 signature covers `DOMAIN || payload`, and
 * the payload is parsed only after the signature verifies.
 */
object SignedPackage {
    private val DOMAIN = "CYBERFORT-PKG-v1\u0000".toByteArray(Charsets.US_ASCII)
    const val MAX_ENVELOPE_BYTES: Int = 128 * 1024 * 1024
    private val json = Json { ignoreUnknownKeys = true }

    @Serializable
    private data class Envelope(
        val format: Int,
        @SerialName("key_id") val keyId: String,
        val payload: String,
        val signature: String,
    )

    @Serializable
    data class Manifest(
        val component: String,
        val channel: String,
        val version: Long,
        @SerialName("created_at") val createdAt: String,
        @SerialName("expires_at") val expiresAt: String,
        @SerialName("content_sha256") val contentSha256: String,
    )

    @Serializable
    private data class Payload(val manifest: Manifest, val content: String)

    data class Verified(val manifest: Manifest, val content: String, val expired: Boolean)

    class RejectedException(message: String) : Exception(message)

    /** Public keys pinned in the app at build time; rotated only through signed metadata. */
    class TrustStore {
        private val keys = HashMap<String, Ed25519PublicKeyParameters>()
        private val revoked = HashSet<String>()

        fun addKeyHex(keyId: String, publicHex: String): TrustStore {
            val bytes = hexToBytes(publicHex.trim())
            require(bytes.size == 32) { "Ed25519 public key must be 32 bytes" }
            keys[keyId] = Ed25519PublicKeyParameters(bytes, 0)
            return this
        }

        fun revoke(keyId: String): TrustStore = apply { revoked += keyId }
        internal fun key(keyId: String): Ed25519PublicKeyParameters {
            if (keyId in revoked) throw RejectedException("signing key $keyId is revoked")
            return keys[keyId] ?: throw RejectedException("unknown signing key $keyId")
        }
    }

    /** Verify an envelope. Throws [RejectedException] on any failure. */
    fun verify(bytes: ByteArray, trust: TrustStore, component: String, minVersion: Long, now: Instant = Instant.now()): Verified {
        if (bytes.size > MAX_ENVELOPE_BYTES) throw RejectedException("envelope too large")
        val env = try {
            json.decodeFromString(Envelope.serializer(), bytes.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw RejectedException("malformed envelope: ${e.message}")
        }
        if (env.format != 1) throw RejectedException("unsupported envelope format ${env.format}")
        val key = trust.key(env.keyId)
        val payload: ByteArray
        val sig: ByteArray
        try {
            payload = Base64.getDecoder().decode(env.payload)
            sig = Base64.getDecoder().decode(env.signature)
        } catch (e: IllegalArgumentException) {
            throw RejectedException("bad base64: ${e.message}")
        }
        if (sig.size != 64) throw RejectedException("signature must be 64 bytes")
        val signer = Ed25519Signer()
        signer.init(false, key)
        signer.update(DOMAIN, 0, DOMAIN.size)
        signer.update(payload, 0, payload.size)
        if (!signer.verifySignature(sig)) throw RejectedException("signature does not match")

        // Only now is the payload trusted enough to parse.
        val p = try {
            json.decodeFromString(Payload.serializer(), payload.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw RejectedException("malformed payload: ${e.message}")
        }
        if (p.manifest.component != component) {
            throw RejectedException("expected component $component, got ${p.manifest.component}")
        }
        if (p.manifest.version < minVersion) {
            throw RejectedException("downgrade refused: package version ${p.manifest.version} < required $minVersion")
        }
        if (sha256Hex(p.content.toByteArray(Charsets.UTF_8)) != p.manifest.contentSha256.lowercase()) {
            throw RejectedException("content hash does not match manifest")
        }
        val expired = now.isAfter(Instant.parse(p.manifest.expiresAt))
        return Verified(p.manifest, p.content, expired)
    }

    /** Verify for installation: also refuses expired packages and same-version reinstalls. */
    fun verifyForInstall(bytes: ByteArray, trust: TrustStore, component: String, installed: Long?, now: Instant = Instant.now()): Verified {
        val v = verify(bytes, trust, component, installed?.plus(1) ?: 0, now)
        if (v.expired) throw RejectedException("package metadata has expired (possible freeze/replay attack)")
        return v
    }

    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    internal fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0 && hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) { "invalid hex" }
        return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
