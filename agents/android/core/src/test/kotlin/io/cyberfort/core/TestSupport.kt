package io.cyberfort.core

import io.cyberfort.core.signed.SignedPackage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

object TestSupport {
    val fixtures: File get() = File(System.getProperty("cyberfort.fixtures") ?: error("cyberfort.fixtures not set"))

    fun resource(name: String): ByteArray =
        TestSupport::class.java.getResourceAsStream("/$name")!!.use { it.readBytes() }

    /** Test-only signer mirroring engines/scan-core `signed::sign` (release signing happens in the pipeline/HSM). */
    class Signer(val keyId: String = "unit") {
        private val priv = Ed25519PrivateKeyParameters(SecureRandom())
        val publicHex: String = priv.generatePublicKey().encoded.joinToString("") { "%02x".format(it) }

        fun sign(component: String, version: Long, content: String, expires: Instant = Instant.now().plusSeconds(86_400),
                 tamperHash: Boolean = false): ByteArray {
            val manifest = buildJsonObject {
                put("component", component); put("channel", "stable"); put("version", version)
                put("created_at", Instant.now().toString()); put("expires_at", expires.toString())
                put("content_sha256", if (tamperHash) "0".repeat(64) else SignedPackage.sha256Hex(content.toByteArray()))
            }
            val payload = Json.encodeToString(buildJsonObject { put("manifest", manifest); put("content", content) }).toByteArray()
            val s = Ed25519Signer().apply { init(true, priv) }
            val domain = "CYBERFORT-PKG-v1\u0000".toByteArray()
            s.update(domain, 0, domain.size); s.update(payload, 0, payload.size)
            val env = buildJsonObject {
                put("format", 1); put("key_id", keyId)
                put("payload", Base64.getEncoder().encodeToString(payload))
                put("signature", Base64.getEncoder().encodeToString(s.generateSignature()))
            }
            return Json.encodeToString(env).toByteArray()
        }
    }

    fun selfSignedCert(cn: String = "CN=CYBERFORT Test"): X509Certificate {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val name = X500Name(cn)
        val holder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(), Date(System.currentTimeMillis() + 86_400_000L), name, kp.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private))
        return JcaX509CertificateConverter().getCertificate(holder)
    }
}
