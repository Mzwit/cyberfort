package io.cyberfort.android.data

import android.content.Context
import io.cyberfort.android.BuildConfig
import io.cyberfort.core.dns.DomainBlocklist
import io.cyberfort.core.signatures.SignatureSet
import io.cyberfort.core.signed.SignedPackage
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Installs and loads signed content packages (signature sets, reputation feeds). Every package is
 * verified against the pinned keys in BuildConfig.CONTENT_KEYS with anti-rollback before it is
 * stored; on load it is verified again so on-disk tampering is detected.
 */
class ContentStore(private val context: Context) {
    private val dir = File(context.noBackupFilesDir, "content").apply { mkdirs() }
    private val versions = context.getSharedPreferences("cyberfort_content_versions", Context.MODE_PRIVATE)

    @Serializable
    data class Reputation(val domains: List<String> = emptyList(), val signer_certs: Map<String, String> = emptyMap())

    private val trust: SignedPackage.TrustStore by lazy {
        SignedPackage.TrustStore().also { t ->
            BuildConfig.CONTENT_KEYS.split(',').map { it.trim() }.filter { ':' in it }.forEach {
                t.addKeyHex(it.substringBefore(':'), it.substringAfter(':'))
            }
        }
    }

    val hasTrustedKeys: Boolean get() = BuildConfig.CONTENT_KEYS.contains(':')

    /** Verify and install. Throws [SignedPackage.RejectedException] if the package is not acceptable. */
    fun install(component: String, bytes: ByteArray): Long {
        val installed = versions.getLong(component, -1).takeIf { it >= 0 }
        val v = SignedPackage.verifyForInstall(bytes, trust, component, installed)
        val tmp = File(dir, "$component.pkg.tmp")
        tmp.writeBytes(bytes)
        check(tmp.renameTo(File(dir, "$component.pkg"))) { "could not store package" }
        versions.edit().putLong(component, v.manifest.version).apply()
        return v.manifest.version
    }

    private fun load(component: String): SignedPackage.Verified? {
        val f = File(dir, "$component.pkg")
        if (!f.exists()) return null
        val installed = versions.getLong(component, 0)
        return runCatching { SignedPackage.verify(f.readBytes(), trust, component, installed) }.getOrNull()
    }

    fun signatures(): SignatureSet = load("signatures")?.let { SignatureSet.fromVerified(it) } ?: SignatureSet.empty()

    fun reputation(): Reputation = load("reputation")?.let { JSON.decodeFromString(Reputation.serializer(), it.content) } ?: Reputation()

    fun dnsBlocklist(): DomainBlocklist = DomainBlocklist(reputation().domains)

    fun version(component: String): Long? = versions.getLong(component, -1).takeIf { it >= 0 }

    private companion object { val JSON = Json { ignoreUnknownKeys = true } }
}
