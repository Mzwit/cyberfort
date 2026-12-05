package io.cyberfort.core.signatures

import io.cyberfort.core.signed.SignedPackage
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.InputStream
import java.security.MessageDigest

/** Exact SHA-256 signature set, loaded only from a verified `signatures` package. */
class SignatureSet private constructor(private val byHash: Map<String, Entry>, val version: Long) {
    @Serializable
    data class Entry(val sha256: String, val name: String, val family: String? = null, val severity: String)

    @Serializable
    private data class Content(val entries: List<Entry>)

    val size: Int get() = byHash.size

    fun lookup(sha256: String): Entry? = byHash[sha256.lowercase()]

    companion object {
        private val SEVERITIES = setOf("info", "low", "medium", "high", "critical")
        private val HEX64 = Regex("^[0-9a-f]{64}$")
        private val JSON = Json { ignoreUnknownKeys = true }

        fun fromVerified(v: SignedPackage.Verified): SignatureSet {
            require(v.manifest.component == "signatures") { "not a signatures package" }
            val content = JSON.decodeFromString(Content.serializer(), v.content)
            val map = HashMap<String, Entry>(content.entries.size * 2)
            for (e in content.entries) {
                val h = e.sha256.lowercase()
                require(HEX64.matches(h)) { "invalid sha256 in signature set: ${e.sha256}" }
                require(e.severity in SEVERITIES) { "invalid severity ${e.severity}" }
                map[h] = e.copy(sha256 = h)
            }
            return SignatureSet(map, v.manifest.version)
        }

        fun empty(): SignatureSet = SignatureSet(emptyMap(), 0)
    }
}

/** Streaming SHA-256 so large APKs never need to be held in memory. */
fun sha256Of(input: InputStream): String {
    val md = MessageDigest.getInstance("SHA-256")
    val buf = ByteArray(64 * 1024)
    while (true) {
        val n = input.read(buf)
        if (n < 0) break
        md.update(buf, 0, n)
    }
    return md.digest().joinToString("") { "%02x".format(it) }
}
