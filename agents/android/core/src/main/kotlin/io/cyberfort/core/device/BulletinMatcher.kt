package io.cyberfort.core.device

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.time.LocalDate

/**
 * Matches the device against Android Security Bulletin entries (delivered in a signed `cve_rules`
 * package). A CVE is reported only when the device's patch level predates the fix *and* the device's
 * Android version is in the affected list. Vendor/chipset components are reported as "possibly
 * affected" unless the chipset vendor is known, because apps cannot see vendor firmware versions.
 */
object BulletinMatcher {
    data class Entry(
        val cve: String,
        val severity: String,
        /** Patch level that contains the fix, e.g. 2026-10-01 or 2026-10-05. */
        val patchLevel: LocalDate,
        /** AOSP major versions affected (e.g. "14", "15", "16"); empty for vendor components. */
        val affectedVersions: Set<String>,
        /** null for platform components; otherwise e.g. "qualcomm", "mediatek", "arm", "imagination". */
        val vendor: String? = null,
        val component: String,
    )

    enum class Status { AFFECTED, POSSIBLY_AFFECTED }

    private val JSON = Json { ignoreUnknownKeys = true }

    @Serializable
    private data class RulesDoc(val format: Int, val entries: List<RuleEntry>)

    @Serializable
    private data class RuleEntry(
        val cve: String,
        val severity: String,
        @SerialName("patch_level") val patchLevel: String,
        @SerialName("affected_versions") val affectedVersions: List<String> = emptyList(),
        val vendor: String? = null,
        val component: String,
    )

    /**
     * Parse the content of a verified `cve_rules` package (built by the backend's `android-rules`
     * command and signed offline). Call only with content returned by SignedPackage.verify.
     */
    fun parseRules(content: String): List<Entry> {
        val doc = JSON.decodeFromString(RulesDoc.serializer(), content)
        require(doc.format == 1) { "unsupported cve_rules format ${doc.format}" }
        return doc.entries.map {
            Entry(it.cve, it.severity, LocalDate.parse(it.patchLevel), it.affectedVersions.toSet(), it.vendor, it.component)
        }
    }

    data class Match(val entry: Entry, val status: Status, val reason: String)

    fun match(entries: List<Entry>, androidRelease: String, patchLevel: LocalDate, socVendor: String?): List<Match> {
        val major = androidRelease.substringBefore('.')
        return entries.mapNotNull { e ->
            if (!patchLevel.isBefore(e.patchLevel)) return@mapNotNull null
            if (e.vendor == null) {
                if (major in e.affectedVersions) Match(e, Status.AFFECTED, "Android $major with patch level $patchLevel < ${e.patchLevel}")
                else null
            } else when {
                socVendor == null -> Match(e, Status.POSSIBLY_AFFECTED, "${e.vendor} component; device chipset vendor unknown")
                socVendor.equals(e.vendor, ignoreCase = true) -> Match(e, Status.AFFECTED, "${e.vendor} component, patch level $patchLevel < ${e.patchLevel}")
                else -> null
            }
        }
    }
}
