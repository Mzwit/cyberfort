package io.cyberfort.core.device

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
