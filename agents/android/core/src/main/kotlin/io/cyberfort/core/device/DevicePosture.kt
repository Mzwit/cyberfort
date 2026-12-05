package io.cyberfort.core.device

import io.cyberfort.core.Finding
import io.cyberfort.core.Severity
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Device security posture from values the app can read (Build.VERSION.SECURITY_PATCH, KeyguardManager,
 * Settings.Global) plus, when available, the server-decoded Play Integrity verdict.
 *
 * Local root indicators are reported as a *warning*, never as "compromised": they are easy to hide and
 * have false positives on custom ROMs. Only a Play Integrity verdict decoded by the backend can say a
 * device fails integrity.
 */
object DevicePosture {
    data class Inputs(
        val sdkInt: Int,
        val securityPatch: String?,           // "YYYY-MM-DD"
        val today: LocalDate,
        val screenLockSecure: Boolean?,
        val developerOptions: Boolean?,
        val adbEnabled: Boolean?,
        val buildTags: String? = null,
        val suBinaryFound: Boolean = false,
        /** Play Integrity deviceRecognitionVerdict labels, decoded server-side; null if not available. */
        val integrityLabels: Set<String>? = null,
        /** Lowest SDK level still receiving Android Security Bulletin fixes (from signed intel). */
        val minSupportedSdk: Int? = null,
        val unknownSourcesApps: Int = 0,
    )

    data class Assessment(val integrity: String, val risk: Severity, val patchAgeDays: Long?, val findings: List<Finding>)

    fun assess(i: Inputs): Assessment {
        val f = ArrayList<Finding>()
        val patch = i.securityPatch?.let { runCatching { LocalDate.parse(it) }.getOrNull() }
        val age = patch?.let { ChronoUnit.DAYS.between(it, i.today) }
        when {
            patch == null -> f += Finding("patch.unknown", Severity.LOW, "Patch level unknown", "The device did not report a valid security patch level.")
            age!! > 180 -> f += Finding("patch.stale", Severity.HIGH, "Security patches are ${age / 30} months old",
                "Security patch level is ${i.securityPatch}. Publicly known vulnerabilities fixed since then are likely present.")
            age > 90 -> f += Finding("patch.old", Severity.MEDIUM, "Security patches are ${age / 30} months old",
                "Security patch level is ${i.securityPatch}. Install system updates if available.")
        }
        if (i.minSupportedSdk != null && i.sdkInt < i.minSupportedSdk) f += Finding("os.unsupported", Severity.HIGH,
            "Android version no longer supported", "API level ${i.sdkInt} no longer receives security fixes in the Android Security Bulletin.")
        if (i.screenLockSecure == false) f += Finding("lock.none", Severity.HIGH, "No screen lock",
            "Anyone holding the phone can open it. Without a lock, file-based encryption keys are not protected.")
        if (i.adbEnabled == true) f += Finding("dev.adb", Severity.MEDIUM, "USB debugging enabled", "A connected computer can install apps and read data after one confirmation.")
        else if (i.developerOptions == true) f += Finding("dev.options", Severity.LOW, "Developer options enabled", "Developer options expose settings that weaken security.")
        if (i.unknownSourcesApps > 0) f += Finding("dev.unknown_sources", Severity.LOW, "Apps allowed to install other apps",
            "${i.unknownSourcesApps} app(s) are allowed to install APKs from outside a store.")

        val localRoot = i.suBinaryFound || i.buildTags?.contains("test-keys") == true
        val integrity = when {
            i.integrityLabels != null && "MEETS_DEVICE_INTEGRITY" !in i.integrityLabels -> {
                f += Finding("integrity.fail", Severity.HIGH, "Device integrity check failed",
                    "Google Play Integrity reports the device does not meet device integrity (rooted, unlocked bootloader, or modified system).")
                "compromised"
            }
            localRoot -> {
                f += Finding("integrity.local_root", Severity.MEDIUM, "Root indicators found",
                    "Signs of root access (su binary or test-keys build). Rooted devices bypass Android's app sandbox.")
                "warning"
            }
            i.integrityLabels != null -> "ok"
            else -> "unknown"
        }
        return Assessment(integrity, f.maxOfOrNull { it.severity } ?: Severity.INFO, age, f)
    }
}
