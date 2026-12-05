package io.cyberfort.core.permissions

import io.cyberfort.core.Finding
import io.cyberfort.core.Severity
import io.cyberfort.core.apk.AppProfile
import io.cyberfort.core.signatures.SignatureSet

/**
 * Explainable capability and risk assessment for an app.
 *
 * Only an exact signature (hash or signer-certificate) match produces a `malicious` verdict.
 * Permission and manifest analysis produces *risk findings* and, at most, a `suspicious` verdict
 * when a combination strongly associated with banking trojans or stalkerware is present. Legitimate
 * apps (password managers, accessibility tools, SMS apps) can trigger these rules, so the UI must
 * show the explanation and let the user decide.
 */
class AppRiskAnalyzer(
    private val signatures: SignatureSet = SignatureSet.empty(),
    /** Signer certificate digests known to be malicious, from a signed reputation package. */
    private val badSignerCerts: Map<String, String> = emptyMap(),
    private val trustedInstallers: Set<String> = DEFAULT_TRUSTED_INSTALLERS,
) {
    enum class Verdict(val wire: String) { CLEAN("clean"), SUSPICIOUS("suspicious"), MALICIOUS("malicious") }

    data class Assessment(
        val packageName: String,
        val verdict: Verdict,
        val riskLevel: Severity,
        val findings: List<Finding>,
        /** Detection method for the backend when verdict != CLEAN. */
        val detectionMethod: String?,
        val threatName: String?,
        val confidence: Double?,
    )

    fun assess(app: AppProfile): Assessment {
        val f = ArrayList<Finding>()
        val p = app.permissions

        // ---- exact matches (the only path to MALICIOUS) ----
        app.apkSha256?.let { h -> signatures.lookup(h) }?.let { e ->
            return Assessment(app.packageName, Verdict.MALICIOUS, Severity.valueOf(e.severity.uppercase()),
                listOf(Finding("signature.match", Severity.valueOf(e.severity.uppercase()), "Known malicious file",
                    "The APK's SHA-256 exactly matches signature '${e.name}'.")),
                "signature", e.name, 1.0)
        }
        app.signerCertSha256.firstNotNullOfOrNull { c -> badSignerCerts[c]?.let { c to it } }?.let { (cert, name) ->
            return Assessment(app.packageName, Verdict.MALICIOUS, Severity.HIGH,
                listOf(Finding("reputation.signer", Severity.HIGH, "Signed with a known malicious certificate",
                    "Signer certificate ${cert.take(16)}… is listed as '$name' in the signed reputation feed.")),
                "reputation", name, 0.99)
        }

        // ---- capabilities ----
        val accessibility = app.hasBoundService(BIND_ACCESSIBILITY)
        val overlay = SYSTEM_ALERT_WINDOW in p
        val readsSms = READ_SMS in p || RECEIVE_SMS in p
        val notifListener = app.hasBoundService(BIND_NOTIFICATION_LISTENER)
        val installs = REQUEST_INSTALL_PACKAGES in p
        val deviceAdmin = app.hasBoundService(BIND_DEVICE_ADMIN)
        val network = INTERNET in p

        if (accessibility) f += Finding("cap.accessibility", Severity.MEDIUM, "Accessibility service",
            "Can read screen content and perform taps on your behalf. Legitimate for assistive apps; also the main tool of banking trojans.")
        if (overlay) f += Finding("cap.overlay", Severity.LOW, "Draws over other apps",
            "Can display windows on top of other apps, which can be used to fake login screens.")
        if (readsSms) f += Finding("cap.sms", Severity.MEDIUM, "Reads or receives SMS",
            "Can read text messages, including one-time passcodes.")
        if (SEND_SMS in p) f += Finding("cap.send_sms", Severity.MEDIUM, "Sends SMS",
            "Can send text messages, which may cost money (premium SMS fraud).")
        if (notifListener) f += Finding("cap.notifications", Severity.MEDIUM, "Reads all notifications",
            "Can read notification content from every app, including passcodes sent by banks.")
        if (installs) f += Finding("cap.install", Severity.MEDIUM, "Can request to install other apps",
            "Can download and prompt to install further APKs (a dropper capability).")
        if (deviceAdmin) f += Finding("cap.device_admin", Severity.MEDIUM, "Device administrator",
            "Can request device-admin rights, which can lock the screen, wipe data, or resist uninstallation.")
        if (MANAGE_EXTERNAL_STORAGE in p) f += Finding("cap.all_files", Severity.MEDIUM, "All-files access",
            "Can read and modify every file in shared storage.")
        if (QUERY_ALL_PACKAGES in p) f += Finding("cap.query_packages", Severity.LOW, "Lists all installed apps",
            "Can see which apps are installed (used to pick banking targets, but also by launchers and security tools).")
        if (callControl(p)) f += Finding("cap.calls", Severity.MEDIUM, "Controls phone calls",
            "Can place, answer or redirect phone calls.")

        val surveillance = listOf(RECORD_AUDIO, CAMERA, FINE_LOCATION, READ_CONTACTS, READ_CALL_LOG).count { it in p }
        val persistent = RECEIVE_BOOT_COMPLETED in p || app.handlesAction(ACTION_BOOT_COMPLETED)

        // ---- combinations strongly associated with abuse ----
        var suspicious = false
        if (accessibility && (overlay || readsSms || notifListener || installs) && network && !app.isSystemApp) {
            suspicious = true
            f += Finding("combo.banking_trojan", Severity.HIGH, "Banking-trojan capability pattern",
                "Combines an accessibility service with overlay, SMS, notification or install capabilities and network access. " +
                    "This is the typical toolset of Android banking trojans. Check that you trust this app and its source.")
        }
        if (surveillance >= 4 && persistent && network && !app.isSystemApp) {
            suspicious = true
            f += Finding("combo.surveillance", Severity.HIGH, "Surveillance capability pattern",
                "Can record audio or video, track location and read contacts or call logs, and starts at boot. " +
                    "This matches stalkerware capabilities; legitimate family-safety apps also look like this.")
        }

        // ---- manifest hygiene ----
        app.targetSdk?.let { t ->
            if (t < 23) f += Finding("manifest.legacy_target", Severity.HIGH, "Targets an obsolete Android version (API $t)",
                "Apps targeting API < 23 receive dangerous permissions at install without runtime prompts.")
        }
        if (app.debuggable) f += Finding("manifest.debuggable", Severity.MEDIUM, "Debuggable build",
            "Release apps should not be debuggable; anyone with USB access can inspect its data.")
        if (app.usesCleartextTraffic == true) f += Finding("manifest.cleartext", Severity.LOW, "Allows unencrypted HTTP",
            "The app permits cleartext network traffic.")

        // ---- provenance ----
        if (!app.isSystemApp && app.installer != null && app.installer !in trustedInstallers) {
            f += Finding("source.untrusted_installer", Severity.LOW, "Installed from outside a recognised store",
                "Installed by '${app.installer}'. Sideloaded apps skip store review.")
        } else if (!app.isSystemApp && app.installer == null && app.apkSha256 == null) {
            f += Finding("source.unknown_installer", Severity.LOW, "Unknown install source",
                "Android did not record which app installed this one (typical for sideloaded APKs).")
        }

        var level = f.maxOfOrNull { it.severity } ?: Severity.INFO
        if (f.count { it.severity == Severity.MEDIUM } >= 3 && level < Severity.HIGH) level = Severity.HIGH
        if (app.isSystemApp && level > Severity.LOW) level = Severity.LOW // preinstalled: capabilities expected, not actionable

        return if (suspicious) {
            Assessment(app.packageName, Verdict.SUSPICIOUS, level, f, "heuristic",
                "Heuristic.Android.${if (f.any { it.id == "combo.banking_trojan" }) "BankerCapabilities" else "SurveillanceCapabilities"}",
                0.6)
        } else {
            Assessment(app.packageName, Verdict.CLEAN, level, f, null, null, null)
        }
    }

    private fun callControl(p: Set<String>) =
        PROCESS_OUTGOING_CALLS in p || ANSWER_PHONE_CALLS in p || (CALL_PHONE in p && READ_PHONE_STATE in p)

    companion object {
        val DEFAULT_TRUSTED_INSTALLERS = setOf(
            "com.android.vending", "com.google.android.packageinstaller.store", // Google Play
            "com.amazon.venezia", "com.sec.android.app.samsungapps", "com.huawei.appmarket",
            "com.xiaomi.market", "com.heytap.market", "com.oppo.market", "com.bbk.appstore", "org.fdroid.fdroid",
        )
        const val INTERNET = "android.permission.INTERNET"
        const val SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
        const val READ_SMS = "android.permission.READ_SMS"
        const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
        const val SEND_SMS = "android.permission.SEND_SMS"
        const val REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
        const val MANAGE_EXTERNAL_STORAGE = "android.permission.MANAGE_EXTERNAL_STORAGE"
        const val QUERY_ALL_PACKAGES = "android.permission.QUERY_ALL_PACKAGES"
        const val RECORD_AUDIO = "android.permission.RECORD_AUDIO"
        const val CAMERA = "android.permission.CAMERA"
        const val FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
        const val READ_CONTACTS = "android.permission.READ_CONTACTS"
        const val READ_CALL_LOG = "android.permission.READ_CALL_LOG"
        const val RECEIVE_BOOT_COMPLETED = "android.permission.RECEIVE_BOOT_COMPLETED"
        const val PROCESS_OUTGOING_CALLS = "android.permission.PROCESS_OUTGOING_CALLS"
        const val ANSWER_PHONE_CALLS = "android.permission.ANSWER_PHONE_CALLS"
        const val CALL_PHONE = "android.permission.CALL_PHONE"
        const val READ_PHONE_STATE = "android.permission.READ_PHONE_STATE"
        const val BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        const val BIND_NOTIFICATION_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        const val BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        const val ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"
    }
}
