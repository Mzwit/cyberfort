package io.cyberfort.android.scam

import android.app.Notification
import android.content.Context
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import io.cyberfort.android.data.ContentStore
import io.cyberfort.core.scam.ScamDetector
import io.cyberfort.core.url.UrlAnalyzer

/**
 * Scam alerts: reads the text of new notifications from the default SMS app and common messengers
 * (only after the user turns on notification access for CYBERFORT), checks it on the phone with
 * [ScamDetector], and warns when a message looks like a scam. Nothing is uploaded or stored.
 */
class ScamNotificationListener : NotificationListenerService() {
    private var detector: ScamDetector? = null
    private val seen = ArrayDeque<Int>()

    override fun onListenerConnected() {
        detector = ScamDetector(UrlAnalyzer(blocklist = ContentStore(this).reputation().domains.toHashSet()))
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (!enabled(this) || sbn.packageName == packageName || !isMessaging(sbn)) return
        val extras = sbn.notification.extras
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))?.toString()
        if (text.isNullOrBlank() || text.length > 5000) return
        val key = (sbn.packageName + text).hashCode()
        if (key in seen) return
        seen.addLast(key)
        if (seen.size > 100) seen.removeFirst()
        val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        val r = (detector ?: ScamDetector().also { detector = it }).analyze(text, sender)
        if (r.verdict == ScamDetector.Verdict.NO_INDICATORS) return
        val label = try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(sbn.packageName, 0)).toString()
        } catch (_: Exception) { sbn.packageName }
        Alerts.scam(this, label, sender, r)
    }

    private fun isMessaging(sbn: StatusBarNotification): Boolean =
        sbn.packageName in MESSENGERS || sbn.packageName == Telephony.Sms.getDefaultSmsPackage(this) ||
            sbn.notification.category == Notification.CATEGORY_MESSAGE

    companion object {
        private val MESSENGERS = setOf(
            "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.whatsapp", "com.whatsapp.w4b",
            "org.telegram.messenger", "org.thoughtcrime.securesms", "com.facebook.orca", "com.viber.voip", "com.instagram.android",
            "com.google.android.gm", "com.microsoft.office.outlook",
        )
        private const val PREFS = "scam"

        fun enabled(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("enabled", true)
        fun setEnabled(ctx: Context, on: Boolean) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("enabled", on).apply()

        /** Whether the user has granted notification access to CYBERFORT. */
        fun hasAccess(ctx: Context): Boolean {
            val nm = ctx.getSystemService(android.app.NotificationManager::class.java)
            return nm.isNotificationListenerAccessGranted(android.content.ComponentName(ctx, ScamNotificationListener::class.java))
        }
    }
}
