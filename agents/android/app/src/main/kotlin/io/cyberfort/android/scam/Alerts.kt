package io.cyberfort.android.scam

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import io.cyberfort.android.ui.MainActivity
import io.cyberfort.core.scam.ScamDetector

/** User-facing alerts (scam messages, app lock status). Uses the platform notification API (minSdk 29). */
object Alerts {
    const val CHANNEL_ALERTS = "alerts"
    const val CHANNEL_SERVICE = "service"

    fun ensureChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL_ALERTS, "Security alerts", NotificationManager.IMPORTANCE_HIGH)
            .apply { description = "Scam messages and other threats CYBERFORT finds" })
        nm.createNotificationChannel(NotificationChannel(CHANNEL_SERVICE, "Protection running", NotificationManager.IMPORTANCE_MIN)
            .apply { description = "Shown while App lock is watching for locked apps" })
    }

    fun scam(ctx: Context, app: String, sender: String?, r: ScamDetector.Result) {
        ensureChannels(ctx)
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val title = if (r.verdict == ScamDetector.Verdict.SCAM) "Likely scam message" else "Suspicious message"
        val why = r.findings.take(3).joinToString(". ") { it.title }
        val n = Notification.Builder(ctx, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("$title in $app")
            .setContentText(listOfNotNull(sender?.let { "From $it" }, why).joinToString(": "))
            .setStyle(Notification.BigTextStyle().bigText(
                listOfNotNull(sender?.let { "From $it." }, "$why.", "Don't tap its links, reply, or share codes. Contact the company through its official app or number.")
                    .joinToString(" ")))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_RECOMMENDATION)
            .build()
        ctx.getSystemService(NotificationManager::class.java).notify(("scam" + sender + why).hashCode(), n)
    }
}
