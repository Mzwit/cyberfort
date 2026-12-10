package io.cyberfort.android.applock

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import io.cyberfort.android.scam.Alerts
import io.cyberfort.android.ui.MainActivity

/**
 * App lock: while the screen is on, checks every half second which app is in front (UsageStatsManager,
 * needs "Usage access") and covers a locked app with [LockActivity] until the PIN is entered (starting
 * it over another app needs "Display over other apps"). Runs as a foreground service so Android keeps
 * it alive; it stops itself when App lock is turned off.
 */
class AppLockService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var store: AppLockStore
    private var front: String? = null
    private var lastQuery = 0L

    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) { AppLockStore.unlocked = null; front = null }
    }

    private val tick = object : Runnable {
        override fun run() {
            check()
            handler.postDelayed(this, 500)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        store = AppLockStore(this)
        Alerts.ensureChannels(this)
        val open = PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, Alerts.CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("App lock is on")
            .setContentText("Locked apps ask for your CYBERFORT PIN")
            .setContentIntent(open)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(7, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(7, n)
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(screenOff, filter, Context.RECEIVER_NOT_EXPORTED) else registerReceiver(screenOff, filter)
        handler.post(tick)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!store.enabled) stopSelf()
        return START_STICKY
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        unregisterReceiver(screenOff)
        super.onDestroy()
    }

    private fun check() {
        if (!store.enabled) { stopSelf(); return }
        if (!getSystemService(PowerManager::class.java).isInteractive) return
        val now = System.currentTimeMillis()
        val usm = getSystemService(UsageStatsManager::class.java)
        val events = usm.queryEvents(maxOf(lastQuery, now - 10_000) - 1_000, now)
        lastQuery = now
        val e = UsageEvents.Event()
        var latest: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(e)
            if (e.eventType == UsageEvents.Event.ACTIVITY_RESUMED) latest = e.packageName
        }
        if (latest != null && latest != front) {
            front = latest
            if (latest != packageName && latest != AppLockStore.unlocked) AppLockStore.unlocked = null
        }
        val pkg = front ?: return
        if (pkg in store.lockedApps && pkg != AppLockStore.unlocked && !LockActivity.showing && Settings.canDrawOverlays(this)) {
            startActivity(Intent(this, LockActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
                .putExtra(LockActivity.EXTRA_PACKAGE, pkg))
        }
    }

    companion object {
        fun sync(ctx: Context) {
            val i = Intent(ctx, AppLockService::class.java)
            if (AppLockStore(ctx).enabled) ctx.startForegroundService(i) else ctx.stopService(i)
        }

        fun hasUsageAccess(ctx: Context): Boolean {
            val ops = ctx.getSystemService(android.app.AppOpsManager::class.java)
            return ops.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_GET_USAGE_STATS, android.os.Process.myUid(), ctx.packageName) ==
                android.app.AppOpsManager.MODE_ALLOWED
        }
    }
}
