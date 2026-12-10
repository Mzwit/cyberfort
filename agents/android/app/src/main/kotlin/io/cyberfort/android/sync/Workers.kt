package io.cyberfort.android.sync

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import io.cyberfort.android.BuildConfig
import io.cyberfort.android.data.AppDatabase
import io.cyberfort.android.data.SecureStore
import io.cyberfort.android.net.DnsFilterVpnService
import io.cyberfort.android.posture.Collectors
import io.cyberfort.android.scan.AppScanner
import io.cyberfort.android.data.KeystoreDeviceKey
import io.cyberfort.core.backend.BackendClient
import io.cyberfort.core.backend.BackendException
import io.cyberfort.core.backend.HeartbeatRequest
import io.cyberfort.core.backend.ProtectionState
import java.util.concurrent.TimeUnit
import kotlin.math.min

object Backend {
    fun client(context: Context): BackendClient? {
        val store = SecureStore(context)
        val url = store.backendUrl() ?: BuildConfig.DEFAULT_BACKEND.ifEmpty { return null }
        // Devices enrolled before key binding have no key yet; they keep working until bindKey() runs.
        return BackendClient(url, { store.credentials() }, signer = KeystoreDeviceKey.existing())
    }
}

/** Heartbeat + outbox upload with exponential backoff. Permanent 4xx failures are dropped and logged. */
class SyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        var client = Backend.client(applicationContext) ?: return Result.success() // not enrolled: nothing to do
        val store = SecureStore(applicationContext)
        if (store.credentials() == null) return Result.success()
        if (!store.keyBound()) {
            // Enrolled before key binding existed: register a Keystore key once, then sign token requests.
            try {
                client.bindKey(KeystoreDeviceKey.getOrCreate(applicationContext))
                store.setKeyBound()
                client = Backend.client(applicationContext) ?: return Result.success()
            } catch (e: BackendException) {
                if (e.status == 409) store.setKeyBound() else if (!e.permanent) return Result.retry()
            } catch (_: java.io.IOException) {
                return Result.retry()
            }
        }
        val posture = Collectors.devicePosture(applicationContext)
        try {
            client.heartbeat(HeartbeatRequest(
                agentVersion = BuildConfig.VERSION_NAME, osVersion = Build.VERSION.RELEASE, osBuild = Build.ID,
                protection = ProtectionState(
                    realtimeProtection = false, // Android gives apps no real-time file-access hooks
                    networkProtection = DnsFilterVpnService.running, webProtection = DnsFilterVpnService.running,
                    engineVersion = "android-core-0.4.0", deviceIntegrity = posture.integrity,
                    securityPatch = Build.VERSION.SECURITY_PATCH.takeIf { Regex("\\d{4}-\\d{2}-\\d{2}").matches(it) },
                    socManufacturer = if (Build.VERSION.SDK_INT >= 31) Build.SOC_MANUFACTURER.take(60) else null,
                    manufacturer = Build.MANUFACTURER.take(80), model = Build.MODEL.take(80),
                )))
        } catch (e: BackendException) {
            if (!e.permanent) return Result.retry()
        } catch (_: java.io.IOException) {
            return Result.retry()
        }
        val outbox = AppDatabase.get(applicationContext).outbox()
        for (item in outbox.due(System.currentTimeMillis())) {
            try {
                client.sendQueued(item.kind, item.json)
                outbox.delete(item.id)
            } catch (e: BackendException) {
                if (e.permanent) outbox.delete(item.id) else outbox.deferred(item.id, backoff(item.attempts), e.message)
            } catch (e: java.io.IOException) {
                outbox.deferred(item.id, backoff(item.attempts), e.message)
            }
        }
        return Result.success()
    }

    private fun backoff(attempts: Int) = System.currentTimeMillis() + min(6 * 3600_000L, 30_000L shl min(attempts, 16))
}

/** Periodic installed-app assessment (catches apps installed while the app was not running). */
class AppScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        AppScanner(applicationContext).scanInstalled("scheduled")
        return Result.success()
    }
}

object Schedules {
    fun ensure(context: Context) {
        val wm = WorkManager.getInstance(context)
        val net = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        wm.enqueueUniquePeriodicWork("sync", ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<SyncWorker>(15, TimeUnit.MINUTES).setConstraints(net).build())
        wm.enqueueUniquePeriodicWork("app-scan", ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<AppScanWorker>(12, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build()).build())
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            Schedules.ensure(context)
            io.cyberfort.android.applock.AppLockService.sync(context)
        }
    }
}
