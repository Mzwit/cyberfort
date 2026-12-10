package io.cyberfort.android.applock

import android.content.Context
import android.util.Base64
import io.cyberfort.core.applock.AppLockPin

/** App lock settings: the PIN (salted hash only), the locked apps and the attempt counter. */
class AppLockStore(ctx: Context) {
    private val prefs = ctx.getSharedPreferences("applock", Context.MODE_PRIVATE)

    var enabled: Boolean
        get() = prefs.getBoolean("enabled", false) && pin() != null
        set(v) = prefs.edit().putBoolean("enabled", v).apply()

    var lockedApps: Set<String>
        get() = prefs.getStringSet("apps", emptySet()).orEmpty().toSet()
        set(v) = prefs.edit().putStringSet("apps", v).apply()

    fun pin(): AppLockPin.Stored? {
        val salt = prefs.getString("salt", null) ?: return null
        val hash = prefs.getString("hash", null) ?: return null
        return AppLockPin.Stored(Base64.decode(salt, Base64.NO_WRAP), Base64.decode(hash, Base64.NO_WRAP), prefs.getInt("iter", 120_000))
    }

    fun setPin(s: AppLockPin.Stored) = prefs.edit()
        .putString("salt", Base64.encodeToString(s.salt, Base64.NO_WRAP))
        .putString("hash", Base64.encodeToString(s.hash, Base64.NO_WRAP))
        .putInt("iter", s.iterations).putInt("fail", 0).putLong("until", 0).putInt("lockouts", 0).apply()

    var attempts: AppLockPin.AttemptState
        get() = AppLockPin.AttemptState(prefs.getInt("fail", 0), prefs.getLong("until", 0), prefs.getInt("lockouts", 0))
        set(s) = prefs.edit().putInt("fail", s.failures).putLong("until", s.lockedUntilMs).putInt("lockouts", s.lockouts).apply()

    companion object {
        /** The app unlocked in this session; cleared when another app comes to the front or the screen turns off. */
        @Volatile var unlocked: String? = null
    }
}
