package io.cyberfort.android

import android.app.Application
import androidx.work.Configuration
import io.cyberfort.android.sync.Schedules

class CyberfortApp : Application(), Configuration.Provider {
    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder().setMinimumLoggingLevel(android.util.Log.INFO).build()

    override fun onCreate() {
        super.onCreate()
        Schedules.ensure(this)
    }
}
