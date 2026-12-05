package io.cyberfort.android.posture

import android.Manifest
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import io.cyberfort.core.device.DevicePosture
import io.cyberfort.core.wifi.WifiAssessor
import java.io.File
import java.time.LocalDate

object Collectors {
    /** Reads only values exposed to ordinary apps. Play Integrity is requested separately and decoded by the backend. */
    fun devicePosture(context: Context, integrityLabels: Set<String>? = null, minSupportedSdk: Int? = null): DevicePosture.Assessment {
        val kg = context.getSystemService(KeyguardManager::class.java)
        val cr = context.contentResolver
        val su = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su").any { File(it).exists() }
        return DevicePosture.assess(DevicePosture.Inputs(
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH,
            today = LocalDate.now(),
            screenLockSecure = kg?.isDeviceSecure,
            developerOptions = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1,
            adbEnabled = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1,
            buildTags = Build.TAGS,
            suBinaryFound = su,
            integrityLabels = integrityLabels,
            minSupportedSdk = minSupportedSdk,
            unknownSourcesApps = 0, // per-app "install unknown apps" state is not readable by other apps
        ))
    }

    /** Requires ACCESS_FINE_LOCATION (granted at runtime) for SSID and scan results; otherwise security is "unknown". */
    @Suppress("DEPRECATION")
    fun wifi(context: Context): WifiAssessor.Assessment? {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return null
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
        val wm = context.applicationContext.getSystemService(WifiManager::class.java)
        val hasLocation = context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val info: WifiInfo? = (caps.transportInfo as? WifiInfo) ?: wm.connectionInfo
        val ssid = info?.ssid?.trim('"')?.takeIf { hasLocation && it != WifiManager.UNKNOWN_SSID.trim('<', '>') }
        val scans = if (hasLocation) runCatching { wm.scanResults }.getOrDefault(emptyList()) else emptyList()
        val current = scans.firstOrNull { it.BSSID == info?.bssid }
        val others = scans.filter { ssid != null && it.SSID == ssid && it.BSSID != info?.bssid }.map { it.capabilities }
        val lp = cm.getLinkProperties(cm.activeNetwork)
        val vpn = cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        return WifiAssessor.assess(WifiAssessor.Observation(
            ssid = ssid,
            capabilities = current?.capabilities,
            sameSsidCapabilities = others,
            captivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
            privateDnsActive = lp?.isPrivateDnsActive,
            vpnActive = vpn,
            hiddenSsid = info?.hiddenSSID == true,
        ))
    }
}
