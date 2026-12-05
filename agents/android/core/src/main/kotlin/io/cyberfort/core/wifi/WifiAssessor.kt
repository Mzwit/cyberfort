package io.cyberfort.core.wifi

import io.cyberfort.core.Finding
import io.cyberfort.core.Severity

/**
 * Assesses the security of the current Wi-Fi network from data Android exposes
 * (ScanResult.capabilities, captive-portal state, private DNS, VPN).
 *
 * CYBERFORT does not actively probe or attack the network; ARP-spoofing and rogue-AP detection
 * beyond "same SSID advertised with weaker security" are not possible without root on Android.
 */
object WifiAssessor {
    enum class Security { OPEN, OWE, WEP, WPA, WPA2_PSK, WPA3_SAE, ENTERPRISE, UNKNOWN }

    data class Observation(
        val ssid: String?,
        /** ScanResult.capabilities of the connected BSSID, e.g. "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]". */
        val capabilities: String?,
        /** Capabilities of other BSSIDs advertising the same SSID. */
        val sameSsidCapabilities: List<String> = emptyList(),
        val captivePortal: Boolean = false,
        val privateDnsActive: Boolean? = null,
        val vpnActive: Boolean = false,
        val hiddenSsid: Boolean = false,
    )

    data class Assessment(val security: Security, val risk: Severity, val findings: List<Finding>)

    fun parseSecurity(capabilities: String?): Security {
        if (capabilities == null) return Security.UNKNOWN
        val c = capabilities.uppercase()
        return when {
            "EAP" in c -> Security.ENTERPRISE
            "SAE" in c -> Security.WPA3_SAE
            "OWE" in c -> Security.OWE
            "RSN" in c || "WPA2" in c -> Security.WPA2_PSK
            "WPA" in c -> Security.WPA
            "WEP" in c -> Security.WEP
            else -> Security.OPEN
        }
    }

    fun assess(o: Observation): Assessment {
        val sec = parseSecurity(o.capabilities)
        val f = ArrayList<Finding>()
        val protectedTraffic = o.vpnActive
        when (sec) {
            Security.OPEN -> f += Finding("wifi.open", if (protectedTraffic) Severity.LOW else Severity.HIGH, "Open network",
                "Traffic on this network is not encrypted; anyone nearby can observe unencrypted connections." +
                    if (protectedTraffic) " A VPN is active, which reduces this risk." else "")
            Security.WEP -> f += Finding("wifi.wep", Severity.HIGH, "WEP encryption", "WEP can be cracked in minutes and offers no real protection.")
            Security.WPA -> f += Finding("wifi.wpa1", Severity.MEDIUM, "Legacy WPA/TKIP", "WPA (TKIP) is deprecated and weaker than WPA2/WPA3.")
            Security.WPA2_PSK -> if (o.capabilities?.uppercase()?.contains("TKIP") == true)
                f += Finding("wifi.tkip", Severity.LOW, "TKIP cipher allowed", "The router still allows the deprecated TKIP cipher.")
            Security.OWE -> f += Finding("wifi.owe", Severity.INFO, "Enhanced Open", "Open network with per-device encryption (OWE). The network operator is not authenticated.")
            Security.WPA3_SAE, Security.ENTERPRISE -> Unit
            Security.UNKNOWN -> f += Finding("wifi.unknown", Severity.INFO, "Security unknown", "Android did not report this network's security type (location permission may be off).")
        }
        if (o.capabilities?.uppercase()?.contains("WPS") == true) f += Finding("wifi.wps", Severity.LOW, "WPS enabled",
            "WPS PIN mode is vulnerable to brute-force attacks on many routers.")
        val weaker = o.sameSsidCapabilities.map { parseSecurity(it) }.filter { rank(it) < rank(sec) }
        if (weaker.isNotEmpty() && sec != Security.UNKNOWN) f += Finding("wifi.evil_twin", Severity.HIGH, "Possible evil twin",
            "Another access point is broadcasting '${o.ssid}' with weaker security (${weaker.first()}). This can be a rogue hotspot.")
        if (o.captivePortal) f += Finding("wifi.captive", Severity.LOW, "Captive portal",
            "This network requires signing in through a web page. Do not enter passwords you use elsewhere.")
        if (o.privateDnsActive == false && !o.vpnActive && sec in setOf(Security.OPEN, Security.WEP, Security.OWE))
            f += Finding("wifi.dns", Severity.LOW, "Unencrypted DNS", "Private DNS is off, so the network can see and alter the sites you look up.")
        if (o.hiddenSsid) f += Finding("wifi.hidden", Severity.INFO, "Hidden network", "Hidden SSIDs make devices broadcast the network name while searching for it.")
        return Assessment(sec, f.maxOfOrNull { it.severity } ?: Severity.INFO, f)
    }

    private fun rank(s: Security) = when (s) {
        Security.OPEN -> 0; Security.WEP -> 1; Security.OWE -> 2; Security.WPA -> 3
        Security.WPA2_PSK -> 4; Security.WPA3_SAE -> 5; Security.ENTERPRISE -> 6; Security.UNKNOWN -> -1
    }
}
