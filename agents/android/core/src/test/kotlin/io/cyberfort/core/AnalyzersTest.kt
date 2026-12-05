package io.cyberfort.core

import io.cyberfort.core.apk.AppProfile
import io.cyberfort.core.apk.AppProfile.Component
import io.cyberfort.core.apk.AppProfile.Kind
import io.cyberfort.core.device.BulletinMatcher
import io.cyberfort.core.device.DevicePosture
import io.cyberfort.core.permissions.AppRiskAnalyzer
import io.cyberfort.core.permissions.AppRiskAnalyzer.Companion as R
import io.cyberfort.core.signatures.SignatureSet
import io.cyberfort.core.signed.SignedPackage
import io.cyberfort.core.url.UrlAnalyzer
import io.cyberfort.core.wifi.WifiAssessor
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AppRiskAnalyzerTest {
    private val banker = AppProfile(
        packageName = "com.flashlight.free", targetSdk = 30, installer = "com.android.chrome",
        permissions = setOf(R.INTERNET, R.SYSTEM_ALERT_WINDOW, R.READ_SMS, R.RECEIVE_SMS, R.REQUEST_INSTALL_PACKAGES),
        components = listOf(Component(Kind.SERVICE, ".A", false, R.BIND_ACCESSIBILITY)),
    )

    @Test
    fun `benign app has no findings and a clean verdict`() {
        val a = AppRiskAnalyzer().assess(AppProfile("com.example.notes", targetSdk = 35, permissions = setOf(R.INTERNET), installer = "com.android.vending"))
        assertEquals(AppRiskAnalyzer.Verdict.CLEAN, a.verdict)
        assertEquals(Severity.INFO, a.riskLevel)
        assertTrue(a.findings.isEmpty())
    }

    @Test
    fun `banking trojan capability pattern is suspicious, never malicious`() {
        val a = AppRiskAnalyzer().assess(banker)
        assertEquals(AppRiskAnalyzer.Verdict.SUSPICIOUS, a.verdict)
        assertEquals("heuristic", a.detectionMethod)
        assertTrue(a.confidence!! < 0.95)
        assertTrue(a.findings.any { it.id == "combo.banking_trojan" })
        assertTrue(a.findings.any { it.id == "source.untrusted_installer" })
    }

    @Test
    fun `accessibility app without abuse capabilities is not suspicious`() {
        val a = AppRiskAnalyzer().assess(banker.copy(permissions = setOf(R.INTERNET), installer = "com.android.vending"))
        assertEquals(AppRiskAnalyzer.Verdict.CLEAN, a.verdict)
        assertEquals(Severity.MEDIUM, a.riskLevel)
    }

    @Test
    fun `system apps are capped at low risk and never flagged`() {
        val a = AppRiskAnalyzer().assess(banker.copy(isSystemApp = true))
        assertEquals(AppRiskAnalyzer.Verdict.CLEAN, a.verdict)
        assertEquals(Severity.LOW, a.riskLevel)
    }

    @Test
    fun `exact hash and signer certificate matches are malicious`() {
        val s = TestSupport.Signer()
        val trust = SignedPackage.TrustStore().addKeyHex(s.keyId, s.publicHex)
        val hash = "b".repeat(64)
        val set = SignatureSet.fromVerified(SignedPackage.verify(
            s.sign("signatures", 1, """{"entries":[{"sha256":"$hash","name":"Android.Banker.Test","severity":"critical"}]}"""), trust, "signatures", 0))
        val byHash = AppRiskAnalyzer(set).assess(banker.copy(apkSha256 = hash))
        assertEquals(AppRiskAnalyzer.Verdict.MALICIOUS, byHash.verdict)
        assertEquals("signature", byHash.detectionMethod); assertEquals(1.0, byHash.confidence)
        assertEquals(Severity.CRITICAL, byHash.riskLevel)
        val byCert = AppRiskAnalyzer(badSignerCerts = mapOf("c".repeat(64) to "Android.Spy.Test")).assess(banker.copy(signerCertSha256 = listOf("c".repeat(64))))
        assertEquals(AppRiskAnalyzer.Verdict.MALICIOUS, byCert.verdict); assertEquals("reputation", byCert.detectionMethod)
    }

    @Test
    fun `stalkerware capability set and legacy target sdk`() {
        val a = AppRiskAnalyzer().assess(AppProfile("com.x", targetSdk = 22, installer = null,
            permissions = setOf(R.INTERNET, R.RECORD_AUDIO, R.CAMERA, R.FINE_LOCATION, R.READ_CALL_LOG, R.RECEIVE_BOOT_COMPLETED)))
        assertEquals(AppRiskAnalyzer.Verdict.SUSPICIOUS, a.verdict)
        assertTrue(a.findings.any { it.id == "combo.surveillance" })
        assertTrue(a.findings.any { it.id == "manifest.legacy_target" })
        assertTrue(a.findings.any { it.id == "source.unknown_installer" })
    }
}

class UrlAnalyzerTest {
    private val u = UrlAnalyzer(blocklist = setOf("evil.example"))

    @Test
    fun `legitimate brand domains have no indicators`() {
        for (url in listOf("https://www.paypal.com/signin", "https://accounts.google.com/", "https://login.microsoftonline.com/x", "https://www.amazon.co.uk/gp/cart")) {
            val r = u.analyze(url)
            assertEquals(UrlAnalyzer.Verdict.NO_INDICATORS, r.verdict, "$url -> ${r.findings}")
        }
    }

    @Test
    fun `blocklist matches host and subdomains`() {
        assertEquals(UrlAnalyzer.Verdict.MALICIOUS, u.analyze("http://cdn.evil.example/a").verdict)
        assertEquals(UrlAnalyzer.Verdict.NO_INDICATORS, u.analyze("https://notevil.example/").verdict)
    }

    @Test
    fun `phishing patterns are suspicious with explanations`() {
        val lookalike = u.analyze("https://paypa1.com/login")
        assertEquals(UrlAnalyzer.Verdict.SUSPICIOUS, lookalike.verdict); assertTrue(lookalike.findings.any { it.id == "url.lookalike" })
        val hidden = u.analyze("http://www.paypal.com@198.51.100.7/verify")
        assertEquals(UrlAnalyzer.Verdict.SUSPICIOUS, hidden.verdict)
        assertEquals("198.51.100.7", hidden.host)
        val brand = u.analyze("http://paypal.secure-account.example-login.top/signin")
        assertEquals(UrlAnalyzer.Verdict.SUSPICIOUS, brand.verdict, brand.findings.toString())
        val homograph = u.analyze("https://аpple.com/") // Cyrillic 'а'
        assertTrue(homograph.findings.any { it.id == "url.homograph" }, homograph.findings.toString())
        assertEquals(UrlAnalyzer.Verdict.SUSPICIOUS, homograph.verdict)
    }

    @Test
    fun `invalid and non-web input`() {
        assertEquals(UrlAnalyzer.Verdict.INVALID, u.analyze("javascript:alert(1)").verdict)
        assertEquals(UrlAnalyzer.Verdict.INVALID, u.analyze("  ").verdict)
        assertEquals("example.co.za", UrlAnalyzer.registrableDomain("www.shop.example.co.za"))
        assertEquals(1, UrlAnalyzer.levenshtein("paypal", "paypa1"))
    }
}

class WifiAndDeviceTest {
    @Test
    fun `wifi security parsing and evil twin`() {
        assertEquals(WifiAssessor.Security.WPA3_SAE, WifiAssessor.parseSecurity("[RSN-SAE-CCMP][ESS]"))
        assertEquals(WifiAssessor.Security.WPA2_PSK, WifiAssessor.parseSecurity("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"))
        assertEquals(WifiAssessor.Security.OPEN, WifiAssessor.parseSecurity("[ESS]"))
        assertEquals(WifiAssessor.Security.ENTERPRISE, WifiAssessor.parseSecurity("[RSN-EAP-CCMP][ESS]"))
        val home = WifiAssessor.assess(WifiAssessor.Observation("Home", "[RSN-PSK-CCMP][ESS]"))
        assertEquals(Severity.INFO, home.risk)
        val open = WifiAssessor.assess(WifiAssessor.Observation("Cafe", "[ESS]", privateDnsActive = false))
        assertEquals(Severity.HIGH, open.risk)
        assertTrue(open.findings.any { it.id == "wifi.dns" })
        assertEquals(Severity.LOW, WifiAssessor.assess(WifiAssessor.Observation("Cafe", "[ESS]", vpnActive = true)).risk)
        val twin = WifiAssessor.assess(WifiAssessor.Observation("Office", "[RSN-PSK-CCMP][ESS]", sameSsidCapabilities = listOf("[ESS]")))
        assertTrue(twin.findings.any { it.id == "wifi.evil_twin" })
    }

    @Test
    fun `device posture distinguishes local indicators from integrity verdicts`() {
        val today = LocalDate.of(2026, 12, 5)
        val good = DevicePosture.assess(DevicePosture.Inputs(36, "2026-11-01", today, true, false, false, integrityLabels = setOf("MEETS_DEVICE_INTEGRITY")))
        assertEquals("ok", good.integrity); assertEquals(Severity.INFO, good.risk)
        val unknown = DevicePosture.assess(DevicePosture.Inputs(36, "2026-11-01", today, true, false, false))
        assertEquals("unknown", unknown.integrity)
        val rooted = DevicePosture.assess(DevicePosture.Inputs(33, "2026-01-05", today, false, true, true, suBinaryFound = true, minSupportedSdk = 34))
        assertEquals("warning", rooted.integrity) // local indicators never claim "compromised"
        assertEquals(Severity.HIGH, rooted.risk)
        assertTrue(listOf("patch.stale", "lock.none", "dev.adb", "os.unsupported", "integrity.local_root").all { id -> rooted.findings.any { it.id == id } })
        val failed = DevicePosture.assess(DevicePosture.Inputs(36, "2026-11-01", today, true, false, false, integrityLabels = setOf("MEETS_BASIC_INTEGRITY")))
        assertEquals("compromised", failed.integrity)
        assertEquals("patch.unknown", DevicePosture.assess(DevicePosture.Inputs(36, "garbage", today, true, null, null)).findings.single().id)
    }

    @Test
    fun `parses backend cve_rules content`() {
        val e = BulletinMatcher.parseRules(
            "{\"format\":1,\"entries\":[{\"cve\":\"CVE-2026-28597\",\"severity\":\"high\",\"patch_level\":\"2026-11-01\"," +
                "\"affected_versions\":[\"14\",\"15\",\"16\"],\"vendor\":null,\"component\":\"platform/frameworks/base\"}," +
                "{\"cve\":\"CVE-2026-57554\",\"severity\":\"high\",\"patch_level\":\"2026-11-05\",\"affected_versions\":[]," +
                "\"vendor\":\"qualcomm\",\"component\":\"linux_kernel:Qualcomm\"}]}")
        assertEquals(2, e.size)
        val m = BulletinMatcher.match(e, "16", LocalDate.of(2026, 10, 1), socVendor = "qualcomm")
        assertEquals(listOf(BulletinMatcher.Status.AFFECTED, BulletinMatcher.Status.AFFECTED), m.map { it.status })
    }

    @Test
    fun `bulletin matching respects version, patch level and vendor`() {
        val e = listOf(
            BulletinMatcher.Entry("CVE-2026-0001", "high", LocalDate.of(2026, 11, 1), setOf("15", "16"), null, "Framework"),
            BulletinMatcher.Entry("CVE-2026-0002", "critical", LocalDate.of(2026, 11, 5), emptySet(), "qualcomm", "WLAN"),
            BulletinMatcher.Entry("CVE-2026-0003", "high", LocalDate.of(2026, 9, 1), setOf("16"), null, "System"),
            BulletinMatcher.Entry("CVE-2026-0004", "high", LocalDate.of(2026, 11, 1), setOf("13"), null, "System"),
        )
        val m = BulletinMatcher.match(e, "16", LocalDate.of(2026, 10, 1), socVendor = null)
        assertEquals(listOf("CVE-2026-0001", "CVE-2026-0002"), m.map { it.entry.cve })
        assertEquals(BulletinMatcher.Status.POSSIBLY_AFFECTED, m[1].status)
        assertEquals(listOf("CVE-2026-0001"), BulletinMatcher.match(e, "16", LocalDate.of(2026, 10, 1), "mediatek").map { it.entry.cve })
        assertEquals(BulletinMatcher.Status.AFFECTED, BulletinMatcher.match(e, "15.0.1", LocalDate.of(2026, 10, 1), "Qualcomm")[1].status)
        assertTrue(BulletinMatcher.match(e, "16", LocalDate.of(2026, 11, 5), null).isEmpty())
        assertNull(BulletinMatcher.match(e, "14", LocalDate.of(2026, 1, 1), "arm").firstOrNull { it.entry.cve == "CVE-2026-0001" })
    }
}
