package io.cyberfort.core

import io.cyberfort.core.AxmlWriter.A
import io.cyberfort.core.AxmlWriter.Companion.perm
import io.cyberfort.core.AxmlWriter.E
import io.cyberfort.core.apk.ApkFormatException
import io.cyberfort.core.apk.ApkInspector
import io.cyberfort.core.apk.AppProfile
import io.cyberfort.core.apk.BinaryXml
import io.cyberfort.core.signed.SignedPackage
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ApkInspectorTest {
    private fun sampleManifest(targetSdk: Int = 34) = AxmlWriter().write(
        E("manifest", listOf(A("versionCode", AxmlWriter.VERSION_CODE, 42), A("versionName", AxmlWriter.VERSION_NAME, "1.2.3"), A("package", 0, "com.example.sample")),
            listOf(
                E("uses-sdk", listOf(A("minSdkVersion", AxmlWriter.MIN_SDK, 26), A("targetSdkVersion", AxmlWriter.TARGET_SDK, targetSdk))),
                perm("android.permission.INTERNET"), perm("android.permission.READ_SMS"), perm("android.permission.SYSTEM_ALERT_WINDOW"),
                E("application", listOf(A("debuggable", AxmlWriter.DEBUGGABLE, true), A("usesCleartextTraffic", AxmlWriter.CLEARTEXT, true)), listOf(
                    E("service", listOf(A("name", AxmlWriter.NAME, ".Acc"), A("permission", AxmlWriter.PERMISSION, "android.permission.BIND_ACCESSIBILITY_SERVICE"), A("exported", AxmlWriter.EXPORTED, false)),
                        listOf(E("intent-filter", children = listOf(E("action", listOf(A("name", AxmlWriter.NAME, "android.accessibilityservice.AccessibilityService"))))))),
                    E("receiver", listOf(A("name", AxmlWriter.NAME, ".Boot")),
                        listOf(E("intent-filter", children = listOf(E("action", listOf(A("name", AxmlWriter.NAME, "android.intent.action.BOOT_COMPLETED"))))))),
                    E("activity", listOf(A("name", AxmlWriter.NAME, ".Main"))),
                )),
            )))

    @Test
    fun `parses a real aapt2-compiled manifest`() {
        // AndroidManifest.xml from the Apache-2.0 appium "io.appium.settings" debug APK (npm io.appium.settings 9.2.10).
        val els = BinaryXml.parse(TestSupport.resource("appium-settings-AndroidManifest.bin"))
        val p = ApkInspector.buildProfile(els, emptyList(), null, ArrayList())
        assertEquals("io.appium.settings", p.packageName)
        assertTrue(p.targetSdk!! >= 30, "targetSdk ${p.targetSdk}")
        assertTrue("android.permission.INTERNET" in p.permissions, "permissions: ${p.permissions}")
        assertTrue(p.components.any { it.kind == AppProfile.Kind.SERVICE })
        assertTrue(p.components.any { it.kind == AppProfile.Kind.RECEIVER })
        println("real manifest: ${p.packageName} ${p.versionName} target=${p.targetSdk} perms=${p.permissions.size} components=${p.components.size}")
    }

    @Test
    fun `extracts manifest facts, components and implicit export`() {
        val p = ApkInspector.buildProfile(BinaryXml.parse(sampleManifest(targetSdk = 30)), emptyList(), null, ArrayList())
        assertEquals("com.example.sample", p.packageName)
        assertEquals("1.2.3", p.versionName); assertEquals(42L, p.versionCode)
        assertEquals(26, p.minSdk); assertEquals(30, p.targetSdk)
        assertTrue(p.debuggable); assertEquals(true, p.usesCleartextTraffic)
        assertEquals(setOf("android.permission.INTERNET", "android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"), p.permissions)
        assertTrue(p.hasBoundService("android.permission.BIND_ACCESSIBILITY_SERVICE"))
        val boot = p.components.single { it.name == ".Boot" }
        assertTrue(boot.exported, "intent-filter without android:exported is exported before API 31")
        assertTrue(p.handlesAction("android.intent.action.BOOT_COMPLETED"))
        assertFalse(p.components.single { it.name == ".Acc" }.exported)
        val p31 = ApkInspector.buildProfile(BinaryXml.parse(sampleManifest(targetSdk = 31)), emptyList(), null, ArrayList())
        assertFalse(p31.components.single { it.name == ".Boot" }.exported)
    }

    @Test
    fun `inspects an APK file with v1 and v2 signer certificates`() {
        val cert = TestSupport.selfSignedCert()
        val apk = buildApk(sampleManifest(), v1Cert = cert, v2Cert = cert)
        val r = ApkInspector.inspect(apk)
        val digest = SignedPackage.sha256Hex(cert.encoded)
        assertEquals(listOf(digest), r.profile.signerCertSha256)
        assertEquals(setOf("v1", "v2"), r.signatureSchemes)
        assertTrue("not by this scan" in r.signatureNote)
        assertEquals(1, r.dexCount)
        assertEquals(SignedPackage.sha256Hex(apk.readBytes()), r.profile.apkSha256)
    }

    @Test
    fun `unsigned APK is reported, not failed`() {
        val r = ApkInspector.inspect(buildApk(sampleManifest()))
        assertTrue(r.profile.signerCertSha256.isEmpty())
        assertTrue(r.warnings.any { "unsigned" in it })
    }

    @Test
    fun `hostile inputs raise ApkFormatException only`() {
        assertFailsWith<ApkFormatException> { ApkInspector.inspect(Files.createTempFile("x", ".apk").toFile().apply { writeText("not a zip") }) }
        assertFailsWith<ApkFormatException> { BinaryXml.parse(ByteArray(4)) }
        // Decompression bomb: 64 MiB of zeros compresses to ~64 KiB.
        val bomb = Files.createTempFile("bomb", ".apk").toFile()
        ZipOutputStream(bomb.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml")); val zeros = ByteArray(1 shl 20); repeat(64) { z.write(zeros) }; z.closeEntry()
        }
        assertFailsWith<ApkFormatException> { ApkInspector.inspect(bomb) }

        // Mutation fuzzing: every corrupted manifest must parse or fail cleanly, never crash differently.
        val good = TestSupport.resource("appium-settings-AndroidManifest.bin")
        val rnd = Random(1234)
        repeat(3000) {
            val m = good.copyOf(if (rnd.nextInt(10) == 0) rnd.nextInt(good.size) else good.size)
            repeat(1 + rnd.nextInt(8)) { if (m.isNotEmpty()) m[rnd.nextInt(m.size)] = rnd.nextInt(256).toByte() }
            try { ApkInspector.buildProfile(BinaryXml.parse(m), emptyList(), null, ArrayList()) } catch (_: ApkFormatException) {}
        }
    }

    // ---- helpers ----
    private fun buildApk(manifest: ByteArray, v1Cert: java.security.cert.X509Certificate? = null, v2Cert: java.security.cert.X509Certificate? = null): File {
        val zipBytes = ByteArrayOutputStream().also { bos ->
            ZipOutputStream(bos).use { z ->
                z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(manifest); z.closeEntry()
                z.putNextEntry(ZipEntry("classes.dex")); z.write("dex\n035\u0000".toByteArray()); z.closeEntry()
                if (v1Cert != null) {
                    val gen = CMSSignedDataGenerator().apply { addCertificates(JcaCertStore(listOf(v1Cert))) }
                    z.putNextEntry(ZipEntry("META-INF/CERT.RSA")); z.write(gen.generate(CMSProcessableByteArray(ByteArray(0))).encoded); z.closeEntry()
                }
            }
        }.toByteArray()
        val f = Files.createTempFile("test", ".apk").toFile()
        if (v2Cert == null) { f.writeBytes(zipBytes); return f }
        // Insert an APK Signing Block before the central directory and fix the EOCD offset.
        val bb = ByteBuffer.wrap(zipBytes).order(ByteOrder.LITTLE_ENDIAN)
        var eocd = zipBytes.size - 22
        while (bb.getInt(eocd) != 0x06054b50) eocd--
        val cdOffset = bb.getInt(eocd + 16)
        val block = signingBlock(v2Cert.encoded)
        val out = ByteArrayOutputStream()
        out.write(zipBytes, 0, cdOffset); out.write(block); out.write(zipBytes, cdOffset, zipBytes.size - cdOffset)
        val res = out.toByteArray()
        ByteBuffer.wrap(res).order(ByteOrder.LITTLE_ENDIAN).putInt(eocd + block.size + 16, cdOffset + block.size)
        f.writeBytes(res)
        return f
    }

    private fun lp(vararg parts: ByteArray): ByteArray {
        val body = parts.fold(ByteArray(0)) { a, b -> a + b }
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(body.size).array() + body
    }

    private fun signingBlock(certDer: ByteArray): ByteArray {
        val signedData = lp(lp() /*digests*/, lp(lp(certDer)) /*certificates*/, lp() /*attrs*/)
        val signer = lp(signedData, lp() /*signatures*/, lp(ByteArray(4)) /*public key*/)
        val value = lp(signer)
        val pair = ByteBuffer.allocate(8 + 4 + value.size).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(4L + value.size).putInt(0x7109871a).put(value).array()
        val size = pair.size + 8 + 16L
        return ByteBuffer.allocate((size + 8).toInt()).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(size).put(pair).putLong(size).put("APK Sig Block 42".toByteArray()).array()
    }
}

/** Optional: inspect a real APK (set CYBERFORT_REAL_APK). CI downloads the Apache-2.0 appium settings APK. */
class RealApkTest {
    @Test
    fun `inspects a real signed APK`() {
        val path = System.getenv("CYBERFORT_REAL_APK").orEmpty()
        org.junit.jupiter.api.Assumptions.assumeTrue(path.isNotEmpty(), "CYBERFORT_REAL_APK not set")
        val r = ApkInspector.inspect(File(path))
        assertTrue(r.profile.signerCertSha256.isNotEmpty(), "no signer found: ${r.warnings}")
        assertTrue(r.signatureSchemes.any { it.startsWith("v2") || it.startsWith("v3") }, "schemes ${r.signatureSchemes}")
        assertTrue(r.dexCount >= 1)
        val a = io.cyberfort.core.permissions.AppRiskAnalyzer().assess(r.profile)
        println("real apk: ${r.profile.packageName} schemes=${r.signatureSchemes} signer=${r.profile.signerCertSha256.first()} dex=${r.dexCount} verdict=${a.verdict} risk=${a.riskLevel} findings=${a.findings.map { it.id }}")
    }
}
