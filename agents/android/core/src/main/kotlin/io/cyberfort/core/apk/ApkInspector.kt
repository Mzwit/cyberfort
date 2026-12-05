package io.cyberfort.core.apk

import io.cyberfort.core.signatures.sha256Of
import io.cyberfort.core.signed.SignedPackage
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

/**
 * Static inspection of an APK file. The APK is only read as data: nothing in it is loaded,
 * installed or executed.
 *
 * Signer certificates are *extracted* (v1 JAR signature block, APK Signature Scheme v2/v3 blocks).
 * The v2/v3 signatures themselves are not cryptographically re-verified here; Android verifies them
 * at install time. [Result.signatureNote] states this so the UI never presents an extracted
 * certificate as a verified one.
 */
object ApkInspector {
    private const val MAX_MANIFEST = 8 * 1024 * 1024
    private const val MAX_SIG_FILE = 4 * 1024 * 1024
    private const val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42"
    private const val V2_ID = 0x7109871a
    private const val V3_ID = 0xf05368c0.toInt()
    private const val V31_ID = 0x1b93ad61

    data class Result(
        val profile: AppProfile,
        val signatureSchemes: Set<String>,
        val signatureNote: String,
        val entryCount: Int,
        val hasNativeCode: Boolean,
        val dexCount: Int,
        val warnings: List<String>,
    )

    private object Res {
        const val NAME = 0x01010003
        const val PERMISSION = 0x01010006
        const val EXPORTED = 0x01010010
        const val DEBUGGABLE = 0x0101000f
        const val VERSION_CODE = 0x0101021b
        const val VERSION_NAME = 0x0101021c
        const val MIN_SDK = 0x0101020c
        const val TARGET_SDK = 0x01010270
        const val ALLOW_BACKUP = 0x01010280
        const val CLEARTEXT = 0x010104ec
    }

    fun inspect(apk: File): Result {
        val warnings = ArrayList<String>()
        val apkHash = apk.inputStream().use { sha256Of(it) }
        val zip = try { ZipFile(apk) } catch (e: Exception) { throw ApkFormatException("not a readable ZIP/APK: ${e.message}") }
        zip.use { z ->
            val entries = z.entries().toList()
            val manifestEntry = z.getEntry("AndroidManifest.xml") ?: throw ApkFormatException("AndroidManifest.xml missing")
            val manifestBytes = z.getInputStream(manifestEntry).use { readCapped(it, MAX_MANIFEST, "AndroidManifest.xml") }
            val elements = BinaryXml.parse(manifestBytes)

            val certs = LinkedHashSet<String>()
            val schemes = LinkedHashSet<String>()
            for (e in entries) {
                val n = e.name.uppercase()
                if (n.startsWith("META-INF/") && (n.endsWith(".RSA") || n.endsWith(".DSA") || n.endsWith(".EC"))) {
                    try {
                        val bytes = z.getInputStream(e).use { readCapped(it, MAX_SIG_FILE, e.name) }
                        CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(bytes))
                            .filterIsInstance<X509Certificate>().forEach { certs += SignedPackage.sha256Hex(it.encoded) }
                        schemes += "v1"
                    } catch (ex: Exception) {
                        warnings += "unreadable v1 signature block ${e.name}: ${ex.message}"
                    }
                }
            }
            try {
                for ((scheme, der) in readSigningBlockCerts(apk)) { schemes += scheme; certs += SignedPackage.sha256Hex(der) }
            } catch (ex: ApkFormatException) {
                warnings += "APK signing block: ${ex.message}"
            }
            if (certs.isEmpty()) warnings += "APK is unsigned; Android will refuse to install it"

            val profile = buildProfile(elements, certs.toList(), apkHash, warnings)
            return Result(
                profile = profile,
                signatureSchemes = schemes,
                signatureNote = if (certs.isEmpty()) "No signer certificate found."
                    else "Signer certificate(s) extracted; signatures are verified by Android at install time, not by this scan.",
                entryCount = entries.size,
                hasNativeCode = entries.any { it.name.startsWith("lib/") && it.name.endsWith(".so") },
                dexCount = entries.count { it.name.matches(Regex("classes\\d*\\.dex")) },
                warnings = warnings,
            )
        }
    }

    internal fun buildProfile(elements: List<BinaryXml.Element>, certs: List<String>, apkHash: String?, warnings: MutableList<String>): AppProfile {
        val manifest = elements.firstOrNull { it.name == "manifest" } ?: throw ApkFormatException("no <manifest> element")
        val pkg = manifest.attrs.firstOrNull { it.name == "package" && it.ns == null }?.asString
            ?: throw ApkFormatException("manifest has no package name")
        val usesSdk = elements.firstOrNull { it.name == "uses-sdk" }
        val app = elements.firstOrNull { it.name == "application" }
        val targetSdk = usesSdk?.attr(Res.TARGET_SDK, "targetSdkVersion")?.asInt
        val minSdk = usesSdk?.attr(Res.MIN_SDK, "minSdkVersion")?.asInt
        val perms = elements.filter { it.name == "uses-permission" || it.name == "uses-permission-sdk-23" }
            .mapNotNull { it.attr(Res.NAME, "name")?.asString }.toSortedSet()

        val components = ArrayList<AppProfile.Component>()
        val kinds = mapOf("activity" to AppProfile.Kind.ACTIVITY, "activity-alias" to AppProfile.Kind.ACTIVITY,
            "service" to AppProfile.Kind.SERVICE, "receiver" to AppProfile.Kind.RECEIVER, "provider" to AppProfile.Kind.PROVIDER)
        var i = 0
        while (i < elements.size) {
            val el = elements[i]
            val kind = kinds[el.name]
            if (kind == null) { i++; continue }
            // Collect children (deeper elements until we return to this depth).
            val actions = HashSet<String>()
            var hasFilter = false
            var j = i + 1
            while (j < elements.size && elements[j].depth > el.depth) {
                val c = elements[j]
                if (c.name == "intent-filter") hasFilter = true
                if (c.name == "action") c.attr(Res.NAME, "name")?.asString?.let { actions += it }
                j++
            }
            val explicit = el.attr(Res.EXPORTED, "exported")?.asBoolean
            // Before API 31, components with an intent-filter were exported unless stated otherwise.
            val exported = explicit ?: (hasFilter && (targetSdk ?: 1) < 31)
            components += AppProfile.Component(
                kind = kind,
                name = el.attr(Res.NAME, "name")?.asString ?: "?",
                exported = exported,
                permission = el.attr(Res.PERMISSION, "permission")?.asString,
                intentActions = actions,
            )
            i = j
        }
        if (targetSdk == null) warnings += "manifest declares no targetSdkVersion"
        return AppProfile(
            packageName = pkg,
            versionName = manifest.attr(Res.VERSION_NAME, "versionName")?.asString,
            versionCode = manifest.attr(Res.VERSION_CODE, "versionCode")?.asInt?.toLong(),
            minSdk = minSdk,
            targetSdk = targetSdk,
            permissions = perms,
            components = components,
            debuggable = app?.attr(Res.DEBUGGABLE, "debuggable")?.asBoolean ?: false,
            usesCleartextTraffic = app?.attr(Res.CLEARTEXT, "usesCleartextTraffic")?.asBoolean,
            allowBackup = app?.attr(Res.ALLOW_BACKUP, "allowBackup")?.asBoolean,
            signerCertSha256 = certs,
            apkSha256 = apkHash,
        )
    }

    /** Extract the first certificate of every signer in the APK Signing Block (v2, v3, v3.1). */
    internal fun readSigningBlockCerts(apk: File): List<Pair<String, ByteArray>> {
        RandomAccessFile(apk, "r").use { raf ->
            val len = raf.length()
            val tailLen = minOf(len, 65_535L + 22).toInt()
            val tail = ByteArray(tailLen)
            raf.seek(len - tailLen); raf.readFully(tail)
            val tb = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
            var eocd = -1
            for (p in tailLen - 22 downTo 0) if (tb.getInt(p) == 0x06054b50) { eocd = p; break }
            if (eocd < 0) throw ApkFormatException("end of central directory not found")
            val cdOffset = tb.getInt(eocd + 16).toLong() and 0xffffffffL
            if (cdOffset < 32 || cdOffset > len) throw ApkFormatException("bad central directory offset")
            val footer = ByteArray(24)
            raf.seek(cdOffset - 24); raf.readFully(footer)
            val fb = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN)
            if (String(footer, 8, 16, Charsets.US_ASCII) != APK_SIG_BLOCK_MAGIC) return emptyList() // v1-only APK
            val blockSize = fb.getLong(0)
            if (blockSize < 24 || blockSize > 64L * 1024 * 1024 || blockSize + 8 > cdOffset) throw ApkFormatException("bad signing block size")
            val block = ByteArray((blockSize - 24).toInt())
            raf.seek(cdOffset - blockSize - 8 + 8); raf.readFully(block)
            val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
            val out = ArrayList<Pair<String, ByteArray>>()
            while (bb.remaining() >= 12) {
                val pairLen = bb.getLong()
                if (pairLen < 4 || pairLen > bb.remaining()) throw ApkFormatException("bad signing block entry")
                val id = bb.getInt()
                val value = slice(bb, (pairLen - 4).toInt())
                val scheme = when (id) { V2_ID -> "v2"; V3_ID -> "v3"; V31_ID -> "v3.1"; else -> null } ?: continue
                val signers = lengthPrefixed(value)
                while (signers.hasRemaining()) {
                    val signer = lengthPrefixed(signers)
                    val signedData = lengthPrefixed(signer)
                    lengthPrefixed(signedData) // digests
                    val certs = lengthPrefixed(signedData)
                    if (certs.hasRemaining()) {
                        val der = lengthPrefixed(certs)
                        out += scheme to ByteArray(der.remaining()).also { der.get(it) }
                    }
                }
            }
            return out
        }
    }

    private fun lengthPrefixed(b: ByteBuffer): ByteBuffer {
        if (b.remaining() < 4) throw ApkFormatException("truncated length-prefixed field")
        val n = b.getInt()
        if (n < 0 || n > b.remaining()) throw ApkFormatException("length-prefixed field out of bounds")
        return slice(b, n)
    }

    private fun slice(b: ByteBuffer, n: Int): ByteBuffer {
        val s = b.slice().order(ByteOrder.LITTLE_ENDIAN)
        s.limit(n)
        b.position(b.position() + n)
        return s
    }

    private fun readCapped(input: java.io.InputStream, cap: Int, what: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (out.size() + n > cap) throw ApkFormatException("$what exceeds $cap bytes (possible decompression bomb)")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
