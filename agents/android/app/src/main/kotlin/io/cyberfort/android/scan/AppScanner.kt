package io.cyberfort.android.scan

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import io.cyberfort.android.data.AppAssessmentEntity
import io.cyberfort.android.data.AppDatabase
import io.cyberfort.android.data.ContentStore
import io.cyberfort.android.data.OutboxItem
import io.cyberfort.core.apk.ApkFormatException
import io.cyberfort.core.apk.ApkInspector
import io.cyberfort.core.apk.AppProfile
import io.cyberfort.core.backend.BackendClient
import io.cyberfort.core.backend.ScanReport
import io.cyberfort.core.backend.ScanResultItem
import io.cyberfort.core.backend.Threat
import io.cyberfort.core.permissions.AppRiskAnalyzer
import io.cyberfort.core.signatures.sha256Of
import io.cyberfort.core.signed.SignedPackage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.time.Instant
import java.util.UUID

/**
 * Assesses installed apps (via PackageManager) and user-selected APK files (via the Storage Access
 * Framework). Android does not allow a regular app to uninstall or disable another app: CYBERFORT can
 * only *recommend* removal and open the system App Info screen for the user to act.
 */
class AppScanner(private val context: Context) {
    private val pm = context.packageManager
    private val db = AppDatabase.get(context)
    private val content = ContentStore(context)

    private fun analyzer(): AppRiskAnalyzer {
        val rep = content.reputation()
        return AppRiskAnalyzer(content.signatures(), rep.signer_certs)
    }

    data class Summary(val scanned: Int, val suspicious: Int, val malicious: Int)

    suspend fun scanInstalled(scanType: String = "full"): Summary {
        val started = Instant.now()
        val analyzer = analyzer()
        val bootHandlers = pm.queryBroadcastReceivers(Intent(Intent.ACTION_BOOT_COMPLETED), 0).map { it.activityInfo.packageName }.toSet()
        val packages = installedPackages()
        val rows = ArrayList<AppAssessmentEntity>()
        val results = ArrayList<ScanResultItem>()
        for (pi in packages) {
            val profile = profileOf(pi, pi.packageName in bootHandlers) ?: continue
            val a = analyzer.assess(profile)
            rows += AppAssessmentEntity(
                packageName = pi.packageName,
                label = pi.applicationInfo?.loadLabel(pm)?.toString() ?: pi.packageName,
                versionName = pi.versionName,
                verdict = a.verdict.wire,
                riskLevel = a.riskLevel.wire,
                findingsJson = JSON.encodeToString(kotlinx.serialization.json.JsonArray.serializer(), buildJsonArray {
                    a.findings.forEach { f -> add(buildJsonObject { put("id", f.id); put("severity", f.severity.wire); put("title", f.title); put("explanation", f.explanation) }) }
                }),
                assessedAt = System.currentTimeMillis(),
            )
            if (a.verdict != AppRiskAnalyzer.Verdict.CLEAN) results += resultItem("package:${pi.packageName}", profile.apkSha256, a)
        }
        db.assessments().upsert(rows)
        db.assessments().retainOnly(packages.map { it.packageName })
        queueReport(scanType, started, packages.size, results)
        return Summary(packages.size, results.count { it.verdict == "suspicious" }, results.count { it.verdict == "malicious" })
    }

    /** Scan an APK the user picked or opened with CYBERFORT. The file is only read, never installed. */
    suspend fun scanApk(uri: Uri): Pair<ApkInspector.Result?, AppRiskAnalyzer.Assessment?> {
        val started = Instant.now()
        val tmp = File.createTempFile("scan", ".apk", context.cacheDir)
        try {
            context.contentResolver.openInputStream(uri)?.use { input -> tmp.outputStream().use { input.copyTo(it) } }
                ?: return null to null
            val r = try { ApkInspector.inspect(tmp) } catch (e: ApkFormatException) {
                queueReport("apk", started, 1, listOf(ScanResultItem(uri.toString().take(4000), sha256Of(tmp.inputStream()), "error", explanation = e.message)))
                return null to null
            }
            val a = analyzer().assess(r.profile)
            queueReport("apk", started, 1, if (a.verdict == AppRiskAnalyzer.Verdict.CLEAN) emptyList() else listOf(resultItem(uri.toString().take(4000), r.profile.apkSha256, a)))
            return r to a
        } finally {
            tmp.delete()
        }
    }

    fun openAppInfo(packageName: String) {
        context.startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    private fun resultItem(path: String, sha: String?, a: AppRiskAnalyzer.Assessment) = ScanResultItem(
        objectPath = path, sha256 = sha, verdict = a.verdict.wire, detectionMethod = a.detectionMethod, threatName = a.threatName,
        confidence = a.confidence, explanation = a.findings.joinToString("; ") { it.title },
        threat = Threat(a.threatName ?: "Unknown", category = "android_app", severity = a.riskLevel.wire,
            detectionMethod = a.detectionMethod ?: "heuristic", confidence = a.confidence ?: 0.5,
            explanation = a.findings.joinToString("\n") { "${it.title}: ${it.explanation}" }),
    )

    private suspend fun queueReport(type: String, started: Instant, count: Int, results: List<ScanResultItem>) {
        val report = ScanReport("android-${UUID.randomUUID()}", type, "completed", started.toString(), Instant.now().toString(), count,
            engineVersion = "android-core-0.4.0", signatureVersion = content.version("signatures")?.toString(), results = results)
        db.outbox().add(OutboxItem(kind = "scan", json = BackendClient.JSON_CODEC.encodeToString(ScanReport.serializer(), report)))
    }

    @Suppress("DEPRECATION")
    private fun installedPackages(): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_SIGNING_CERTIFICATES
        return if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        else pm.getInstalledPackages(flags)
    }

    private fun profileOf(pi: PackageInfo, handlesBoot: Boolean): AppProfile? {
        val ai = pi.applicationInfo ?: return null
        val isSystem = ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pi.packageName).installingPackageName
            else @Suppress("DEPRECATION") pm.getInstallerPackageName(pi.packageName)
        }.getOrNull()
        val signers = pi.signingInfo?.let { si ->
            (if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory)?.map { SignedPackage.sha256Hex(it.toByteArray()) }
        }.orEmpty()
        val components = buildList {
            pi.services?.forEach { add(AppProfile.Component(AppProfile.Kind.SERVICE, it.name, it.exported, it.permission)) }
            pi.receivers?.forEach { add(AppProfile.Component(AppProfile.Kind.RECEIVER, it.name, it.exported, it.permission)) }
            if (handlesBoot) add(AppProfile.Component(AppProfile.Kind.RECEIVER, "(boot)", false, null, setOf(Intent.ACTION_BOOT_COMPLETED)))
        }
        // Hash user-installed APKs only (system images are covered by verified boot).
        val sha = if (!isSystem) runCatching { File(ai.sourceDir).inputStream().use { sha256Of(it) } }.getOrNull() else null
        return AppProfile(
            packageName = pi.packageName, versionName = pi.versionName,
            versionCode = if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else null,
            minSdk = ai.minSdkVersion, targetSdk = ai.targetSdkVersion,
            permissions = pi.requestedPermissions?.toSet().orEmpty(),
            components = components,
            debuggable = ai.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            usesCleartextTraffic = null, allowBackup = ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
            signerCertSha256 = signers, installer = installer, isSystemApp = isSystem, apkSha256 = sha,
        )
    }

    private companion object { val JSON = Json }
}
