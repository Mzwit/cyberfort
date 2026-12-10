package io.cyberfort.android.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.cyberfort.android.BuildConfig
import io.cyberfort.android.data.AppDatabase
import io.cyberfort.android.data.ContentStore
import io.cyberfort.android.data.KeystoreDeviceKey
import io.cyberfort.android.data.SecureStore
import io.cyberfort.android.posture.Collectors
import io.cyberfort.android.scan.AppScanner
import io.cyberfort.core.apk.ApkInspector
import io.cyberfort.core.backend.BackendClient
import io.cyberfort.core.backend.EnrollRequest
import io.cyberfort.core.device.DevicePosture
import io.cyberfort.core.permissions.AppRiskAnalyzer
import io.cyberfort.core.scam.ScamDetector
import io.cyberfort.core.url.UrlAnalyzer
import io.cyberfort.core.wifi.WifiAssessor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx get() = getApplication<Application>()
    private val scanner = AppScanner(app)
    private val content = ContentStore(app)
    val assessments = AppDatabase.get(app).assessments().all()
    val pendingUploads = AppDatabase.get(app).outbox().pending()

    private val _posture = MutableStateFlow<DevicePosture.Assessment?>(null)
    val posture: StateFlow<DevicePosture.Assessment?> = _posture
    private val _wifi = MutableStateFlow<WifiAssessor.Assessment?>(null)
    val wifi: StateFlow<WifiAssessor.Assessment?> = _wifi
    private val _scanState = MutableStateFlow("")
    val scanState: StateFlow<String> = _scanState
    private val _url = MutableStateFlow<UrlAnalyzer.Result?>(null)
    val url: StateFlow<UrlAnalyzer.Result?> = _url
    private val _apk = MutableStateFlow<Pair<ApkInspector.Result?, AppRiskAnalyzer.Assessment?>?>(null)
    val apk: StateFlow<Pair<ApkInspector.Result?, AppRiskAnalyzer.Assessment?>?> = _apk
    private val _enrolled = MutableStateFlow(SecureStore(app).credentials() != null)
    val enrolled: StateFlow<Boolean> = _enrolled
    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message

    val contentStatus: String get() = when {
        !content.hasTrustedKeys -> "No content-signing key is configured in this build, so no signature or reputation data can be installed. Detection is limited to capability analysis."
        else -> "Signatures v${content.version("signatures") ?: "none"}, reputation v${content.version("reputation") ?: "none"}"
    }

    fun refreshPosture() = viewModelScope.launch(Dispatchers.Default) {
        _posture.value = Collectors.devicePosture(ctx)
        _wifi.value = Collectors.wifi(ctx)
    }

    fun scanApps() = viewModelScope.launch(Dispatchers.IO) {
        _scanState.value = "Scanning installed apps…"
        val s = scanner.scanInstalled("full")
        _scanState.value = "${s.scanned} apps checked: ${s.malicious} known malicious, ${s.suspicious} with high-risk capability patterns."
    }

    fun scanApk(uri: Uri) = viewModelScope.launch(Dispatchers.IO) { _apk.value = scanner.scanApk(uri) }

    fun checkUrl(text: String) {
        val analyzer = UrlAnalyzer(blocklist = content.reputation().domains.toSet())
        _url.value = analyzer.analyze(text)
    }

    private val _scam = MutableStateFlow<ScamDetector.Result?>(null)
    val scam: StateFlow<ScamDetector.Result?> = _scam

    fun checkMessage(text: String) = viewModelScope.launch(Dispatchers.Default) {
        _scam.value = ScamDetector(UrlAnalyzer(blocklist = content.reputation().domains.toHashSet())).analyze(text)
    }

    fun openAppInfo(pkg: String) = scanner.openAppInfo(pkg)

    fun enroll(url: String, token: String) = viewModelScope.launch {
        _message.value = withContext(Dispatchers.IO) {
            runCatching {
                val store = SecureStore(ctx)
                val key = KeystoreDeviceKey.getOrCreate(ctx)
                val client = BackendClient(url.trim(), { store.credentials() }, signer = key)
                val creds = client.enroll(EnrollRequest(
                    enrollmentToken = token.trim(), hostname = "${Build.MANUFACTURER} ${Build.MODEL}".take(255),
                    osVersion = Build.VERSION.RELEASE, osBuild = Build.ID, architecture = Build.SUPPORTED_ABIS.firstOrNull(),
                    agentVersion = BuildConfig.VERSION_NAME, devicePublicKey = key.publicKeySpki()))
                store.saveCredentials(creds, url.trim())
                store.setKeyBound()
                _enrolled.value = true
                "Enrolled. Device ID ${creds.deviceId.take(8)}…"
            }.getOrElse { "Enrollment failed: ${it.message}" }
        }
    }
}
