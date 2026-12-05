package io.cyberfort.android.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.cyberfort.android.data.AppAssessmentEntity
import io.cyberfort.android.net.DnsFilterVpnService
import io.cyberfort.core.Finding
import io.cyberfort.core.Severity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) { App(vm) }
        }
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); handleIntent(intent) }

    private fun handleIntent(i: Intent?) {
        when (i?.action) {
            Intent.ACTION_SEND -> i.getStringExtra(Intent.EXTRA_TEXT)?.let { vm.checkUrl(it) }
            Intent.ACTION_VIEW -> i.data?.let { vm.scanApk(it) }
        }
    }
}

private enum class Tab(val label: String) { HOME("Protection"), APPS("Apps"), LINKS("Links & APKs"), WIFI("Wi-Fi"), SETTINGS("Settings") }

@Composable
private fun App(vm: MainViewModel) {
    var tab by remember { mutableStateOf(Tab.HOME) }
    Scaffold(bottomBar = {
        NavigationBar {
            Tab.entries.forEach { t ->
                NavigationBarItem(selected = tab == t, onClick = { tab = t }, label = { Text(t.label) }, icon = {
                    Icon(when (t) { Tab.HOME -> Icons.Filled.Security; Tab.APPS -> Icons.Filled.Apps; Tab.LINKS -> Icons.Filled.Link
                        Tab.WIFI -> Icons.Filled.Wifi; Tab.SETTINGS -> Icons.Filled.Settings }, contentDescription = t.label)
                })
            }
        }
    }) { pad ->
        Column(Modifier.padding(pad).padding(16.dp).fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            when (tab) {
                Tab.HOME -> HomeScreen(vm)
                Tab.APPS -> AppsScreen(vm)
                Tab.LINKS -> LinksScreen(vm)
                Tab.WIFI -> WifiScreen(vm)
                Tab.SETTINGS -> SettingsScreen(vm)
            }
        }
    }
}

@Composable
private fun HomeScreen(vm: MainViewModel) {
    LaunchedEffect(Unit) { vm.refreshPosture() }
    val posture by vm.posture.collectAsStateWithLifecycle()
    val scan by vm.scanState.collectAsStateWithLifecycle()
    val pending by vm.pendingUploads.collectAsStateWithLifecycle(0)
    Text("Device security", style = MaterialTheme.typography.headlineSmall)
    posture?.let { p ->
        Text("Overall risk: ${p.risk.wire}. Integrity: ${p.integrity}" + (p.patchAgeDays?.let { ". Patches are $it days old." } ?: "."))
        FindingList(p.findings)
    } ?: Text("Checking…")
    Button(onClick = { vm.scanApps() }) { Text("Scan installed apps") }
    if (scan.isNotEmpty()) Text(scan)
    Text("DNS protection: ${if (DnsFilterVpnService.running) "on" else "off"}. Real-time file scanning is not available to Android apps.",
        style = MaterialTheme.typography.bodySmall)
    if (pending > 0) Text("$pending result(s) waiting to upload.", style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun AppsScreen(vm: MainViewModel) {
    val apps by vm.assessments.collectAsStateWithLifecycle(emptyList())
    Text("Installed apps", style = MaterialTheme.typography.headlineSmall)
    Text("Capability findings describe what an app can do, not proof that it is malicious. Only exact signature matches are reported as malware.",
        style = MaterialTheme.typography.bodySmall)
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(apps, key = { it.packageName }) { a -> AppCard(a) { vm.openAppInfo(a.packageName) } }
    }
}

@Composable
private fun AppCard(a: AppAssessmentEntity, onOpen: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Card(onClick = { expanded = !expanded }, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("${a.label} (${a.riskLevel}${if (a.verdict != "clean") ", ${a.verdict}" else ""})", style = MaterialTheme.typography.titleMedium)
            Text(a.packageName, style = MaterialTheme.typography.bodySmall)
            if (expanded) {
                Json.parseToJsonElement(a.findingsJson).let { it as kotlinx.serialization.json.JsonArray }.forEach { f ->
                    val o = f.jsonObject
                    Text("• ${o["title"]!!.jsonPrimitive.content}: ${o["explanation"]!!.jsonPrimitive.content}", style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton(onClick = onOpen) { Text("Open App info (uninstall or restrict)") }
            }
        }
    }
}

@Composable
private fun LinksScreen(vm: MainViewModel) {
    var text by remember { mutableStateOf("") }
    val result by vm.url.collectAsStateWithLifecycle()
    val apk by vm.apk.collectAsStateWithLifecycle()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? -> uri?.let(vm::scanApk) }
    Text("Check a link", style = MaterialTheme.typography.headlineSmall)
    OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Paste a link") }, singleLine = true)
    Button(onClick = { vm.checkUrl(text) }) { Text("Check") }
    result?.let { r ->
        Text(when (r.verdict.wire) { "malicious" -> "Known malicious site. Do not open."; "suspicious" -> "Suspicious (${r.score}/100). Be careful."
            "error" -> "Not a web link."; else -> "No warning signs found. This does not guarantee the site is safe." })
        FindingList(r.findings)
    }
    Text("Scan an APK file", style = MaterialTheme.typography.headlineSmall)
    OutlinedButton(onClick = { picker.launch(arrayOf("application/vnd.android.package-archive")) }) { Text("Choose APK…") }
    apk?.let { (r, a) ->
        if (r == null || a == null) Text("The file could not be read as an APK.")
        else {
            Text("${r.profile.packageName} ${r.profile.versionName ?: ""}: ${a.verdict.wire}, risk ${a.riskLevel.wire}")
            Text(r.signatureNote, style = MaterialTheme.typography.bodySmall)
            FindingList(a.findings)
        }
    }
}

@Composable
private fun WifiScreen(vm: MainViewModel) {
    val wifi by vm.wifi.collectAsStateWithLifecycle()
    val perm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { vm.refreshPosture() }
    Text("Wi-Fi security", style = MaterialTheme.typography.headlineSmall)
    wifi?.let { w -> Text("Security: ${w.security}. Risk: ${w.risk.wire}"); FindingList(w.findings) } ?: Text("Not connected to Wi-Fi.")
    OutlinedButton(onClick = { perm.launch(Manifest.permission.ACCESS_FINE_LOCATION) }) { Text("Allow network name access") }
    Text("Android only shares Wi-Fi names and nearby networks with apps that have location permission.", style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun SettingsScreen(vm: MainViewModel) {
    val enrolled by vm.enrolled.collectAsStateWithLifecycle()
    val msg by vm.message.collectAsStateWithLifecycle()
    var url by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var dnsOn by remember { mutableStateOf(DnsFilterVpnService.running) }
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val vpnConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (VpnService.prepare(ctx) == null) { ctx.startForegroundService(Intent(ctx, DnsFilterVpnService::class.java)); dnsOn = true }
    }
    Text("Settings", style = MaterialTheme.typography.headlineSmall)
    Row { Text("DNS protection", Modifier.weight(1f)); Switch(dnsOn, onCheckedChange = { on ->
        if (on) VpnService.prepare(ctx)?.let { vpnConsent.launch(it) } ?: run { ctx.startForegroundService(Intent(ctx, DnsFilterVpnService::class.java)); dnsOn = true }
        else { ctx.startService(Intent(ctx, DnsFilterVpnService::class.java).setAction(DnsFilterVpnService.ACTION_STOP)); dnsOn = false }
    }) }
    Text("Blocks known malicious domains using a local VPN. Apps using their own encrypted DNS are not covered.", style = MaterialTheme.typography.bodySmall)
    Text("Security content", style = MaterialTheme.typography.titleMedium)
    Text(vm.contentStatus, style = MaterialTheme.typography.bodySmall)
    Text("Organisation enrollment", style = MaterialTheme.typography.titleMedium)
    if (enrolled) Text("This device is enrolled.") else {
        OutlinedTextField(url, { url = it }, Modifier.fillMaxWidth(), label = { Text("Server URL (https://…)") }, singleLine = true)
        OutlinedTextField(token, { token = it }, Modifier.fillMaxWidth(), label = { Text("Enrollment token") }, singleLine = true)
        Button(onClick = { vm.enroll(url, token) }) { Text("Enroll") }
    }
    msg?.let { Text(it) }
}

@Composable
private fun FindingList(findings: List<Finding>) {
    findings.sortedByDescending { it.severity }.forEach { f ->
        Text("${if (f.severity >= Severity.HIGH) "⚠" else "•"} ${f.title}: ${f.explanation}", style = MaterialTheme.typography.bodySmall)
    }
}
