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
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Business
import androidx.compose.material.icons.rounded.CloudUpload
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.cyberfort.android.data.AppAssessmentEntity
import io.cyberfort.android.net.DnsFilterVpnService
import io.cyberfort.core.Severity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        setContent {
            CyberfortTheme { App(vm) }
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

private enum class Tab(val label: String, val icon: ImageVector) {
    HOME("Protection", Icons.Rounded.Security), APPS("Apps", Icons.Rounded.Apps), LINKS("Links", Icons.Rounded.Link),
    WIFI("Wi-Fi", Icons.Rounded.Wifi), SETTINGS("Settings", Icons.Rounded.Settings),
}

@Composable
private fun App(vm: MainViewModel) {
    var tab by remember { mutableStateOf(Tab.HOME) }
    Scaffold(containerColor = MaterialTheme.colorScheme.background, bottomBar = {
        NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
            Tab.entries.forEach { t ->
                NavigationBarItem(
                    selected = tab == t, onClick = { tab = t }, label = { Text(t.label) },
                    icon = { Icon(t.icon, contentDescription = null) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MaterialTheme.colorScheme.primary,
                        selectedTextColor = MaterialTheme.colorScheme.primary,
                        indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                    ),
                )
            }
        }
    }) { pad ->
        when (tab) {
            Tab.HOME -> Screen(pad) { HomeScreen(vm) }
            Tab.APPS -> AppsScreen(vm, pad)
            Tab.LINKS -> Screen(pad) { LinksScreen(vm) }
            Tab.WIFI -> Screen(pad) { WifiScreen(vm) }
            Tab.SETTINGS -> Screen(pad) { SettingsScreen(vm) }
        }
    }
}

@Composable
private fun Screen(pad: PaddingValues, content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp), content = content,
    )
}

@Composable
private fun HomeScreen(vm: MainViewModel) {
    LaunchedEffect(Unit) { vm.refreshPosture() }
    val posture by vm.posture.collectAsStateWithLifecycle()
    val scan by vm.scanState.collectAsStateWithLifecycle()
    val pending by vm.pendingUploads.collectAsStateWithLifecycle(0)
    ScreenHeader("Device security", Icons.Rounded.Shield, "What this device reports about itself")
    posture?.let { p ->
        val color = CfColors.forSeverity(p.risk)
        Card(
            modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large,
            colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.10f)),
        ) {
            Row(Modifier.padding(18.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                IconTile(if (p.risk >= Severity.MEDIUM) Icons.Rounded.Warning else Icons.Rounded.VerifiedUser, color, 56)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Overall risk", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    StatusChip(p.risk.wire, color)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Note("Integrity")
                        StatusChip(p.integrity, CfColors.forWire(p.integrity))
                    }
                    p.patchAgeDays?.let { Note("Security patches are $it days old.") }
                }
            }
        }
        SectionCard("Findings", Icons.Rounded.Warning) { FindingList(p.findings) }
    } ?: SectionCard(null) { Note("Checking…") }
    SectionCard("App scan", Icons.Rounded.Search) {
        Button(onClick = { vm.scanApps() }, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
            Text("  Scan installed apps")
        }
        if (scan.isNotEmpty()) Note(scan)
    }
    SectionCard("Protection", Icons.Rounded.Dns) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("DNS protection", Modifier.weight(1f))
            StatusChip(if (DnsFilterVpnService.running) "on" else "off", if (DnsFilterVpnService.running) CfColors.Green else CfColors.Grey)
        }
        Note("Real-time file scanning is not available to Android apps.")
        if (pending > 0) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Rounded.CloudUpload, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(16.dp))
            Note("$pending result(s) waiting to upload.")
        }
    }
}

@Composable
private fun AppsScreen(vm: MainViewModel, pad: PaddingValues) {
    val apps by vm.assessments.collectAsStateWithLifecycle(emptyList())
    LazyColumn(
        Modifier.padding(pad).fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                ScreenHeader("Installed apps", Icons.Rounded.Apps, "${apps.size} assessed")
                Note("Capability findings describe what an app can do, not proof that it is malicious. Only exact signature matches are reported as malware.")
            }
        }
        items(apps, key = { it.packageName }) { a -> AppCard(a) { vm.openAppInfo(a.packageName) } }
    }
}

@Composable
private fun AppCard(a: AppAssessmentEntity, onOpen: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Card(
        onClick = { expanded = !expanded }, modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                IconTile(Icons.Rounded.Apps, CfColors.forWire(a.riskLevel), 40)
                Column(Modifier.weight(1f)) {
                    Text(a.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Note(a.packageName)
                }
                Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    StatusChip(a.riskLevel, CfColors.forWire(a.riskLevel))
                    if (a.verdict != "clean") StatusChip(a.verdict, CfColors.forWire(a.verdict))
                }
                Icon(if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (expanded) {
                (Json.parseToJsonElement(a.findingsJson) as JsonArray).forEach { f ->
                    val o = f.jsonObject
                    Column {
                        Text(o["title"]!!.jsonPrimitive.content, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Note(o["explanation"]!!.jsonPrimitive.content)
                    }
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
    ScreenHeader("Links and APKs", Icons.Rounded.Link, "Check before you open or install")
    SectionCard("Check a link", Icons.Rounded.Link) {
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Paste a link") }, singleLine = true,
            shape = MaterialTheme.shapes.small)
        Button(onClick = { vm.checkUrl(text) }, modifier = Modifier.fillMaxWidth()) { Text("Check") }
        result?.let { r ->
            StatusChip(r.verdict.wire, CfColors.forWire(r.verdict.wire))
            Text(when (r.verdict.wire) { "malicious" -> "Known malicious site. Do not open."; "suspicious" -> "Suspicious (${r.score}/100). Be careful."
                "error" -> "Not a web link."; else -> "No warning signs found. This does not guarantee the site is safe." })
            FindingList(r.findings)
        }
    }
    SectionCard("Scan an APK file", Icons.Rounded.FolderOpen) {
        OutlinedButton(onClick = { picker.launch(arrayOf("application/vnd.android.package-archive")) }, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
            Text("  Choose APK…")
        }
        apk?.let { (r, a) ->
            if (r == null || a == null) Text("The file could not be read as an APK.")
            else {
                Text("${r.profile.packageName} ${r.profile.versionName ?: ""}", fontWeight = FontWeight.Medium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip(a.verdict.wire, CfColors.forWire(a.verdict.wire))
                    StatusChip("risk ${a.riskLevel.wire}", CfColors.forSeverity(a.riskLevel))
                }
                Note(r.signatureNote)
                FindingList(a.findings)
            }
        }
    }
}

@Composable
private fun WifiScreen(vm: MainViewModel) {
    val wifi by vm.wifi.collectAsStateWithLifecycle()
    val perm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { vm.refreshPosture() }
    ScreenHeader("Wi-Fi security", Icons.Rounded.Wifi, "The network you are connected to")
    SectionCard("Current network", Icons.Rounded.Wifi) {
        wifi?.let { w ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Security: ${w.security}", Modifier.weight(1f), fontWeight = FontWeight.Medium)
                StatusChip(w.risk.wire, CfColors.forSeverity(w.risk))
            }
            FindingList(w.findings)
        } ?: Note("Not connected to Wi-Fi.")
    }
    SectionCard("Permission", Icons.Rounded.LocationOn) {
        Note("Android only shares Wi-Fi names and nearby networks with apps that have location permission.")
        OutlinedButton(onClick = { perm.launch(Manifest.permission.ACCESS_FINE_LOCATION) }) { Text("Allow network name access") }
    }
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
        if (VpnService.prepare(ctx) == null) { ctx.startService(Intent(ctx, DnsFilterVpnService::class.java)); dnsOn = true }
    }
    ScreenHeader("Settings", Icons.Rounded.Settings)
    SectionCard("DNS protection", Icons.Rounded.Dns) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Block known malicious domains", Modifier.weight(1f))
            Switch(dnsOn, onCheckedChange = { on ->
                if (on) VpnService.prepare(ctx)?.let { vpnConsent.launch(it) } ?: run { ctx.startService(Intent(ctx, DnsFilterVpnService::class.java)); dnsOn = true }
                else { ctx.startService(Intent(ctx, DnsFilterVpnService::class.java).setAction(DnsFilterVpnService.ACTION_STOP)); dnsOn = false }
            })
        }
        Note("Uses a local VPN. Apps using their own encrypted DNS are not covered.")
    }
    SectionCard("Security content", Icons.Rounded.Update) { Note(vm.contentStatus) }
    SectionCard("Organisation enrollment", Icons.Rounded.Business) {
        if (enrolled) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = CfColors.Green, modifier = Modifier.size(18.dp))
            Text("This device is enrolled.")
        } else {
            OutlinedTextField(url, { url = it }, Modifier.fillMaxWidth(), label = { Text("Server URL (https://…)") }, singleLine = true,
                shape = MaterialTheme.shapes.small)
            OutlinedTextField(token, { token = it }, Modifier.fillMaxWidth(), label = { Text("Enrollment token") }, singleLine = true,
                shape = MaterialTheme.shapes.small)
            Button(onClick = { vm.enroll(url, token) }, modifier = Modifier.fillMaxWidth()) { Text("Enroll") }
        }
        msg?.let { Note(it) }
    }
}
