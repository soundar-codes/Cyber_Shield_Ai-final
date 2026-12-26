package org.cybershield.lab

import android.Manifest
import android.app.NotificationManager
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.OpenableColumns
import android.net.ConnectivityManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class Home : ComponentActivity() {
    private val roles by lazy { getSystemService(RoleManager::class.java) }
    private val role = RoleManager.ROLE_CALL_SCREENING
    private var held by mutableStateOf(false)
    private var available by mutableStateOf(false)
    private var notifGranted by mutableStateOf(false)
    private var vpnPrepared by mutableStateOf(false)
    private var hasNotifListenerFeature by mutableStateOf(false)
    private var notifListenerEnabled by mutableStateOf(false)
    private var batteryIgnored by mutableStateOf(false)
    private var privateDnsWarning by mutableStateOf("")
    private var dbStatus by mutableStateOf<ThreatDbStatus?>(null)
    private var recentEvents by mutableStateOf<List<DetectionEvent>>(emptyList())
    private var modelVersion by mutableStateOf("Initializing…")
    private var loadedModelObj by mutableStateOf<ScamModelV2?>(null)
    private var isInitializing by mutableStateOf(true)
    private var initError by mutableStateOf("")
    private var docScanResult by mutableStateOf<DocumentScanResult?>(null)

    private val askRole = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { refresh() }
    private val askVpn = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == RESULT_OK) {
            ShieldVpnService.start(this)
        }
        refresh()
    }
    private val askNotif = registerForActivityResult(ActivityResultContracts.RequestPermission()) { refresh() }
    private val pickDoc = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val name = queryFileName(uri)
            Thread {
                val res = DocumentScanner.scanUri(applicationContext, uri, name, loadedModelObj)
                if (res.scamRisk == "HIGH" || res.scamRisk == "SUSPICIOUS") {
                    RecentDetectionsStore.record(applicationContext, "DOC", res.scamRisk, res.fileName, res.category)
                }
                runOnUiThread {
                    docScanResult = res
                    recentEvents = RecentDetectionsStore.list(applicationContext)
                }
            }.start()
        }
    }

    private fun queryFileName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) return c.getString(0) ?: "document"
        }
        return uri.lastPathSegment ?: "document"
    }

    private fun refresh() {
        available = roles?.isRoleAvailable(role) == true
        held = available && roles?.isRoleHeld(role) == true
        notifGranted = if (Build.VERSION.SDK_INT >= 33) {
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            getSystemService(NotificationManager::class.java)?.areNotificationsEnabled() == true
        }
        vpnPrepared = VpnService.prepare(this) == null
        val listenerComp = ComponentName(this, NotificationShieldService::class.java)
        hasNotifListenerFeature = runCatching {
            packageManager.getServiceInfo(listenerComp, 0)
            true
        }.getOrDefault(false)
        if (hasNotifListenerFeature) {
            val enabledListeners = Settings.Secure.getString(contentResolver, "enabled_notification_listeners").orEmpty()
            notifListenerEnabled = NotificationShieldService.connected ||
                enabledListeners.contains(listenerComp.flattenToString()) ||
                enabledListeners.contains(packageName)
        }
        val pm = getSystemService(PowerManager::class.java)
        batteryIgnored = pm?.isIgnoringBatteryOptimizations(packageName) == true
        val cm = getSystemService(ConnectivityManager::class.java)
        val lp = cm?.getLinkProperties(cm.activeNetwork)
        privateDnsWarning = if (lp?.isPrivateDnsActive == true) {
            "Private DNS active (${lp.privateDnsServerName ?: "Auto"}) — may bypass local port-53 DNS filtering."
        } else ""
        if (!isInitializing) {
            dbStatus = ThreatIntelStore.status(this)
            recentEvents = RecentDetectionsStore.list(this)
        }
    }

    override fun onResume() {
        Listen.visible = true
        super.onResume()
        refresh()
        NumberSignal.visible = held
    }

    override fun onPause() {
        Listen.visible = false
        Listen.end(this)
        NumberSignal.visible = false
        NumberSignal.clear()
        super.onPause()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }

        setContent {
            LaunchedEffect(Unit) {
                var loadedM: ScamModelV2? = null
                var loadedMv = "Unavailable"
                var loadedDb: ThreatDbStatus? = null
                var loadedEv: List<DetectionEvent> = emptyList()
                var err = ""
                withContext(Dispatchers.IO) {
                    runCatching { IntelligenceEngine.ensureInitialized(applicationContext) }
                        .onFailure { err = "Init error: ${it.message ?: "unavailable"}" }
                    loadedM = IntelligenceEngine.model
                    loadedMv = loadedM?.version ?: "Unavailable"
                    loadedDb = runCatching { ThreatIntelStore.status(applicationContext) }.getOrNull()
                    loadedEv = runCatching { RecentDetectionsStore.list(applicationContext) }.getOrElse { emptyList() }
                }
                val debugPath = if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    intent?.getStringExtra("debug_scan_path")
                } else null
                if (!debugPath.isNullOrBlank()) {
                    withContext(Dispatchers.IO) {
                        val f = java.io.File(debugPath)
                        if (f.exists()) {
                            val u = Uri.fromFile(f)
                            docScanResult = DocumentScanner.scanUri(applicationContext, u, f.name, IntelligenceEngine.model)
                        }
                    }
                }
                loadedModelObj = loadedM
                modelVersion = loadedMv
                dbStatus = loadedDb
                recentEvents = loadedEv
                initError = err
                isInitializing = false
            }

            val palette = if (isSystemInDarkTheme()) darkColorScheme(
                primary = Color(0xFF22D3EE),
                background = Color(0xFF060D1A),
                surface = Color(0xFF0F1B2E)
            ) else lightColorScheme(primary = Color(0xFF00675E))

            MaterialTheme(colorScheme = palette) {
                Surface(Modifier.fillMaxSize(), color = palette.background) {
                    val vpnActive by ShieldVpnService.running
                    val vpnBlocked by ShieldVpnService.blockedCount
                    val callProtected = held && notifGranted
                    val dateFmt = remember { SimpleDateFormat("MMM dd, HH:mm", Locale.US) }

                    Column(
                        Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text("CYBERSHIELD AI  ·  MOBILE PROTECTION", color = palette.primary, style = MaterialTheme.typography.labelLarge)

                        if (isInitializing) {
                            Card {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("Initializing local AI model & threat intelligence…", style = MaterialTheme.typography.bodyMedium)
                                    LinearProgressIndicator(Modifier.fillMaxWidth())
                                }
                            }
                        }
                        if (initError.isNotEmpty()) {
                            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF3B1219))) {
                                Text(initError, Modifier.padding(14.dp), color = Color(0xFFFCA5A5))
                            }
                        }

                        // Overall Enable Protection CTA
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                val overallText = when {
                                    callProtected && vpnActive -> "SYSTEM PROTECTION ACTIVE"
                                    callProtected || vpnActive -> "PARTIAL PROTECTION ACTIVE"
                                    else -> "PROTECTION INACTIVE"
                                }
                                Text(overallText, style = MaterialTheme.typography.titleLarge, color = if (callProtected && vpnActive) Color(0xFF10B981) else Color(0xFFF59E0B))
                                val msgLabel = when {
                                    !hasNotifListenerFeature -> "Share/Paste (Play-Safe)"
                                    notifListenerEnabled -> "ACTIVE (Auto)"
                                    else -> "INACTIVE"
                                }
                                Text("Call: ${if (callProtected) "ACTIVE" else "INACTIVE"} · Messages: $msgLabel · VPN/DNS: ${if (vpnActive) "ACTIVE ($vpnBlocked blocked)" else "INACTIVE"} · Redirection: ${if (vpnActive) "DNS + Safe Browser" else "Safe Browser Only"}")
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = {
                                        if (Build.VERSION.SDK_INT >= 33 && !notifGranted) {
                                            askNotif.launch(Manifest.permission.POST_NOTIFICATIONS)
                                        }
                                        if (available && !held) {
                                            roles?.let { askRole.launch(it.createRequestRoleIntent(role)) }
                                        }
                                        val prep = VpnService.prepare(this@Home)
                                        if (prep != null) {
                                            askVpn.launch(prep)
                                        } else if (!vpnActive) {
                                            ShieldVpnService.start(this@Home)
                                        }
                                        refresh()
                                    }) {
                                        Text(if (vpnActive && callProtected) "Protection Active" else "Enable Protection")
                                    }
                                    if (vpnActive) {
                                        OutlinedButton(onClick = {
                                            ShieldVpnService.stop(this@Home)
                                            refresh()
                                        }) { Text("Stop VPN") }
                                    }
                                    OutlinedButton(onClick = {
                                        startActivity(Intent(this@Home, SafeBrowserActivity::class.java))
                                    }) { Text("AI Browser") }
                                }
                            }
                        }

                        // Status & Threat Intelligence Card
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("Protection & Threat Intelligence", style = MaterialTheme.typography.titleMedium)
                                Text("AI Model: $modelVersion (On-device TF-IDF + LR)")
                                val db = dbStatus
                                if (db != null) {
                                    val syncStr = if (db.lastSyncMs > 0) dateFmt.format(Date(db.lastSyncMs)) else "Bundled"
                                    Text("Threat DB v${db.version} (${db.state}) · Last update: $syncStr")
                                    Text("Coverage: ${db.phishingCount} phishing · ${db.adPopupCount} ad/redirect · ${db.streamingCount} streaming · ${db.feedHashCount} live feed hashes")
                                }
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        modifier = Modifier.weight(1f),
                                        onClick = {
                                            Thread {
                                                val updated = ThreatIntelStore.refreshFromNetwork(this@Home)
                                                runOnUiThread {
                                                    dbStatus = updated
                                                    refresh()
                                                }
                                            }.start()
                                        }
                                    ) { Text("Update DB") }
                                    OutlinedButton(
                                        modifier = Modifier.weight(1f),
                                        onClick = {
                                            runCatching {
                                                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                                            }
                                        }
                                    ) { Text(if (batteryIgnored) "Battery OK" else "Battery") }
                                }
                                Text("Required Permissions: Call=${if (held) "OK" else "Off"},${if (hasNotifListenerFeature) " MsgListener=${if (notifListenerEnabled) "OK" else "Off"}," else ""} Notif=${if (notifGranted) "OK" else "Off"}, VPN=${if (vpnPrepared) "Ready" else "Off"}", style = MaterialTheme.typography.bodySmall)
                                if (hasNotifListenerFeature) {
                                    OutlinedButton(onClick = {
                                        runCatching { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                                    }) { Text(if (notifListenerEnabled) "Notification Shield Active" else "Enable Message Notification Shield") }
                                }
                                if (privateDnsWarning.isNotEmpty()) {
                                    Text(privateDnsWarning, color = Color(0xFFF59E0B), style = MaterialTheme.typography.bodySmall)
                                }
                                Text("Note: Force-stopping the app from Android Settings stops background services until reopened. Local VPN inspects DNS domains only (no root cert or HTTPS decryption).", style = MaterialTheme.typography.bodySmall)
                            }
                        }

                        if (NumberSignal.message.value.isNotEmpty()) {
                            Card {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(NumberSignal.message.value)
                                    Button(onClick = { NumberSignal.clear() }) { Text("Dismiss") }
                                }
                            }
                        }

                        LiveCard()
                        if (!Listen.running.value) VoiceCard()

                        // Mobile Navigation Guard & Safe Browser
                        var urlInput by remember {
                            mutableStateOf(
                                if (intent?.action == Intent.ACTION_SEND)
                                    NavigationGuard.extractSharedUrl(intent.getStringExtra(Intent.EXTRA_TEXT)) ?: ""
                                else ""
                            )
                        }
                        var verdict by remember { mutableStateOf<GuardVerdict?>(null) }
                        var msgVerdict by remember { mutableStateOf<MessageVerdict?>(null) }
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Text("Message, Link, QR & Safe Browser", style = MaterialTheme.typography.titleMedium)
                                OutlinedTextField(
                                    value = urlInput,
                                    onValueChange = { urlInput = it },
                                    label = { Text("Paste or share suspicious message, URL, or QR") },
                                    singleLine = false,
                                    maxLines = 3,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(modifier = Modifier.weight(1f), onClick = {
                                        val trimmed = urlInput.trim()
                                        if (trimmed.lowercase(Locale.US).startsWith("upi://pay")) {
                                            msgVerdict = null
                                            verdict = DocumentScanner.inspectQrPayload(trimmed)
                                        } else if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
                                            msgVerdict = null
                                            verdict = NavigationGuard.assessUrl(trimmed)
                                        } else {
                                            verdict = null
                                            msgVerdict = MessageClassifier.classify(trimmed, loadedModelObj)
                                        }
                                    }) { Text("Scan Text/Link") }
                                    OutlinedButton(modifier = Modifier.weight(1f), onClick = {
                                        val target = NavigationGuard.extractSharedUrl(urlInput) ?: urlInput.trim().ifEmpty { "https://example.com" }
                                        startActivity(Intent(this@Home, SafeBrowserActivity::class.java).putExtra("url", target))
                                    }) { Text("Safe Browser") }
                                }
                                verdict?.let { v ->
                                    Text("${v.risk} · ${v.category} (${v.domain})", style = MaterialTheme.typography.titleSmall)
                                    v.reasons.forEach { r -> Text("• $r") }
                                }
                                msgVerdict?.let { mv ->
                                    Text("${mv.risk} · ${mv.category}", style = MaterialTheme.typography.titleSmall)
                                    mv.reasons.forEach { r -> Text("• $r") }
                                }
                            }
                        }

                        // Document & PDF Intelligence Card
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Text("Document & PDF Intelligence", style = MaterialTheme.typography.titleMedium)
                                Text("Inspect PDF, DOCX, XLSX, PPTX, TXT, or QR/image files locally via Storage Access Framework (includes on-device OCR for scanned PDFs/images).", style = MaterialTheme.typography.bodySmall)
                                Button(onClick = {
                                    pickDoc.launch(arrayOf(
                                        "application/pdf",
                                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                                        "text/plain",
                                        "text/csv",
                                        "image/png",
                                        "image/jpeg",
                                        "image/webp"
                                    ))
                                }) { Text("Scan Document / QR Image") }
                                docScanResult?.let { dr ->
                                    Text("${dr.scamRisk} · ${dr.category} (${dr.fileName})", style = MaterialTheme.typography.titleSmall)
                                    Text("Completeness: ${dr.scanCompleteness} · Privacy: ${dr.privacySensitivity}", style = MaterialTheme.typography.bodySmall)
                                    dr.reasons.forEach { r -> Text("• $r", style = MaterialTheme.typography.bodySmall) }
                                }
                            }
                        }

                        // Recent Local Threat Detections
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Recent Local Threat Detections (${recentEvents.size})", style = MaterialTheme.typography.titleMedium)
                                if (recentEvents.isEmpty()) {
                                    Text("No local threats recorded yet.")
                                } else {
                                    recentEvents.take(8).forEach { ev ->
                                        Text("[${ev.source}] ${ev.risk} · ${ev.indicator} — ${ev.reason}", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }

                        Text("India · Financial cyber fraud: Call 1930 or visit cybercrime.gov.in. Never share an OTP.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}
