package org.cybershield.lab

import android.app.role.RoleManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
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

class Home : ComponentActivity() {
    private val roles by lazy { getSystemService(RoleManager::class.java) }
    private val role = RoleManager.ROLE_CALL_SCREENING
    private var held by mutableStateOf(false)
    private var available by mutableStateOf(false)
    private val ask = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { refresh() }

    private fun refresh() {
        available = roles?.isRoleAvailable(role) == true
        held = available && roles?.isRoleHeld(role) == true
    }
    override fun onResume() {
        Listen.visible=true
        super.onResume()
        refresh()
        NumberSignal.visible = held
    }
    override fun onPause() {
        Listen.visible=false; Listen.end(this)
        NumberSignal.visible = false
        NumberSignal.clear()
        super.onPause()
    }
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            val palette = if (isSystemInDarkTheme()) darkColorScheme(
                primary = Color(0xFF67E5CD), background = Color(0xFF091421),
                surface = Color(0xFF112337)
            ) else lightColorScheme(primary = Color(0xFF00675E))
            MaterialTheme(colorScheme = palette) {
                Surface(Modifier.fillMaxSize(), color = palette.background) {
                    Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(20.dp)) {
                        Text("CYBERSHIELD   /   LAB", color = palette.primary, style = MaterialTheme.typography.labelLarge)
                        LiveCard()
                        Text("Call screening", style = MaterialTheme.typography.headlineLarge)
                        Card {
                            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Text(when {
                                    held -> "Role selected · All calls allowed"
                                    available -> "Screening role off"
                                    else -> "Screening unavailable"
                                }, style = MaterialTheme.typography.titleLarge)
                                Text("This test service allows every call. It does not identify or block scams. Choosing it may replace your existing caller protection. Use a test device only.")
                                if (available && !held) Button(onClick = {
                                    refresh()
                                    if (available && !held) roles?.let { ask.launch(it.createRequestRoleIntent(role)) }
                                }) { Text("Review system role request") }
                                Text("To change this choice, open system settings and choose your default caller ID and spam app.")
                            }
                        }
                        Text("Caller ID check", style = MaterialTheme.typography.titleLarge)
                        Text("On Android 11 or later, a carrier check may appear for 15 seconds while this screen is active. It cannot establish whether a call is safe.")
                        if (NumberSignal.message.value.isNotEmpty()) {
                            Text(NumberSignal.message.value)
                            Button(onClick = { NumberSignal.clear() }) { Text("Dismiss") }
                        }
                        if (!Listen.running.value) VoiceCard()
                        Text("Mobile Navigation Guard", style = MaterialTheme.typography.titleLarge)
                        var urlInput by remember {
                            mutableStateOf(
                                if (intent?.action == Intent.ACTION_SEND)
                                    NavigationGuard.extractSharedUrl(intent.getStringExtra(Intent.EXTRA_TEXT)) ?: ""
                                else ""
                            )
                        }
                        var verdict by remember { mutableStateOf<GuardVerdict?>(null) }
                        Card {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                OutlinedTextField(
                                    value = urlInput,
                                    onValueChange = { urlInput = it },
                                    label = { Text("Paste or share suspicious URL") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = { verdict = NavigationGuard.assessUrl(urlInput) }) {
                                        Text("Scan Link")
                                    }
                                    if (verdict != null && verdict?.risk != "HIGH") {
                                        OutlinedButton(onClick = {
                                            runCatching {
                                                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(urlInput.trim())))
                                            }
                                        }) { Text("Open in Browser") }
                                    }
                                }
                                verdict?.let { v ->
                                    Text("${v.risk} · ${v.category} (${v.domain})", style = MaterialTheme.typography.titleMedium)
                                    v.reasons.forEach { r -> Text("• $r") }
                                }
                                Text("Local offline URL & domain inspection only; no private browsing history is uploaded or intercepted via MITM.")
                            }
                        }
                        Text("India · Financial cyber fraud", style=MaterialTheme.typography.titleLarge)
                        Text("Contact 1930 promptly or visit cybercrime.gov.in. Never share an OTP with a caller.")
                        Text("Privacy", style = MaterialTheme.typography.titleLarge)
                        Text("No number history, contacts, telemetry or network access requested. The service cannot hear cellular calls. Microphone mode stops when you leave this screen. Use only synthetic audio.")
                    }
                }
            }
        }
    }
}
