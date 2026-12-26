package org.cybershield.lab

import android.annotation.SuppressLint
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

class SafeBrowserActivity : ComponentActivity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        ThreatIntelStore.ensureLoaded(this)

        val initialUrl = intent?.dataString
            ?: intent?.getStringExtra("url")
            ?: "https://example.com"

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF67E5CD),
                    background = Color(0xFF091421),
                    surface = Color(0xFF112337)
                )
            ) {
                var currentUrl by remember { mutableStateOf(initialUrl) }
                var blockedVerdict by remember { mutableStateOf<GuardVerdict?>(NavigationGuard.assessUrl(initialUrl).takeIf { it.risk != "SAFE" }) }
                var redirectChain by remember { mutableStateOf(listOf(initialUrl)) }
                var allowOnceUrl by remember { mutableStateOf<String?>(null) }
                var webViewRef by remember { mutableStateOf<WebView?>(null) }

                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Column(Modifier.safeDrawingPadding().fillMaxSize()) {
                        Row(
                            Modifier.fillMaxWidth().padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("CyberShield Safe Browser", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                            TextButton(onClick = { finish() }) { Text("Close") }
                        }

                        val activeBlock = blockedVerdict
                        if (activeBlock != null && allowOnceUrl != currentUrl) {
                            Card(
                                Modifier.padding(16.dp).fillMaxWidth(),
                                colors = CardDefaults.cardColors(
                                    containerColor = if (activeBlock.risk == "HIGH") Color(0xFF3B1219) else Color(0xFF3A280C)
                                )
                            ) {
                                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("${activeBlock.risk} · ${activeBlock.category}", style = MaterialTheme.typography.titleLarge)
                                    Text("Destination domain: ${activeBlock.domain}")
                                    activeBlock.reasons.forEach { Text("• $it") }
                                    if (redirectChain.size > 1) {
                                        Text("Observed redirect chain (${redirectChain.size} hops): ${redirectChain.takeLast(3).joinToString(" -> ")}")
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Button(onClick = {
                                            if (webViewRef?.canGoBack() == true) {
                                                webViewRef?.goBack()
                                                blockedVerdict = null
                                            } else {
                                                finish()
                                            }
                                        }) { Text("Go Back / Close") }
                                        if (activeBlock.risk != "HIGH") {
                                            OutlinedButton(onClick = {
                                                allowOnceUrl = currentUrl
                                                blockedVerdict = null
                                                webViewRef?.loadUrl(currentUrl)
                                            }) { Text("Proceed with Risk") }
                                        }
                                    }
                                }
                            }
                        } else {
                            AndroidView(
                                modifier = Modifier.weight(1f).fillMaxWidth(),
                                factory = { ctx ->
                                    WebView(ctx).apply {
                                        settings.javaScriptEnabled = true
                                        settings.allowFileAccess = false
                                        webViewClient = object : WebViewClient() {
                                            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                                val target = request?.url?.toString() ?: return false
                                                currentUrl = target
                                                redirectChain = (redirectChain + target).takeLast(10)
                                                if (allowOnceUrl == target) return false
                                                val v = NavigationGuard.assessUrl(target)
                                                if (v.risk == "HIGH" || v.risk == "SUSPICIOUS") {
                                                    RecentDetectionsStore.record(
                                                        this@SafeBrowserActivity,
                                                        source = "SAFE_BROWSER",
                                                        risk = v.risk,
                                                        indicator = v.domain,
                                                        reason = v.reasons.firstOrNull() ?: v.category
                                                    )
                                                    blockedVerdict = v
                                                    return true
                                                }
                                                return false
                                            }
                                        }
                                        webViewRef = this
                                        loadUrl(currentUrl)
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}
