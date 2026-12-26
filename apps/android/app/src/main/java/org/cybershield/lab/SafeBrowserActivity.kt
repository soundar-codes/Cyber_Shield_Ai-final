package org.cybershield.lab

import android.annotation.SuppressLint
import android.os.Bundle
import android.os.Message
import android.view.WindowManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
        if ((applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        ThreatIntelStore.ensureLoaded(this)

        val initialUrl = intent?.dataString
            ?: intent?.getStringExtra("url")
            ?: "https://example.com"

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF22D3EE),
                    background = Color(0xFF060D1A),
                    surface = Color(0xFF0F1B2E)
                )
            ) {
                var currentUrl by remember { mutableStateOf(initialUrl) }
                var sourceUrl by remember { mutableStateOf("") }
                var blockedVerdict by remember {
                    mutableStateOf<GuardVerdict?>(
                        NavigationGuard.assessNavigation(NavContext(targetUrl = initialUrl)).takeIf { it.risk != "SAFE" }
                    )
                }
                var redirectChain by remember { mutableStateOf(listOf(initialUrl)) }
                val allowedOverrides = remember { mutableStateSetOf<String>() }
                var webViewRef by remember { mutableStateOf<WebView?>(null) }
                var navBurstCount by remember { mutableStateOf(0) }

                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Column(Modifier.safeDrawingPadding().fillMaxSize()) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text("CyberShield Safe Browser", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                                Text(currentUrl.take(56), style = MaterialTheme.typography.bodySmall, color = Color(0xFF94A3B8))
                            }
                            TextButton(onClick = { finish() }) { Text("Close") }
                        }

                        val activeBlock = blockedVerdict
                        if (activeBlock != null && "${activeBlock.sourceDomain}->${currentUrl}" !in allowedOverrides) {
                            Card(
                                Modifier.padding(16.dp).fillMaxWidth().verticalScroll(rememberScrollState()),
                                colors = CardDefaults.cardColors(
                                    containerColor = if (activeBlock.risk == "HIGH") Color(0xFF3B1219) else Color(0xFF3A280C)
                                )
                            ) {
                                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text(
                                        "CYBERSHIELD AI — UNWANTED REDIRECTION PREVENTED",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = if (activeBlock.risk == "HIGH") Color(0xFFFCA5A5) else Color(0xFFFCD34D)
                                    )
                                    Text("${activeBlock.risk} · ${activeBlock.category}", style = MaterialTheme.typography.titleLarge)
                                    if (activeBlock.sourceDomain.isNotEmpty()) {
                                        Text("Source website: ${activeBlock.sourceDomain}", style = MaterialTheme.typography.bodyMedium)
                                    }
                                    Text("Requested destination: ${activeBlock.domain}", style = MaterialTheme.typography.bodyMedium)
                                    Text("Reason for interception:", style = MaterialTheme.typography.titleSmall)
                                    activeBlock.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                                    if (activeBlock.behavioralEvidence.isNotEmpty()) {
                                        Text("Behavioral evidence:", style = MaterialTheme.typography.titleSmall)
                                        activeBlock.behavioralEvidence.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Button(
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                if (webViewRef?.canGoBack() == true) {
                                                    webViewRef?.goBack()
                                                    blockedVerdict = null
                                                } else {
                                                    finish()
                                                }
                                            }
                                        ) { Text("Go Back") }
                                        OutlinedButton(
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                allowedOverrides.add("${activeBlock.sourceDomain}->${currentUrl}")
                                                blockedVerdict = null
                                                if (currentUrl.startsWith("http://") || currentUrl.startsWith("https://")) {
                                                    webViewRef?.loadUrl(currentUrl)
                                                }
                                            }
                                        ) { Text("Proceed with Risk") }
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
                                        settings.setSupportMultipleWindows(true)
                                        settings.javaScriptCanOpenWindowsAutomatically = false

                                        setDownloadListener { dlUrl, _, _, _, _ ->
                                            val cur = url ?: currentUrl
                                            val v = NavigationGuard.assessNavigation(
                                                NavContext(
                                                    sourceUrl = cur,
                                                    targetUrl = dlUrl,
                                                    redirectChain = redirectChain + dlUrl,
                                                    isDownload = true,
                                                    isUserGesture = false
                                                )
                                            )
                                            RecentDetectionsStore.record(
                                                this@SafeBrowserActivity,
                                                source = "SAFE_BROWSER",
                                                risk = v.risk,
                                                indicator = v.domain,
                                                reason = v.reasons.firstOrNull() ?: "Download intercepted"
                                            )
                                            sourceUrl = cur
                                            currentUrl = dlUrl
                                            blockedVerdict = v
                                        }

                                        webChromeClient = object : WebChromeClient() {
                                            override fun onCreateWindow(
                                                view: WebView?,
                                                isDialog: Boolean,
                                                isUserGesture: Boolean,
                                                resultMsg: Message?
                                            ): Boolean {
                                                val href = view?.hitTestResult?.extra ?: ""
                                                val cur = view?.url ?: currentUrl
                                                val v = NavigationGuard.assessNavigation(
                                                    NavContext(
                                                        sourceUrl = cur,
                                                        targetUrl = href.ifEmpty { "about:popup" },
                                                        redirectChain = redirectChain,
                                                        isNewWindow = true,
                                                        isUserGesture = isUserGesture
                                                    )
                                                )
                                                if (v.risk != "SAFE") {
                                                    RecentDetectionsStore.record(
                                                        this@SafeBrowserActivity,
                                                        source = "SAFE_BROWSER",
                                                        risk = v.risk,
                                                        indicator = v.domain,
                                                        reason = "Popup / new-tab blocked"
                                                    )
                                                    sourceUrl = cur
                                                    currentUrl = href.ifEmpty { cur }
                                                    blockedVerdict = v
                                                    return false
                                                }
                                                return false
                                            }
                                        }

                                        webViewClient = object : WebViewClient() {
                                            private fun inspectTarget(target: String, isRedirect: Boolean, hasGesture: Boolean): Boolean {
                                                val prev = url ?: sourceUrl
                                                val key = "${NavigationGuard.hostOf(prev)}->$target"
                                                if (key in allowedOverrides) return false
                                                navBurstCount++
                                                val nextChain = (redirectChain + target).takeLast(10)
                                                val v = NavigationGuard.assessNavigation(
                                                    NavContext(
                                                        sourceUrl = prev,
                                                        targetUrl = target,
                                                        redirectChain = nextChain,
                                                        isRedirect = isRedirect,
                                                        isUserGesture = hasGesture,
                                                        recentNavCount = navBurstCount
                                                    )
                                                )
                                                sourceUrl = prev
                                                currentUrl = target
                                                redirectChain = nextChain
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

                                            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                                val target = request?.url?.toString() ?: return false
                                                return inspectTarget(target, request.isRedirect, request.hasGesture())
                                            }

                                            override fun onPageStarted(view: WebView?, urlStr: String?, favicon: android.graphics.Bitmap?) {
                                                super.onPageStarted(view, urlStr, favicon)
                                                if (urlStr != null && urlStr != currentUrl) {
                                                    // Catches JavaScript window.location / meta-refresh redirects
                                                    if (inspectTarget(urlStr, isRedirect = true, hasGesture = false)) {
                                                        view?.stopLoading()
                                                    }
                                                }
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
