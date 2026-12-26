package org.cybershield.lab

import android.annotation.SuppressLint
import android.app.role.RoleManager
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.os.Build
import android.os.Bundle
import android.os.Message
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.PermissionRequest
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.io.ByteArrayInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class BrowserSheet {
    NONE, TABS, SHIELDS, BOOKMARKS, HISTORY, DOWNLOADS, SETTINGS
}

class SafeBrowserActivity : ComponentActivity() {
    private val pendingIncomingUrl = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        IntelligenceEngine.ensureInitialized(applicationContext)

        val initialRaw = intent?.dataString
            ?: intent?.getStringExtra("url")
            ?: BrowserStore.getHomepage(this)

        setContent {
            val themeModeState = remember { mutableStateOf(BrowserStore.getThemeMode(this)) }
            val dark = when (themeModeState.value) {
                BrowserThemeMode.DARK -> true
                BrowserThemeMode.LIGHT -> false
                BrowserThemeMode.SYSTEM -> isSystemInDarkTheme()
            }
            val colors = if (dark) {
                darkColorScheme(
                    primary = Color(0xFF22D3EE),
                    background = Color(0xFF0B1120),
                    surface = Color(0xFF131C31),
                    error = Color(0xFFEF4444)
                )
            } else {
                lightColorScheme(
                    primary = Color(0xFF0F766E),
                    background = Color(0xFFF8FAFC),
                    surface = Color(0xFFFFFFFF),
                    error = Color(0xFFDC2626)
                )
            }
            MaterialTheme(colorScheme = colors) {
                BrowserShell(
                    initialUrl = initialRaw,
                    incomingUrlState = pendingIncomingUrl,
                    themeModeState = themeModeState,
                    onRequestDefaultBrowser = { requestDefaultBrowserRole() },
                    onShareUrl = { shareUrl(it) },
                    onOpenHub = { startActivity(Intent(this, Home::class.java)) }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val u = intent.dataString ?: intent.getStringExtra("url")
        if (!u.isNullOrBlank()) {
            pendingIncomingUrl.value = u
        }
    }

    private fun requestDefaultBrowserRole() {
        if (Build.VERSION.SDK_INT >= 29) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER) && !rm.isRoleHeld(RoleManager.ROLE_BROWSER)) {
                startActivityForResult(rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER), 701)
                return
            }
        }
        runCatching { startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) }
    }

    private fun shareUrl(url: String) {
        val i = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, url)
        }
        startActivity(Intent.createChooser(i, "Share link"))
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun BrowserShell(
    initialUrl: String,
    incomingUrlState: MutableState<String?>,
    themeModeState: MutableState<BrowserThemeMode>,
    onRequestDefaultBrowser: () -> Unit,
    onShareUrl: (String) -> Unit,
    onOpenHub: () -> Unit
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current

    val initialNormalized = remember(initialUrl) {
        val cleaned = if (BrowserStore.isStripTrackingParams(ctx)) ContentBlocker.stripTrackingParams(initialUrl) else initialUrl
        BrowserStore.resolveOmniboxInput(cleaned, BrowserStore.getSearchEngine(ctx))
    }

    val tabs = remember {
        val saved = BrowserStore.loadSessionTabs(ctx)
        mutableStateListOf<BrowserTab>().apply {
            if (saved.isNotEmpty() && initialUrl == BrowserStore.getHomepage(ctx)) {
                addAll(saved)
            } else {
                add(BrowserTab(url = initialNormalized, title = NavigationGuard.hostOf(initialNormalized).ifEmpty { "CyberShield" }))
            }
        }
    }
    var activeTabIdx by remember { mutableIntStateOf(0) }
    val activeTab = tabs.getOrElse(activeTabIdx) { tabs.first() }

    var omniboxText by remember(activeTab.id) { mutableStateOf(activeTab.url) }
    var isLoading by remember { mutableStateOf(false) }
    var canGoBack by remember { mutableStateOf(false) }
    var canGoForward by remember { mutableStateOf(false) }
    var blockedVerdict by remember { mutableStateOf<GuardVerdict?>(null) }
    var sslErrorHost by remember { mutableStateOf<String?>(null) }
    var compactAlert by remember { mutableStateOf<Pair<String, String>?>(null) } // badge to detail
    var aiPageVerdict by remember { mutableStateOf<WebpageVerdict?>(null) }
    var showAiReasonDialog by remember { mutableStateOf(false) }
    var showFindBar by remember { mutableStateOf(false) }
    var findQuery by remember { mutableStateOf("") }
    var activeSheet by remember { mutableStateOf(BrowserSheet.NONE) }
    var fullscreenView by remember { mutableStateOf<View?>(null) }
    var fullscreenCallback by remember { mutableStateOf<WebChromeClient.CustomViewCallback?>(null) }
    var siteShields by remember(activeTab.url) {
        mutableStateOf(BrowserStore.getSiteShields(ctx, NavigationGuard.hostOf(activeTab.url)))
    }
    var redirectChain by remember { mutableStateOf(listOf(initialNormalized)) }
    var navBurstCount by remember { mutableIntStateOf(0) }
    val allowedOverrides = remember { mutableStateListOf<String>() }
    val webViews = remember { mutableStateMapOf<String, WebView>() }

    fun updateActiveTab(transform: (BrowserTab) -> BrowserTab) {
        if (activeTabIdx in tabs.indices) {
            tabs[activeTabIdx] = transform(tabs[activeTabIdx])
            BrowserStore.saveSessionTabs(ctx, tabs)
        }
    }

    fun navigateTo(rawInput: String, forceNewTab: Boolean = false, isPrivate: Boolean = activeTab.isPrivate) {
        val resolved = BrowserStore.resolveOmniboxInput(rawInput, BrowserStore.getSearchEngine(ctx))
        var target = if (BrowserStore.isStripTrackingParams(ctx)) ContentBlocker.stripTrackingParams(resolved) else resolved
        if (BrowserStore.isHttpsFirst(ctx) && target.startsWith("http://", true)) {
            val h = NavigationGuard.hostOf(target)
            if (h != "localhost" && h != "127.0.0.1") {
                target = "https://" + target.removePrefix("http://")
            }
        }
        val initialAssessment = NavigationGuard.assessNavigation(
            NavContext(targetUrl = target, redirectChain = listOf(target), isUserGesture = true)
        )
        if (forceNewTab) {
            tabs.add(BrowserTab(url = target, title = NavigationGuard.hostOf(target).ifEmpty { "Tab" }, isPrivate = isPrivate))
            activeTabIdx = tabs.lastIndex
        } else {
            updateActiveTab { it.copy(url = target) }
        }
        omniboxText = target
        aiPageVerdict = null
        sslErrorHost = null
        compactAlert = null
        if (initialAssessment.risk == "HIGH" || initialAssessment.risk == "SUSPICIOUS") {
            blockedVerdict = initialAssessment
            updateActiveTab { it.copy(redirectsBlocked = it.redirectsBlocked + 1) }
        } else {
            blockedVerdict = null
            webViews[tabs[activeTabIdx].id]?.loadUrl(target)
        }
    }

    // Handle external ACTION_VIEW intents delivered to existing activity
    val incoming = incomingUrlState.value
    LaunchedEffect(incoming) {
        if (!incoming.isNullOrBlank()) {
            incomingUrlState.value = null
            navigateTo(incoming, forceNewTab = true, isPrivate = false)
        }
    }

    // Check initial URL before first load
    LaunchedEffect(activeTab.id) {
        val initCheck = NavigationGuard.assessNavigation(
            NavContext(targetUrl = activeTab.url, redirectChain = listOf(activeTab.url), isUserGesture = true)
        )
        if (initCheck.risk == "HIGH" || initCheck.risk == "SUSPICIOUS") {
            blockedVerdict = initCheck
        }
    }

    Scaffold(
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    // Security status + Shields trigger
                    val shieldColor = when {
                        sslErrorHost != null || blockedVerdict?.risk == "HIGH" || aiPageVerdict?.risk == "HIGH" -> Color(0xFFEF4444)
                        aiPageVerdict?.risk == "SUSPICIOUS" || blockedVerdict?.risk == "SUSPICIOUS" -> Color(0xFFF59E0B)
                        !siteShields.shieldsEnabled -> Color(0xFF94A3B8)
                        else -> Color(0xFF10B981)
                    }
                    Surface(
                        color = shieldColor.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.clickable { activeSheet = BrowserSheet.SHIELDS }
                    ) {
                        val totalBlocked = activeTab.adsBlocked + activeTab.trackersBlocked
                        Text(
                            text = if (activeTab.isPrivate) "PVT·$totalBlocked" else "🛡 $totalBlocked",
                            color = shieldColor,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp)
                        )
                    }

                    OutlinedTextField(
                        value = omniboxText,
                        onValueChange = { omniboxText = it },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("Search or enter URL") },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                        keyboardActions = KeyboardActions(onGo = {
                            focusManager.clearFocus()
                            navigateTo(omniboxText)
                        })
                    )

                    // Tab count switcher button
                    OutlinedButton(
                        onClick = { activeSheet = BrowserSheet.TABS },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text("${tabs.size}")
                    }

                    TextButton(
                        onClick = { activeSheet = BrowserSheet.SETTINGS },
                        contentPadding = PaddingValues(horizontal = 6.dp)
                    ) { Text("⋮", fontWeight = FontWeight.Bold) }
                }

                if (isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(2.dp))
                }

                // Compact non-intrusive security chips (SCAM DETECTED, SUSPICIOUS, REDIRECTION BLOCKED, etc.)
                val activeChip: Pair<String, String>? = when {
                    compactAlert != null -> compactAlert
                    aiPageVerdict != null && aiPageVerdict!!.risk != "SAFE" -> {
                        val label = if (aiPageVerdict!!.risk == "HIGH") "SCAM DETECTED" else "SUSPICIOUS"
                        label to "${aiPageVerdict!!.category} (${aiPageVerdict!!.latencyMs} ms)"
                    }
                    else -> null
                }
                if (activeChip != null) {
                    Surface(
                        color = Color(0xFF7F1D1D).copy(alpha = 0.92f),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth().clickable { showAiReasonDialog = true }
                    ) {
                        Row(
                            Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                "${activeChip.first} · ${activeChip.second}",
                                color = Color.White,
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                "✕",
                                color = Color.White,
                                modifier = Modifier.padding(start = 8.dp).clickable {
                                    compactAlert = null
                                    aiPageVerdict = null
                                }
                            )
                        }
                    }
                }

                if (showFindBar) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(
                            value = findQuery,
                            onValueChange = {
                                findQuery = it
                                webViews[activeTab.id]?.findAllAsync(it)
                            },
                            singleLine = true,
                            placeholder = { Text("Find in page") },
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { webViews[activeTab.id]?.findNext(true) }) { Text("Next") }
                        TextButton(onClick = {
                            showFindBar = false
                            webViews[activeTab.id]?.clearMatches()
                        }) { Text("Close") }
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = false,
                    enabled = canGoBack,
                    onClick = { webViews[activeTab.id]?.goBack() },
                    icon = { Text("◀") },
                    label = { Text("Back") }
                )
                NavigationBarItem(
                    selected = false,
                    enabled = canGoForward,
                    onClick = { webViews[activeTab.id]?.goForward() },
                    icon = { Text("▶") },
                    label = { Text("Fwd") }
                )
                NavigationBarItem(
                    selected = false,
                    onClick = {
                        val wv = webViews[activeTab.id]
                        if (isLoading) wv?.stopLoading() else wv?.reload()
                    },
                    icon = { Text(if (isLoading) "✕" else "↻") },
                    label = { Text(if (isLoading) "Stop" else "Reload") }
                )
                NavigationBarItem(
                    selected = false,
                    onClick = { activeSheet = BrowserSheet.BOOKMARKS },
                    icon = { Text("★") },
                    label = { Text("Saved") }
                )
                NavigationBarItem(
                    selected = false,
                    onClick = onOpenHub,
                    icon = { Text("🛡") },
                    label = { Text("Shield") }
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            if (sslErrorHost != null) {
                // Hard TLS interstitial — NEVER bypasses invalid certificates
                Column(
                    modifier = Modifier.fillMaxSize().padding(20.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF450A0A))) {
                        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("TLS CERTIFICATE BLOCKED", color = Color(0xFFFCA5A5), fontWeight = FontWeight.Bold)
                            Text("Connection to $sslErrorHost is not private. CyberShield refused the untrusted certificate.", color = Color.White)
                            Button(onClick = {
                                sslErrorHost = null
                                webViews[activeTab.id]?.goBack()
                            }) { Text("Return to Safety") }
                        }
                    }
                }
            } else if (blockedVerdict != null) {
                val activeBlock = blockedVerdict!!
                Column(
                    modifier = Modifier.fillMaxSize().padding(20.dp),
                    verticalArrangement = Arrangement.Center
                ) {
                    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF3F1219))) {
                        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("REDIRECTION BLOCKED · ${activeBlock.risk}", color = Color(0xFFFCA5A5), fontWeight = FontWeight.Bold)
                            Text(activeBlock.category, style = MaterialTheme.typography.titleMedium, color = Color.White)
                            Text("Destination: ${activeBlock.domain}", color = Color(0xFFE2E8F0))
                            activeBlock.reasons.forEach { Text("• $it", color = Color(0xFFE2E8F0)) }
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        blockedVerdict = null
                                        val wv = webViews[activeTab.id]
                                        if (wv != null && wv.canGoBack()) wv.goBack()
                                    }
                                ) { Text("Go Back") }
                                OutlinedButton(
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        allowedOverrides.add("${activeBlock.sourceDomain}->${activeTab.url}")
                                        blockedVerdict = null
                                        if (activeTab.url.startsWith("http://") || activeTab.url.startsWith("https://")) {
                                            webViews[activeTab.id]?.loadUrl(activeTab.url)
                                        }
                                    }
                                ) { Text("Proceed with Risk") }
                            }
                        }
                    }
                }
            } else {
                // Render the active tab's WebView
                key(activeTab.id) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { context ->
                            WebView(context).apply {
                                webViews[activeTab.id] = this
                                settings.javaScriptEnabled = true
                                settings.domStorageEnabled = !activeTab.isPrivate
                                settings.allowFileAccess = false
                                settings.allowContentAccess = false
                                settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                                settings.setSupportMultipleWindows(true)
                                settings.javaScriptCanOpenWindowsAutomatically = false
                                if (activeTab.desktopMode) {
                                    settings.userAgentString = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                                }
                                CookieManager.getInstance().setAcceptThirdPartyCookies(
                                    this,
                                    !siteShields.blockThirdPartyCookies && !activeTab.isPrivate
                                )

                                setDownloadListener { dlUrl, _, contentDisp, _, _ ->
                                    compactAlert = "SUSPICIOUS DOCUMENT" to "Scanning download before open..."
                                    scope.launch(Dispatchers.IO) {
                                        val item = DownloadShield.inspectAndScanDownload(ctx, dlUrl, contentDisp)
                                        withContext(Dispatchers.Main) {
                                            compactAlert = "${item.risk} · ${item.fileName}" to item.category
                                            if (item.risk == "HIGH") {
                                                RecentDetectionsStore.record(ctx, "DOWNLOAD", "HIGH", item.fileName, item.category)
                                            }
                                        }
                                    }
                                }

                                webChromeClient = object : WebChromeClient() {
                                    override fun onReceivedTitle(view: WebView?, title: String?) {
                                        if (!title.isNullOrBlank()) {
                                            updateActiveTab { it.copy(title = title) }
                                        }
                                    }

                                    override fun onShowCustomView(view: View?, callback: CustomViewCallback?) {
                                        fullscreenView = view
                                        fullscreenCallback = callback
                                    }

                                    override fun onHideCustomView() {
                                        fullscreenView = null
                                        fullscreenCallback?.onCustomViewHidden()
                                        fullscreenCallback = null
                                    }

                                    override fun onGeolocationPermissionsShowPrompt(origin: String?, callback: GeolocationPermissions.Callback?) {
                                        val allow = BrowserStore.getSiteShields(ctx, NavigationGuard.hostOf(origin)).locationAllowed
                                        callback?.invoke(origin, allow, false)
                                        if (!allow) compactAlert = "PERMISSION BLOCKED" to "Location blocked for ${NavigationGuard.hostOf(origin)}"
                                    }

                                    override fun onPermissionRequest(request: PermissionRequest?) {
                                        val origin = request?.origin?.toString()
                                        val ss = BrowserStore.getSiteShields(ctx, NavigationGuard.hostOf(origin))
                                        val wantsCam = request?.resources?.contains(PermissionRequest.RESOURCE_VIDEO_CAPTURE) == true
                                        val wantsMic = request?.resources?.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE) == true
                                        if ((wantsCam && !ss.cameraAllowed) || (wantsMic && !ss.micAllowed)) {
                                            request?.deny()
                                            compactAlert = "PERMISSION BLOCKED" to "Camera/Mic blocked for ${NavigationGuard.hostOf(origin)}"
                                        } else {
                                            request?.grant(request.resources)
                                        }
                                    }

                                    override fun onCreateWindow(
                                        view: WebView?,
                                        isDialog: Boolean,
                                        isUserGesture: Boolean,
                                        resultMsg: Message?
                                    ): Boolean {
                                        val href = view?.hitTestResult?.extra ?: ""
                                        val cur = view?.url ?: activeTab.url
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
                                            updateActiveTab { it.copy(redirectsBlocked = it.redirectsBlocked + 1) }
                                            RecentDetectionsStore.record(ctx, "SAFE_BROWSER", v.risk, v.domain, "Popup / new-tab blocked")
                                            compactAlert = "REDIRECTION BLOCKED" to "Popup blocked (${v.domain})"
                                            blockedVerdict = v
                                        }
                                        return false
                                    }
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                                        handler?.cancel()
                                        sslErrorHost = NavigationGuard.hostOf(error?.url ?: activeTab.url)
                                    }

                                    override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                                        val reqUrl = request?.url?.toString() ?: return null
                                        if (request.isForMainFrame) return null
                                        val dec = ContentBlocker.evaluateRequest(
                                            activeTab.url,
                                            reqUrl,
                                            siteShields.shieldsEnabled && siteShields.blockAdsAndTrackers
                                        )
                                        if (dec.type != ContentBlockType.ALLOW) {
                                            post {
                                                when (dec.type) {
                                                    ContentBlockType.AD_BLOCKED -> updateActiveTab { it.copy(adsBlocked = it.adsBlocked + 1) }
                                                    ContentBlockType.TRACKER_BLOCKED -> updateActiveTab { it.copy(trackersBlocked = it.trackersBlocked + 1) }
                                                    ContentBlockType.MALWARE_BLOCKED -> updateActiveTab { it.copy(redirectsBlocked = it.redirectsBlocked + 1) }
                                                    ContentBlockType.ALLOW -> Unit
                                                }
                                            }
                                            return WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                                        }
                                        return null
                                    }

                                    private fun inspectTarget(target: String, isRedirect: Boolean, hasGesture: Boolean): Boolean {
                                        val prev = url ?: activeTab.url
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
                                        redirectChain = nextChain
                                        if (v.risk == "HIGH" || v.risk == "SUSPICIOUS") {
                                            updateActiveTab { it.copy(redirectsBlocked = it.redirectsBlocked + 1) }
                                            RecentDetectionsStore.record(ctx, "SAFE_BROWSER", v.risk, v.domain, v.reasons.firstOrNull() ?: v.category)
                                            compactAlert = "REDIRECTION BLOCKED" to "${v.domain} · ${v.category}"
                                            blockedVerdict = v
                                            return true
                                        }
                                        return false
                                    }

                                    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                        val target = request?.url?.toString() ?: return false
                                        return inspectTarget(target, request.isRedirect, request.hasGesture())
                                    }

                                    override fun onPageStarted(view: WebView?, urlStr: String?, favicon: Bitmap?) {
                                        super.onPageStarted(view, urlStr, favicon)
                                        isLoading = true
                                        if (!urlStr.isNullOrBlank()) {
                                            omniboxText = urlStr
                                            updateActiveTab { it.copy(url = urlStr) }
                                            siteShields = BrowserStore.getSiteShields(ctx, NavigationGuard.hostOf(urlStr))
                                            canGoBack = view?.canGoBack() == true
                                            canGoForward = view?.canGoForward() == true
                                            if (urlStr != activeTab.url && inspectTarget(urlStr, isRedirect = true, hasGesture = false)) {
                                                view?.stopLoading()
                                            }
                                        }
                                    }

                                    override fun onPageFinished(view: WebView?, urlStr: String?) {
                                        super.onPageFinished(view, urlStr)
                                        isLoading = false
                                        canGoBack = view?.canGoBack() == true
                                        canGoForward = view?.canGoForward() == true
                                        val curUrl = urlStr ?: activeTab.url
                                        BrowserStore.addHistory(ctx, view?.title ?: curUrl, curUrl, activeTab.isPrivate)

                                        // Inject cosmetic CSS rules (EasyList-compatible + best-effort YouTube ad containers)
                                        if (siteShields.shieldsEnabled && siteShields.cosmeticFiltering) {
                                            val css = ContentBlocker.cosmeticCssForHost(NavigationGuard.hostOf(curUrl))
                                            val js = "(function(){var s=document.createElement('style');s.textContent=${org.json.JSONObject.quote(css)};(document.head||document.documentElement).appendChild(s);})();"
                                            view?.evaluateJavascript(js, null)
                                        }

                                        // Real-time AI Webpage Protection (privacy-preserving DOM text scan)
                                        if (BrowserStore.isAiPageScanEnabled(ctx) && (curUrl.startsWith("http://") || curUrl.startsWith("https://"))) {
                                            view?.evaluateJavascript(WebpageAiAnalyzer.DOM_EXTRACTION_JS) { jsonResult ->
                                                if (!jsonResult.isNullOrBlank() && jsonResult != "null") {
                                                    scope.launch(Dispatchers.IO) {
                                                        val unquoted = runCatching { org.json.JSONTokener(jsonResult).nextValue()?.toString() }.getOrNull() ?: jsonResult
                                                        val v = WebpageAiAnalyzer.analyzeExtractedJson(ctx, curUrl, unquoted)
                                                        withContext(Dispatchers.Main) {
                                                            aiPageVerdict = v
                                                            if (v.risk != "SAFE") {
                                                                RecentDetectionsStore.record(ctx, "WEBPAGE_AI", v.risk, NavigationGuard.hostOf(curUrl), v.category)
                                                                val hl = WebpageAiAnalyzer.buildHighlightJs(v.highlightedSnippets)
                                                                if (hl.isNotEmpty()) view.evaluateJavascript(hl, null)
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                loadUrl(activeTab.url)
                            }
                        },
                        update = { wv ->
                            canGoBack = wv.canGoBack()
                            canGoForward = wv.canGoForward()
                        }
                    )
                }
            }

            // Fullscreen video overlay (YouTube & HTML5 players)
            if (fullscreenView != null) {
                AndroidView(
                    modifier = Modifier.fillMaxSize().background(Color.Black),
                    factory = { c ->
                        FrameLayout(c).apply {
                            (fullscreenView?.parent as? ViewGroup)?.removeView(fullscreenView)
                            addView(fullscreenView)
                        }
                    }
                )
            }
        }
    }

    if (showAiReasonDialog && aiPageVerdict != null) {
        val v = aiPageVerdict!!
        AlertDialog(
            onDismissRequest = { showAiReasonDialog = false },
            title = { Text("${v.risk} · ${v.category}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("On-device AI latency: ${v.latencyMs} ms")
                    v.reasons.forEach { Text("• $it") }
                }
            },
            confirmButton = { TextButton(onClick = { showAiReasonDialog = false }) { Text("Close") } }
        )
    }

    // Bottom sheets for Tabs, Shields, Bookmarks, History, Downloads, Settings
    if (activeSheet != BrowserSheet.NONE) {
        AlertDialog(
            onDismissRequest = { activeSheet = BrowserSheet.NONE },
            title = {
                Text(
                    when (activeSheet) {
                        BrowserSheet.TABS -> "Tabs (${tabs.size})"
                        BrowserSheet.SHIELDS -> "CyberShields · ${NavigationGuard.hostOf(activeTab.url).ifEmpty { "Site" }}"
                        BrowserSheet.BOOKMARKS -> "Bookmarks"
                        BrowserSheet.HISTORY -> "History"
                        BrowserSheet.DOWNLOADS -> "Downloads & Scans"
                        BrowserSheet.SETTINGS -> "Browser Settings & Tools"
                        BrowserSheet.NONE -> ""
                    }
                )
            },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 380.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    when (activeSheet) {
                        BrowserSheet.TABS -> {
                            item {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = {
                                        activeSheet = BrowserSheet.NONE
                                        navigateTo(BrowserStore.getHomepage(ctx), forceNewTab = true, isPrivate = false)
                                    }) { Text("+ New Tab") }
                                    OutlinedButton(onClick = {
                                        activeSheet = BrowserSheet.NONE
                                        navigateTo(BrowserStore.getHomepage(ctx), forceNewTab = true, isPrivate = true)
                                    }) { Text("+ Private") }
                                }
                            }
                            items(tabs.indices.toList()) { idx ->
                                val t = tabs[idx]
                                Row(
                                    Modifier.fillMaxWidth().clickable {
                                        activeTabIdx = idx
                                        omniboxText = t.url
                                        activeSheet = BrowserSheet.NONE
                                    }.padding(6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        (if (t.isPrivate) "[PVT] " else "") + t.title,
                                        fontWeight = if (idx == activeTabIdx) FontWeight.Bold else FontWeight.Normal,
                                        modifier = Modifier.weight(1f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (tabs.size > 1) {
                                        Text("✕", modifier = Modifier.padding(start = 10.dp).clickable {
                                            webViews.remove(t.id)?.destroy()
                                            tabs.removeAt(idx)
                                            if (activeTabIdx >= tabs.size) activeTabIdx = tabs.lastIndex
                                            BrowserStore.saveSessionTabs(ctx, tabs)
                                        })
                                    }
                                }
                            }
                        }
                        BrowserSheet.SHIELDS -> {
                            val host = NavigationGuard.hostOf(activeTab.url)
                            item {
                                Text("Ads blocked: ${activeTab.adsBlocked} · Trackers blocked: ${activeTab.trackersBlocked} · Redirects blocked: ${activeTab.redirectsBlocked}")
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text("Site Shields Enabled", modifier = Modifier.weight(1f))
                                    Switch(checked = siteShields.shieldsEnabled, onCheckedChange = {
                                        siteShields = siteShields.copy(shieldsEnabled = it)
                                        BrowserStore.setSiteShields(ctx, host, siteShields)
                                        webViews[activeTab.id]?.reload()
                                    })
                                }
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text("Block Ads & Trackers", modifier = Modifier.weight(1f))
                                    Switch(checked = siteShields.blockAdsAndTrackers, onCheckedChange = {
                                        siteShields = siteShields.copy(blockAdsAndTrackers = it)
                                        BrowserStore.setSiteShields(ctx, host, siteShields)
                                        webViews[activeTab.id]?.reload()
                                    })
                                }
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text("Cosmetic Element Hiding", modifier = Modifier.weight(1f))
                                    Switch(checked = siteShields.cosmeticFiltering, onCheckedChange = {
                                        siteShields = siteShields.copy(cosmeticFiltering = it)
                                        BrowserStore.setSiteShields(ctx, host, siteShields)
                                        webViews[activeTab.id]?.reload()
                                    })
                                }
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text("Desktop Website Mode", modifier = Modifier.weight(1f))
                                    Switch(checked = activeTab.desktopMode, onCheckedChange = { dm ->
                                        updateActiveTab { it.copy(desktopMode = dm) }
                                        webViews[activeTab.id]?.let { wv ->
                                            wv.settings.userAgentString = if (dm) "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36" else null
                                            wv.reload()
                                        }
                                    })
                                }
                            }
                        }
                        BrowserSheet.BOOKMARKS -> {
                            item {
                                val isSaved = BrowserStore.getBookmarks(ctx).any { it.url == activeTab.url }
                                Button(onClick = {
                                    BrowserStore.toggleBookmark(ctx, activeTab.title, activeTab.url)
                                    activeSheet = BrowserSheet.NONE
                                }) { Text(if (isSaved) "Remove Current Bookmark" else "Bookmark Current Page") }
                            }
                            items(BrowserStore.getBookmarks(ctx)) { b ->
                                Column(Modifier.fillMaxWidth().clickable {
                                    activeSheet = BrowserSheet.NONE
                                    navigateTo(b.url)
                                }.padding(4.dp)) {
                                    Text(b.title, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(b.url, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                        BrowserSheet.HISTORY -> {
                            items(BrowserStore.getHistory(ctx).take(30)) { h ->
                                Column(Modifier.fillMaxWidth().clickable {
                                    activeSheet = BrowserSheet.NONE
                                    navigateTo(h.url)
                                }.padding(4.dp)) {
                                    Text(h.title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(h.url, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                        BrowserSheet.DOWNLOADS -> {
                            val dls = BrowserStore.getDownloads(ctx)
                            if (dls.isEmpty()) {
                                item { Text("No intercepted browser downloads yet.") }
                            } else {
                                items(dls) { d ->
                                    Column(Modifier.padding(4.dp)) {
                                        Text("${d.risk} · ${d.fileName}", fontWeight = FontWeight.Medium)
                                        Text("${d.category} (${d.completeness})", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                        BrowserSheet.SETTINGS -> {
                            item {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = {
                                        activeSheet = BrowserSheet.NONE
                                        showFindBar = true
                                    }) { Text("Find in Page") }
                                    OutlinedButton(onClick = {
                                        activeSheet = BrowserSheet.NONE
                                        onShareUrl(activeTab.url)
                                    }) { Text("Share") }
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = { activeSheet = BrowserSheet.HISTORY }) { Text("History") }
                                    OutlinedButton(onClick = { activeSheet = BrowserSheet.DOWNLOADS }) { Text("Downloads") }
                                }
                                Text("Search Engine: ${BrowserStore.getSearchEngine(ctx).label}", fontWeight = FontWeight.Medium)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SearchEngine.entries.forEach { se ->
                                        FilterChip(
                                            selected = BrowserStore.getSearchEngine(ctx) == se,
                                            onClick = { BrowserStore.setSearchEngine(ctx, se) },
                                            label = { Text(se.label) }
                                        )
                                    }
                                }
                                Text("Theme: ${themeModeState.value.label}", fontWeight = FontWeight.Medium)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    BrowserThemeMode.entries.forEach { tm ->
                                        FilterChip(
                                            selected = themeModeState.value == tm,
                                            onClick = {
                                                themeModeState.value = tm
                                                BrowserStore.setThemeMode(ctx, tm)
                                            },
                                            label = { Text(tm.label) }
                                        )
                                    }
                                }
                                Button(onClick = onRequestDefaultBrowser) { Text("Set as Default Browser") }
                                OutlinedButton(onClick = {
                                    BrowserStore.clearBrowsingData(ctx, clearHistory = true, clearDownloads = true)
                                    CookieManager.getInstance().removeAllCookies(null)
                                    WebStorage.getInstance().deleteAllData()
                                    webViews.values.forEach {
                                        it.clearHistory()
                                        it.clearCache(true)
                                    }
                                    activeSheet = BrowserSheet.NONE
                                }) { Text("Clear Browsing Data") }
                            }
                        }
                        BrowserSheet.NONE -> Unit
                    }
                }
            },
            confirmButton = { TextButton(onClick = { activeSheet = BrowserSheet.NONE }) { Text("Done") } }
        )
    }
}
