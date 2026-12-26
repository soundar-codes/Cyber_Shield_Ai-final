package org.cybershield.lab

import java.net.URI
import java.util.Locale

data class GuardVerdict(
    val domain: String,
    val risk: String, // "SAFE", "SUSPICIOUS", "HIGH", "UNAVAILABLE"
    val category: String,
    val reasons: List<String>,
    val action: String, // "ALLOW", "WARN", "BLOCK"
    val sourceDomain: String = "",
    val behavioralEvidence: List<String> = emptyList()
)

data class NavContext(
    val sourceUrl: String = "",
    val targetUrl: String = "",
    val redirectChain: List<String> = emptyList(),
    val isRedirect: Boolean = false,
    val isUserGesture: Boolean = true,
    val isNewWindow: Boolean = false,
    val isDownload: Boolean = false,
    val recentNavCount: Int = 0
)

object NavigationGuard {
    private val safeAuthPay = setOf(
        "accounts.google.com", "login.microsoftonline.com", "appleid.apple.com",
        "github.com", "checkout.stripe.com", "api.razorpay.com", "paypal.com",
        "www.paypal.com", "www.google.com", "google.com",
        "onlinesbi.sbi", "www.onlinesbi.sbi", "hdfcbank.com", "www.hdfcbank.com",
        "icicibank.com", "www.icicibank.com", "uidai.gov.in", "npci.org.in", "cybercrime.gov.in"
    )
    private val mediaAppHosts = setOf(
        "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
        "play.google.com", "apps.apple.com", "t.me", "wa.me"
    )
    private val externalAppSchemes = setOf(
        "intent", "vnd.youtube", "market", "tg", "whatsapp", "fb", "instagram", "upi", "tel"
    )
    private val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly")
    private val lookalikeBrands = Regex("(?:paypa1|payp4l|sbi-?kyc|hdfc-?verify|icici-?kyc|npci-?verify|g00gle|micr0soft|amaz0n)", RegexOption.IGNORE_CASE)
    private val riskyExt = Regex("\\.(?:apk|exe|bat|cmd|scr|msi|vbs|ps1)(?:\\?|$)", RegexOption.IGNORE_CASE)
    private val urlExtract = Regex("https?://[^\\s<>\"']+", RegexOption.IGNORE_CASE)

    fun extractSharedUrl(rawText: String?): String? {
        if (rawText.isNullOrBlank()) return null
        return urlExtract.find(rawText)?.value
    }

    fun hostOf(rawUrl: String?): String {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) return ""
        return try {
            (URI(trimmed).host ?: "").lowercase(Locale.US).trimEnd('.')
        } catch (_: Exception) {
            ""
        }
    }

    fun assessUrl(
        rawUrl: String?,
        phishDomains: Set<String> = ThreatIntelStore.phishDomains,
        popupDomains: Set<String> = ThreatIntelStore.popupDomains
    ): GuardVerdict = assessNavigation(NavContext(targetUrl = rawUrl.orEmpty()), phishDomains, popupDomains)

    private fun baseSite(host: String): String {
        val parts = host.split('.').filter { it.isNotEmpty() }
        return if (parts.size >= 2) parts.takeLast(2).joinToString(".") else host
    }

    fun assessNavigation(
        ctx: NavContext,
        phishDomains: Set<String> = ThreatIntelStore.phishDomains,
        popupDomains: Set<String> = ThreatIntelStore.popupDomains
    ): GuardVerdict {
        val trimmed = ctx.targetUrl.trim()
        val sourceHost = hostOf(ctx.sourceUrl)
        if (trimmed.isEmpty()) {
            return GuardVerdict("", "UNAVAILABLE", "No URL provided", listOf("Enter or share an http(s) URL to scan locally."), "ALLOW", sourceHost)
        }

        val scheme = trimmed.substringBefore(':', "").lowercase(Locale.US)
        if (scheme in setOf("javascript", "file", "data")) {
            return GuardVerdict(
                "local-scheme", "HIGH", "Unsafe URI scheme",
                listOf("Blocked non-HTTP executable scheme ($scheme:)."), "BLOCK", sourceHost,
                listOf("Attempted script/local scheme navigation")
            )
        }
        if (scheme in externalAppSchemes) {
            return GuardVerdict(
                "$scheme://", "HIGH", "Unwanted External App Launch",
                listOf("Blocked automatic external application launch ($scheme://) from ${sourceHost.ifEmpty { "webpage" }}."),
                "BLOCK", sourceHost,
                listOf("External app URI scheme ($scheme://)", "Gesture=${ctx.isUserGesture}", "NewWindow=${ctx.isNewWindow}")
            )
        }

        val uri = try { URI(trimmed) } catch (_: Exception) {
            return GuardVerdict("", "SUSPICIOUS", "Malformed URL", listOf("URL could not be parsed cleanly."), "WARN", sourceHost)
        }
        val host = (uri.host ?: "").lowercase(Locale.US).trimEnd('.')
        if (host.isEmpty()) {
            return GuardVerdict("", "SUSPICIOUS", "Missing host", listOf("No valid hostname in destination URL."), "WARN", sourceHost)
        }

        val reasons = mutableListOf<String>()
        val evidence = mutableListOf<String>()
        var high = false

        // 1. Domain & URL Threat Intelligence
        if (host in phishDomains || ThreatIntelStore.checkUrlSha256(trimmed)) {
            reasons += "Matched local OpenPhish phishing intelligence"
            high = true
        }
        if (host in popupDomains) {
            reasons += "Matched malicious advertising/popup domain database"
            high = true
        }
        val storeMatch = ThreatIntelStore.checkDomain(host)
        if (storeMatch.matched && storeMatch.reason !in reasons) {
            reasons += storeMatch.reason
            if (storeMatch.risk == "HIGH") high = true
        }
        if (host.startsWith("xn--") || host.any { it.code > 127 }) {
            reasons += "Internationalized / potential homograph domain"
            high = true
        }
        if (lookalikeBrands.containsMatchIn(host)) {
            reasons += "Brand impersonation / lookalike domain pattern"
            high = true
        }
        if (Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$").matches(host)) {
            reasons += "Direct public IP address host"
        }
        if (host in shorteners) {
            reasons += "URL shortener hides final destination"
        }
        if (riskyExt.containsMatchIn(uri.path ?: "") || ctx.isDownload) {
            val isExe = riskyExt.containsMatchIn(uri.path ?: "")
            if (isExe) {
                reasons += "Automatic executable / APK download destination"
                high = true
            } else {
                reasons += "Unexpected automatic file download requested"
            }
            evidence += "Download triggered from ${sourceHost.ifEmpty { "page" }}"
        }

        // 2. Behavioral Redirection & App-Link Hijack Analysis
        val crossDomain = sourceHost.isNotEmpty() && baseSite(sourceHost) != baseSite(host)
        val sourceRisky = sourceHost.isNotEmpty() && ThreatIntelStore.checkDomain(sourceHost).matched
        val unwantedLegitHijack = (host in mediaAppHosts) && crossDomain &&
            (ctx.isRedirect || !ctx.isUserGesture || ctx.isNewWindow || ctx.redirectChain.size >= 2 || sourceRisky)

        if (unwantedLegitHijack) {
            reasons += "Unexpected cross-domain redirect/app-launch to $host from $sourceHost"
            evidence += "Legitimate destination ($host) triggered without direct user intent (redirect=${ctx.isRedirect}, gesture=${ctx.isUserGesture}, popup=${ctx.isNewWindow})"
        } else if (ctx.isNewWindow && crossDomain && host !in safeAuthPay) {
            reasons += "Blocked unexpected popup/new-tab navigation to $host"
            evidence += "New window/popup requested from $sourceHost"
        } else if ((ctx.isRedirect || !ctx.isUserGesture) && crossDomain && host !in safeAuthPay) {
            reasons += "Automatic cross-domain redirection from $sourceHost to $host"
            evidence += "Non-gesture/HTTP/JS redirect (${ctx.redirectChain.size} hops)"
        }

        if (ctx.redirectChain.size >= 3 || ctx.recentNavCount >= 4) {
            reasons += "Multi-hop redirect chain or loop detected (${ctx.redirectChain.size} hops)"
            evidence += "Redirect hops: ${ctx.redirectChain.takeLast(4).joinToString(" -> ")}"
        }

        // Preserve explicitly user-initiated trusted auth/banking/government/media navigation
        if (reasons.isEmpty() && (host in safeAuthPay || host in mediaAppHosts)) {
            return GuardVerdict(host, "SAFE", "Trusted destination", listOf("User-initiated navigation to verified destination."), "ALLOW", sourceHost)
        }

        return when {
            high -> GuardVerdict(host, "HIGH", "High-Risk Destination / Blocked Redirect", reasons, "BLOCK", sourceHost, evidence)
            reasons.isNotEmpty() -> GuardVerdict(host, "SUSPICIOUS", "Unwanted Redirection Prevented", reasons, "WARN", sourceHost, evidence)
            else -> GuardVerdict(host, "SAFE", "No local threat indicators", listOf("No phishing, lookalike, or unwanted redirection indicators detected."), "ALLOW", sourceHost)
        }
    }
}
