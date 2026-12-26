package org.cybershield.lab

import java.net.URI
import java.util.Locale

data class GuardVerdict(
    val domain: String,
    val risk: String, // "SAFE", "SUSPICIOUS", "HIGH", "UNAVAILABLE"
    val category: String,
    val reasons: List<String>,
    val action: String // "ALLOW", "WARN", "BLOCK"
)

object NavigationGuard {
    private val safeAuthPay = setOf(
        "accounts.google.com", "login.microsoftonline.com", "appleid.apple.com",
        "github.com", "checkout.stripe.com", "api.razorpay.com", "paypal.com",
        "www.paypal.com", "youtube.com", "www.youtube.com", "netflix.com", "www.netflix.com",
        "www.google.com", "google.com"
    )
    private val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly")
    private val lookalikeBrands = Regex("(?:paypa1|payp4l|sbi-?kyc|hdfc-?verify|icici-?kyc|npci-?verify|g00gle|micr0soft|amaz0n)", RegexOption.IGNORE_CASE)
    private val riskyExt = Regex("\\.(?:apk|exe|bat|cmd|scr|msi|vbs|ps1)(?:\\?|$)", RegexOption.IGNORE_CASE)
    private val urlExtract = Regex("https?://[^\\s<>\"']+", RegexOption.IGNORE_CASE)

    fun extractSharedUrl(rawText: String?): String? {
        if (rawText.isNullOrBlank()) return null
        return urlExtract.find(rawText)?.value
    }

    fun assessUrl(
        rawUrl: String?,
        phishDomains: Set<String> = ThreatIntelStore.phishDomains,
        popupDomains: Set<String> = ThreatIntelStore.popupDomains
    ): GuardVerdict {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return GuardVerdict("", "UNAVAILABLE", "No URL provided", listOf("Enter or share an http(s) URL to scan locally."), "ALLOW")
        }
        val lower = trimmed.lowercase(Locale.US)
        if (lower.startsWith("javascript:") || lower.startsWith("file:") || lower.startsWith("intent:")) {
            return GuardVerdict("local-scheme", "HIGH", "Unsafe URI scheme", listOf("Blocked non-HTTP executable or intent scheme."), "BLOCK")
        }
        val uri = try { URI(trimmed) } catch (_: Exception) {
            return GuardVerdict("", "SUSPICIOUS", "Malformed URL", listOf("URL could not be parsed cleanly."), "WARN")
        }
        val host = (uri.host ?: "").lowercase(Locale.US).trimEnd('.')
        if (host.isEmpty()) {
            return GuardVerdict("", "SUSPICIOUS", "Missing host", listOf("No valid hostname in destination URL."), "WARN")
        }
        if (host in safeAuthPay) {
            return GuardVerdict(host, "SAFE", "Verified authentication/streaming host", listOf("Known trusted destination; no local risk indicators."), "ALLOW")
        }
        if (host == "localhost" || host == "127.0.0.1") {
            return GuardVerdict(host, "SAFE", "Local development host", listOf("Loopback development address."), "ALLOW")
        }

        val reasons = mutableListOf<String>()
        var high = false
        if (host in phishDomains) {
            reasons += "Matched local OpenPhish phishing reputation database"
            high = true
        }
        if (host in popupDomains) {
            reasons += "Matched local malicious advertising/popup domain database"
            high = true
        }
        if (ThreatIntelStore.checkUrlSha256(trimmed)) {
            reasons += "Matched signed OpenPhish URL threat feed"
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
            reasons += "Direct public IP address host instead of domain"
        }
        if (host in shorteners) {
            reasons += "URL shortener hides final destination"
        }
        if (riskyExt.containsMatchIn(uri.path ?: "")) {
            reasons += "Suspicious executable or APK download destination"
            high = true
        }

        return when {
            high -> GuardVerdict(host, "HIGH", "High-Risk Destination", reasons, "BLOCK")
            reasons.isNotEmpty() -> GuardVerdict(host, "SUSPICIOUS", "Suspicious Link", reasons, "WARN")
            else -> GuardVerdict(host, "SAFE", "No local threat indicators", listOf("No phishing, lookalike, or risky download patterns detected locally."), "ALLOW")
        }
    }
}
