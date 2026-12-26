package org.cybershield.lab

import java.net.URI
import java.util.Locale

enum class ContentBlockType {
    ALLOW,
    AD_BLOCKED,
    TRACKER_BLOCKED,
    MALWARE_BLOCKED
}

data class ContentBlockDecision(
    val type: ContentBlockType,
    val ruleSource: String = "",
    val matchedDomain: String = ""
)

/**
 * On-device network & cosmetic content blocker modeled on EasyList / EasyPrivacy / ThreatIntelStore.
 * Never fabricates counters; classifies subresource requests into AD_BLOCKED, TRACKER_BLOCKED, or MALWARE_BLOCKED.
 */
object ContentBlocker {
    private val trackingParams = setOf(
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
        "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "_hsenc", "_hsmi"
    )

    private val adHostSuffixes = setOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
        "taboola.com", "outbrain.com", "criteo.com", "criteo.net", "pubmatic.com", "rubiconproject.com",
        "openx.net", "adnxs.com", "amazon-adsystem.com", "moatads.com", "casalemedia.com",
        "advertising.com", "adroll.com", "revcontent.com", "mgid.com", "popads.net", "propellerads.com",
        "adsterra.com", "exoclick.com", "juicyads.com", "trafficjunky.net", "bidswitch.net",
        "mediavine.com", "adthrive.com", "sharethrough.com", "spotxchange.com", "33across.com"
    )

    private val trackerHostSuffixes = setOf(
        "google-analytics.com", "googletagmanager.com", "scorecardresearch.com", "hotjar.com",
        "mixpanel.com", "segment.io", "segment.com", "amplitude.com", "branch.io", "adjust.com",
        "appsflyer.com", "onesignal.com", "omtrdc.net", "demdex.net", "quantserve.com",
        "clarity.ms", "newrelic.com", "nr-data.net", "bugsnag.com", "fullstory.com",
        "heapanalytics.com", "kissmetrics.com", "chartbeat.com", "mouseflow.com", "luckyorange.com"
    )

    private val adUrlPattern = Regex(
        "(?:/pagead/|/adserver|/ad_status|/doubleclick|/vast(?:\\d|\\.xml)|/ima3\\.js|/popunder|/banners?/|/sponsored/|/youtubei/v1/player/ad)",
        RegexOption.IGNORE_CASE
    )
    private val trackerUrlPattern = Regex(
        "(?:/analytics\\.js|/gtag/js|/fbevents\\.js|/pixel(?:\\.gif|\\.png|\\?)|/collect\\?v=|/telemetry/|/beacon)",
        RegexOption.IGNORE_CASE
    )

    private fun hostMatches(host: String, suffixSet: Set<String>): String? {
        val h = host.lowercase(Locale.US).trimEnd('.')
        if (h.isEmpty()) return null
        val labels = h.split('.')
        for (i in 0 until (labels.size - 1)) {
            val cand = labels.subList(i, labels.size).joinToString(".")
            if (cand in suffixSet) return cand
        }
        return null
    }

    private fun baseRegistrableHost(host: String): String {
        val parts = host.lowercase(Locale.US).trimEnd('.').split('.')
        return if (parts.size >= 2) parts.takeLast(2).joinToString(".") else host
    }

    fun evaluateRequest(pageUrl: String, requestUrl: String, shieldsEnabled: Boolean = true): ContentBlockDecision {
        if (!shieldsEnabled) return ContentBlockDecision(ContentBlockType.ALLOW)
        val reqHost = NavigationGuard.hostOf(requestUrl)
        val pageHost = NavigationGuard.hostOf(pageUrl)
        if (reqHost.isEmpty()) return ContentBlockDecision(ContentBlockType.ALLOW)

        // Never break local or first-party auth/essential assets unless matching explicit ad/tracker path
        val isThirdParty = pageHost.isNotEmpty() && baseRegistrableHost(reqHost) != baseRegistrableHost(pageHost)

        // 1. ThreatIntelStore phishing / malware / malicious ad domains
        val intel = ThreatIntelStore.checkDomain(reqHost)
        if (intel.matched && intel.risk == "HIGH") {
            val type = if (intel.category.contains("Phishing", true) || intel.category.contains("Malware", true)) {
                ContentBlockType.MALWARE_BLOCKED
            } else {
                ContentBlockType.AD_BLOCKED
            }
            return ContentBlockDecision(type, intel.source, reqHost)
        }

        // 2. Known ad networks (3rd-party or dedicated ad hosts)
        hostMatches(reqHost, adHostSuffixes)?.let {
            return ContentBlockDecision(ContentBlockType.AD_BLOCKED, "EasyList-AdRules", it)
        }

        // 3. Known trackers (3rd-party)
        if (isThirdParty) {
            hostMatches(reqHost, trackerHostSuffixes)?.let {
                return ContentBlockDecision(ContentBlockType.TRACKER_BLOCKED, "EasyPrivacy-Trackers", it)
            }
        }

        // 4. URL path pattern rules
        if (adUrlPattern.containsMatchIn(requestUrl)) {
            return ContentBlockDecision(ContentBlockType.AD_BLOCKED, "EasyList-UrlPattern", reqHost)
        }
        if (isThirdParty && trackerUrlPattern.containsMatchIn(requestUrl)) {
            return ContentBlockDecision(ContentBlockType.TRACKER_BLOCKED, "EasyPrivacy-UrlPattern", reqHost)
        }

        return ContentBlockDecision(ContentBlockType.ALLOW)
    }

    fun stripTrackingParams(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (!trimmed.startsWith("http://", true) && !trimmed.startsWith("https://", true)) return trimmed
        return try {
            val u = URI(trimmed)
            val q = u.rawQuery ?: return trimmed
            val kept = q.split('&').filter { param ->
                val key = param.substringBefore('=').lowercase(Locale.US)
                key.isNotEmpty() && key !in trackingParams
            }
            val newQuery = if (kept.isEmpty()) null else kept.joinToString("&")
            URI(u.scheme, u.rawAuthority, u.rawPath, newQuery, u.rawFragment).toASCIIString()
        } catch (_: Exception) {
            trimmed
        }
    }

    fun cosmeticCssForHost(host: String): String {
        val h = host.lowercase(Locale.US)
        val base = "ins.adsbygoogle, [id^='google_ads_'], .ad-banner, .sponsored-ad, .advertisement-box, div[data-ad-slot] { display: none !important; }"
        val yt = if (h.endsWith("youtube.com") || h == "youtu.be") {
            " ytd-ad-slot-renderer, ytd-banner-promo-renderer, ytm-promoted-sparkles-web-renderer, .ytp-ad-overlay-container, .ytp-ad-text-overlay, #player-ads { display: none !important; }"
        } else ""
        return base + yt
    }
}
