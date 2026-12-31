package org.cybershield.lab

import java.util.Locale

data class MessageVerdict(
    val risk: String, // "SAFE", "SUSPICIOUS", "HIGH"
    val category: String,
    val reasons: List<String>,
    val extractedUrls: List<String>,
    val modelProb: Double,
    val redactedPreview: String
)

object MessageClassifier {
    private val otpCodeRegex = Regex("\\b\\d{4,8}\\b")
    private val cardOrBankRegex = Regex("\\b\\d{9,18}\\b")
    private val panRegex = Regex("\\b[A-Z]{5}\\d{4}[A-Z]\\b", RegexOption.IGNORE_CASE)
    private val tokenRegex = Regex("\\b(?:sk-[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\\b")
    private val urlRegex = Regex("https?://[^\\s<>\"']+", RegexOption.IGNORE_CASE)

    // Legitimate awareness / non-scam phrasing should not trigger false positives
    private val awarenessRegex = Regex(
        "(?:never share|do not share|don't share|will never ask|official bank will never|beware of|stay safe)",
        RegexOption.IGNORE_CASE
    )
    private val pureOtpAlertRegex = Regex(
        "(?:(?:your\\s+)?(?:one[- ]time password|otp|verification code|login code)(?:\\s+for\\s+[A-Za-z0-9 &._-]{2,40})?\\s+(?:is|:)\\s*\\d{4,8}|\\b\\d{4,8}\\s+is\\s+your\\s+(?:[A-Za-z0-9 &._-]{2,25}\\s+)?(?:otp|verification code|login code))",
        RegexOption.IGNORE_CASE
    )
    private val otpDisclosureOrThreatRegex = Regex(
        "(?:\\b(?:share|send|tell|give|read|forward|reply|provide|enter|disclose|call|whatsapp|click|verify|update|kyc|block\\w*|suspend\\w*|deactivat\\w*|freez\\w*|disconnect\\w*|fee|upi|pay|transfer)\\b|https?://)",
        RegexOption.IGNORE_CASE
    )

    private val scamPatterns: List<Pair<Regex, String>> = listOf(
        Regex("(?:send|share|enter|verify|forward|tell|give|read(?:\\s+out)?|reply\\s+with|provide|disclose)\\s+(?:me\\s+|us\\s+)?(?:the\\s+|your\\s+|this\\s+)?(?:\\d[- ]digit\\s+)?(?:otp|o\\s*t\\s*p|pin|upi\\s*pin|cvv|password|passcode|verification code|one[- ]time code)", RegexOption.IGNORE_CASE) to "Credential / OTP theft request",
        Regex("(?:registration fee|security deposit|interview fee|training fee|processing fee|upfront fee|pay.*before.*job|work from home.*(?:daily|per day).*earn|earn\\s+(?:rs\\.?|inr)\\s*\\d+.*(?:daily|per day)|shortlisted.*(?:job|wfh|interview).*(?:fee|pay|whatsapp)|telegram task)", RegexOption.IGNORE_CASE) to "Fake job / advance-fee scam",
        Regex("(?:scan\\s+(?:this\\s+)?qr.*(?:receive|claim|refund|cashback)|enter\\s+(?:your\\s+)?upi\\s*pin.*(?:receive|claim|refund|cashback)|approve\\s+(?:the\\s+)?(?:upi\\s+)?collect\\s+request|(?:send|pay)\\s+(?:rs\\.?|inr)?\\s*1\\b.*verify\\s+(?:your\\s+)?(?:bank|upi|account))", RegexOption.IGNORE_CASE) to "UPI payment fraud",
        Regex("(?:(?:kyc|pan).*(?:suspend\\w*|block\\w*|updat\\w*|expir\\w*|closed|frozen)|(?:account|card|bank).*(?:block\\w*|suspend\\w*|deactivat\\w*|closed|frozen).*(?:verify|update|call|kyc|pan|immediately))", RegexOption.IGNORE_CASE) to "Banking / KYC impersonation",
        Regex("(?:digital arrest|\\bcbi\\b|\\bncb\\b|enforcement directorate|cyber\\s*crime|trai.*disconnect\\w*|customs.*parcel.*seized|narcotics|money laundering|police.*warrant)", RegexOption.IGNORE_CASE) to "Digital arrest / government impersonation",
        Regex("(?:(?:pending|failed transaction|amazon|flipkart).*refund.*(?:claim|upi|qr|pay|pin|click)|refund\\s+of\\s+(?:rs\\.?|inr)\\s*\\d+.*(?:claim|verify|link))", RegexOption.IGNORE_CASE) to "Fake refund scam",
        Regex("(?:(?:lost my phone|hospital emergency|met with an accident|stranded).*(?:send|transfer|pay|upi)|urgent(?:ly)?\\s+(?:need|send|transfer)\\s+(?:rs\\.?|inr)\\s*\\d+.*(?:new number|hospital|emergency))", RegexOption.IGNORE_CASE) to "Emergency payment scam",
        Regex("(?:electricity.*(?:disconnect\\w*|cut).*tonight|power.*disconnect\\w*.*tonight|bill.*overdue.*call)", RegexOption.IGNORE_CASE) to "Utility disconnection scam",
        Regex("(?:won\\s+(?:rs\\.?|inr|usd|\\$|£|prize|lottery)|claim.*(?:reward|prize|cash).*(?:link|fee|upi))", RegexOption.IGNORE_CASE) to "Lottery / prize scam",
        Regex("(?:guaranteed.*(?:profit|return)|double.*crypto|vip.*trading group)", RegexOption.IGNORE_CASE) to "Investment / crypto fraud",
        // Multilingual Tamil / Tanglish / Hindi / Hinglish scam cues
        Regex("(?:otp\\s*(?:sollunga|anuppunga|kudunga|bhejo|batao|dena)|panam\\s*(?:anuppu|anuppunga|varum)|upi\\s*pin\\s*(?:podunga|dalo)|velai\\s*vaippu.*(?:fee|anuppunga|pay)|(?:account|kyc).*(?:block\\s*aagum|update\\s*pannunga)|khat[ae]\\s*band)", RegexOption.IGNORE_CASE) to "Multilingual OTP / UPI social engineering",
        Regex("(?:வேலை வாய்ப்பு|உடனடி கடன்|ஓடிபி|கணக்கு முடக்கப்படும்|पैसे भेजें|ओटीपी बताएं|खाता बंद)", RegexOption.IGNORE_CASE) to "Indic-script financial scam pattern"
    )

    fun redactSensitive(text: String): String {
        var s = text
        s = tokenRegex.replace(s, "[TOKEN]")
        s = panRegex.replace(s, "[PAN]")
        s = cardOrBankRegex.replace(s, "[REDACTED_ID]")
        s = otpCodeRegex.replace(s) { m ->
            if (s.contains("otp", ignoreCase = true) ||
                s.contains("code", ignoreCase = true) ||
                s.contains("pin", ignoreCase = true) ||
                s.contains("cvv", ignoreCase = true) ||
                s.contains("pass", ignoreCase = true)
            ) {
                "[OTP]"
            } else {
                m.value
            }
        }
        return s.take(180)
    }

    fun isAuthenticationOtpNotification(rawText: String): Boolean {
        val t = rawText.trim()
        if (!pureOtpAlertRegex.containsMatchIn(t)) return false
        val withoutNegatedWarning = awarenessRegex.replace(t, " ")
        return !otpDisclosureOrThreatRegex.containsMatchIn(withoutNegatedWarning)
    }

    fun classify(rawText: String?, model: ScamModelV2? = null): MessageVerdict {
        val text = (rawText ?: "").trim()
        if (text.isEmpty()) {
            return MessageVerdict("SAFE", "Empty message", emptyList(), emptyList(), 0.0, "")
        }

        val redacted = redactSensitive(text)
        val urls = urlRegex.findAll(text).map { it.value }.distinct().take(5).toList()
        val cue = RequestCue.check(text)
        val modelScore = model?.score(text)
        val prob = modelScore?.prob ?: 0.0

        val reasons = mutableListOf<String>()
        var high = false

        for ((re, label) in scamPatterns) {
            if (re.containsMatchIn(text)) {
                reasons += label
                if (label.contains("OTP") || label.contains("Digital arrest") || label.contains("Banking") || label.contains("UPI") || label.contains("Emergency")) {
                    high = true
                }
            }
        }

        if (cue != RequestCue.NONE && cue.note !in reasons) {
            reasons += cue.note
        }

        var urlRiskHigh = false
        for (u in urls) {
            val uv = NavigationGuard.assessUrl(u)
            if (uv.risk == "HIGH") {
                urlRiskHigh = true
                high = true
                reasons += "High-risk link (${uv.domain})"
            } else if (uv.risk == "SUSPICIOUS") {
                reasons += "Suspicious link (${uv.domain})"
            }
        }

        // Suppress false positives on benign awareness notices unless high-risk URL or explicit scam request exists
        if (awarenessRegex.containsMatchIn(text) && !urlRiskHigh && prob < 0.85) {
            return MessageVerdict(
                "SAFE",
                "Security awareness / legitimate notice",
                listOf("Contains awareness phrasing without scam demand or malicious link."),
                urls,
                prob,
                redacted
            )
        }

        if (prob >= (model?.threshold ?: 0.62) && reasons.isEmpty()) {
            reasons += "On-device AI ScamModelV2 flagged social-engineering language"
        }

        val risk = when {
            high || (prob >= 0.85 && reasons.isNotEmpty()) -> "HIGH"
            reasons.isNotEmpty() || prob >= (model?.threshold ?: 0.62) -> "SUSPICIOUS"
            else -> "SAFE"
        }

        val category = when (risk) {
            "HIGH" -> reasons.firstOrNull() ?: "High-Risk Scam Message"
            "SUSPICIOUS" -> reasons.firstOrNull() ?: "Suspicious Message"
            else -> "No known threat detected"
        }

        return MessageVerdict(risk, category, reasons.distinct(), urls, prob, redacted)
    }
}
