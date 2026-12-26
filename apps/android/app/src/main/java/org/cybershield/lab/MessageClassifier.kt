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
    private val urlRegex = Regex("https?://[^\\s<>\"']+", RegexOption.IGNORE_CASE)

    // Legitimate awareness / non-scam phrasing should not trigger false positives
    private val awarenessRegex = Regex(
        "(?:never share|do not share|don't share|will never ask|official bank will never|beware of|stay safe)",
        RegexOption.IGNORE_CASE
    )
    private val pureOtpAlertRegex = Regex(
        "^(?:your )?(?:one[- ]time password|otp|verification code|login code)\\s+(?:is|:)\\s*\\d{4,8}",
        RegexOption.IGNORE_CASE
    )

    private val scamPatterns: List<Pair<Regex, String>> = listOf(
        Regex("(?:send|share|enter|verify|forward)\\s+(?:your\\s+)?(?:otp|pin|cvv|password)", RegexOption.IGNORE_CASE) to "Credential / OTP theft request",
        Regex("(?:registration fee|security deposit|processing fee|pay.*before.*job|work from home.*daily.*earn|telegram task)", RegexOption.IGNORE_CASE) to "Fake job / advance-fee scam",
        Regex("(?:kyc.*(?:suspend|block|update|expire)|account.*(?:blocked|suspended|deactivated).*verify)", RegexOption.IGNORE_CASE) to "Banking / KYC impersonation",
        Regex("(?:digital arrest|cbi|ncb|customs.*parcel.*seized|police.*warrant.*video call)", RegexOption.IGNORE_CASE) to "Digital arrest / government impersonation",
        Regex("(?:electricity.*(?:disconnect|cut).*tonight|bill.*overdue.*call)", RegexOption.IGNORE_CASE) to "Utility disconnection scam",
        Regex("(?:won\\s+(?:rs|inr|usd|\\$|£|prize|lottery)|claim.*reward.*link)", RegexOption.IGNORE_CASE) to "Lottery / prize scam",
        Regex("(?:guaranteed.*(?:profit|return)|double.*crypto|vip.*trading group)", RegexOption.IGNORE_CASE) to "Investment / crypto fraud",
        // Multilingual Tamil / Tanglish / Hindi / Hinglish scam cues
        Regex("(?:otp\\s*(?:sollunga|anuppunga|kudunga|bhejo|batao|dena)|panam\\s*anuppu|upi\\s*pin\\s*(?:podunga|dalo)|khat[ae]\\s*band)", RegexOption.IGNORE_CASE) to "Multilingual OTP / UPI social engineering",
        Regex("(?:வேலை வாய்ப்பு|உடனடி கடன்|ஓடிபி|கணக்கு முடக்கப்படும்|पैसे भेजें|ओटीपी बताएं|खाता बंद)", RegexOption.IGNORE_CASE) to "Indic-script financial scam pattern"
    )

    fun redactSensitive(text: String): String {
        var s = text
        s = panRegex.replace(s, "[PAN]")
        s = cardOrBankRegex.replace(s, "[REDACTED_ID]")
        s = otpCodeRegex.replace(s) { m ->
            if (s.contains("otp", ignoreCase = true) || s.contains("code", ignoreCase = true) || s.contains("pin", ignoreCase = true)) {
                "[OTP]"
            } else {
                m.value
            }
        }
        return s.take(180)
    }

    fun isAuthenticationOtpNotification(rawText: String): Boolean {
        val t = rawText.trim()
        return pureOtpAlertRegex.containsMatchIn(t) && !t.contains("http", ignoreCase = true)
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
                if (label.contains("OTP") || label.contains("Digital arrest") || label.contains("Banking")) {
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
        if (awarenessRegex.containsMatchIn(text) && !urlRiskHigh && reasons.size <= 1 && prob < 0.78) {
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
