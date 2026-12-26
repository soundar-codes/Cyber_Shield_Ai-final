package org.cybershield.lab

import android.telecom.Connection

data class CallReputationVerdict(
    val risk: String, // "SAFE", "SUSPICIOUS", "HIGH"
    val title: String,
    val reason: String,
    val maskedNumber: String
)

object CallReputation {
    // Common Indian telemarketing / promotional / scam-abused prefixes (140x, 160x)
    private val telemarketerPrefix = Regex("^(?:\\+?91)?1(?:40|60)\\d{4,}$")
    private val repeatedDigits = Regex("(\\d)\\1{6,}")

    fun maskNumber(raw: String?): String {
        val digits = (raw ?: "").filter { it.isDigit() || it == '+' }
        if (digits.length <= 4) return "Hidden/Short"
        return "***" + digits.takeLast(4)
    }

    fun assessIncoming(rawNumber: String?, verificationStatus: Int): CallReputationVerdict {
        val masked = maskNumber(rawNumber)
        val digits = (rawNumber ?: "").filter { it.isDigit() }

        if (verificationStatus == Connection.VERIFICATION_STATUS_FAILED) {
            return CallReputationVerdict(
                risk = "HIGH",
                title = "Caller ID Verification Failed",
                reason = "Network STIR/SHAKEN verification failed ($masked). Possible caller ID spoofing. Never share OTPs or bank details.",
                maskedNumber = masked
            )
        }
        if (digits.isNotEmpty() && repeatedDigits.containsMatchIn(digits)) {
            return CallReputationVerdict(
                risk = "HIGH",
                title = "Suspicious Synthetic / Spoofed Pattern",
                reason = "Number pattern ($masked) shows anomalous repeated digits.",
                maskedNumber = masked
            )
        }
        if (digits.isNotEmpty() && telemarketerPrefix.matches(digits)) {
            return CallReputationVerdict(
                risk = "SUSPICIOUS",
                title = "Telemarketer / Bulk Caller Prefix",
                reason = "Prefix matches commercial bulk caller range ($masked). Be cautious of unsolicited KYC or loan offers.",
                maskedNumber = masked
            )
        }
        if (verificationStatus == Connection.VERIFICATION_STATUS_PASSED) {
            return CallReputationVerdict(
                risk = "SAFE",
                title = "Carrier Verification Passed",
                reason = "Network caller ID check passed for $masked. Caller intent cannot be verified by number alone.",
                maskedNumber = masked
            )
        }
        // Legitimate Indian/international numbers often have VERIFICATION_STATUS_NOT_VERIFIED when carrier lacks STIR/SHAKEN
        return CallReputationVerdict(
            risk = "SAFE",
            title = "Standard Incoming Call",
            reason = "No local spoofing or bulk-telemarketer indicators for $masked (carrier STIR/SHAKEN unavailable).",
            maskedNumber = masked
        )
    }
}
