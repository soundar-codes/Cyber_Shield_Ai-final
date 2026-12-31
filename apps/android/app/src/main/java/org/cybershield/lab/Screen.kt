package org.cybershield.lab

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection
import androidx.compose.runtime.mutableStateOf

internal object NumberSignal {
    val message = mutableStateOf("")
    var visible = false
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { message.value = "" }
    fun clear() {
        handler.removeCallbacks(expire)
        message.value = ""
    }
    fun showText(text: String) {
        if (!visible) return
        clear()
        message.value = text
        handler.postDelayed(expire, 15000L)
    }
}

class Screen : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) return
        val rawNumber = callDetails.handle?.schemeSpecificPart
        val tail = rawNumber?.filter { it.isDigit() }?.takeLast(10).orEmpty()

        if (tail.isNotEmpty() && tail in BrowserStore.getCallAllowlist(this)) {
            respondToCall(callDetails, CallResponse.Builder().setDisallowCall(false).build())
            return
        }

        val isBlocklisted = tail.isNotEmpty() && tail in BrowserStore.getCallBlocklist(this)
        val verificationStatus = if (Build.VERSION.SDK_INT >= 30) {
            callDetails.callerNumberVerificationStatus
        } else {
            Connection.VERIFICATION_STATUS_NOT_VERIFIED
        }
        val verdict = CallReputation.assessIncoming(rawNumber, verificationStatus)
        val shouldDisallow = isBlocklisted || (verdict.risk == "HIGH" && BrowserStore.isBlockHighRiskCalls(this))

        respondToCall(
            callDetails,
            CallResponse.Builder()
                .setDisallowCall(shouldDisallow)
                .setRejectCall(shouldDisallow)
                .build()
        )

        val effectiveRisk = if (isBlocklisted) "HIGH" else verdict.risk
        val effectiveTitle = if (isBlocklisted) "User Blocklisted Number" else verdict.title
        val effectiveReason = if (isBlocklisted) "Blocked by your CyberShield call blocklist." else verdict.reason

        if (NumberSignal.visible) {
            NumberSignal.showText("$effectiveTitle: $effectiveReason")
        }

        if (effectiveRisk == "HIGH" || effectiveRisk == "SUSPICIOUS") {
            RecentDetectionsStore.record(
                this,
                source = "CALL",
                risk = effectiveRisk,
                indicator = verdict.maskedNumber,
                reason = effectiveTitle
            )
            postCallAlertNotification(verdict.copy(risk = effectiveRisk, title = effectiveTitle, reason = effectiveReason))
        }
    }

    private fun postCallAlertNotification(verdict: CallReputationVerdict) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (!nm.areNotificationsEnabled()) return
        val ch = NotificationChannel(
            "call_alerts",
            "Call Screening Alerts",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            description = "Alerts for unverified or suspicious incoming calls"
        }
        nm.createNotificationChannel(ch)

        val openIntent = PendingIntent.getActivity(
            this,
            101,
            Intent(this, Home::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val prefix = "SUSPICIOUS CALL"
        val notif = Notification.Builder(this, "call_alerts")
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("$prefix · ${verdict.title}")
            .setContentText(verdict.reason)
            .setStyle(Notification.BigTextStyle().bigText(verdict.reason))
            .setCategory(Notification.CATEGORY_CALL)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        nm.notify(2001, notif)
    }
}
