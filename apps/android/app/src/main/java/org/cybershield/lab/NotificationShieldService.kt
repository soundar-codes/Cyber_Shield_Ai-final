package org.cybershield.lab

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.SystemClock
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import java.util.concurrent.ConcurrentHashMap

class NotificationShieldService : NotificationListenerService() {
    companion object {
        private const val ALERT_COOLDOWN_MS = 60_000L
        private const val ALERT_CHANNEL_ID = "msg_alerts_compact"
        private val monitoredPackages = mapOf(
            "com.whatsapp" to "WhatsApp",
            "com.whatsapp.w4b" to "WhatsApp Business",
            "org.telegram.messenger" to "Telegram",
            "com.google.android.gm" to "Gmail",
            "com.microsoft.office.outlook" to "Outlook",
            "com.instagram.android" to "Instagram",
            "com.facebook.orca" to "Messenger",
            "com.discord" to "Discord",
            "com.linkedin.android" to "LinkedIn",
            "com.google.android.apps.messaging" to "Google Messages",
            "com.android.mms" to "SMS Messages"
        )
        @Volatile var connected = false
            private set
        @Volatile private var cachedModel: ScamModelV2? = null
    }

    private val recentAlertHashes = ConcurrentHashMap<String, Long>()

    override fun onListenerConnected() {
        super.onListenerConnected()
        connected = true
        IntelligenceEngine.workerPool.execute {
            IntelligenceEngine.ensureInitialized(applicationContext)
        }
    }

    override fun onListenerDisconnected() {
        connected = false
        super.onListenerDisconnected()
    }

    private fun ensureModel(): ScamModelV2? {
        cachedModel?.let { return it }
        return runCatching {
            assets.open("model-v2.json").use { ScamModelV2.fromStream(it) }.also { cachedModel = it }
        }.getOrNull()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val pkg = sbn.packageName ?: return
        if (pkg == packageName) return
        val tArrive = SystemClock.elapsedRealtime()
        val isDebug = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val appLabel = monitoredPackages[pkg]
            ?: if (isDebug && (pkg == "com.android.shell" || pkg == "org.cybershield.testnotifier")) "Synthetic Test App" else return

        val extras = sbn.notification?.extras ?: return
        val isSummary = (sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0
        val body = extractNotificationBody(extras, isSummary)
        if (body.length < 4) return
        if (isOsRedactedNotification(sbn.notification, body)) {
            if (isDebug) Log.d("CyberShieldNotif", "CS_NOTIF_OS_REDACTED id=${sbn.id} pkg=$pkg")
            IntelligenceEngine.submitSecurityTask {
                runCatching {
                    val now = System.currentTimeMillis()
                    val key = "os_redacted|$pkg"
                    val prev = recentAlertHashes[key] ?: 0L
                    if (now - prev >= ALERT_COOLDOWN_MS) {
                        recentAlertHashes[key] = now
                        RecentDetectionsStore.record(
                            applicationContext,
                            source = "MSG:$appLabel",
                            risk = "UNVERIFIED",
                            indicator = appLabel,
                            reason = "OS-redacted notification — use Share-to-Scan"
                        )
                        postUnableToVerifyNotification(appLabel)
                    }
                }
            }
            return
        }
        if (MessageClassifier.isAuthenticationOtpNotification(body)) {
            if (isDebug) Log.d("CyberShieldNotif", "CS_NOTIF_SAFE reason=benign_auth_otp id=${sbn.id} pkg=$pkg")
            return
        }

        IntelligenceEngine.submitSecurityTask {
            runCatching {
                IntelligenceEngine.ensureInitialized(applicationContext)
                val verdict = IntelligenceEngine.classifyMessageCached(body)
                if (verdict.risk == "SAFE") {
                    if (isDebug) Log.d("CyberShieldNotif", "CS_NOTIF_SAFE reason=safe_verdict id=${sbn.id} pkg=$pkg")
                    return@submitSecurityTask
                }

                val dedupKey = ThreatIntelStore.sha256Hex("$pkg|${verdict.category}|${body.take(80)}".toByteArray(Charsets.UTF_8))
                val now = System.currentTimeMillis()
                val prev = recentAlertHashes[dedupKey] ?: 0L
                if (now - prev < ALERT_COOLDOWN_MS) {
                    if (isDebug) Log.d("CyberShieldNotif", "CS_NOTIF_DEDUP id=${sbn.id} pkg=$pkg risk=${verdict.risk}")
                    return@submitSecurityTask
                }
                recentAlertHashes[dedupKey] = now

                val indicator = verdict.extractedUrls.firstOrNull()?.let { NavigationGuard.hostOf(it) } ?: appLabel
                RecentDetectionsStore.record(
                    applicationContext,
                    source = "MSG:$appLabel",
                    risk = verdict.risk,
                    indicator = indicator,
                    reason = verdict.category
                )
                postCompactSecurityNotification(appLabel, verdict)
                val latencyMs = SystemClock.elapsedRealtime() - tArrive
                val qm = IntelligenceEngine.metrics()
                Log.i(
                    "CyberShieldNotif",
                    "CS_NOTIF_E2E_LATENCY_MS=$latencyMs id=${sbn.id} pkg=$pkg risk=${verdict.risk} cat=${verdict.category} q_sat=${qm.saturatedFallbacks} q_drop=${qm.dropped} q_hwm=${qm.highWaterMark}"
                )
            }.onFailure { err ->
                Log.e("CyberShieldNotif", "CS_NOTIF_ERR id=${sbn.id} pkg=$pkg err=${err.javaClass.simpleName}")
            }
        }
    }

    private fun ensureCompactAlertChannel(nm: NotificationManager) {
        nm.createNotificationChannel(
            NotificationChannel(
                ALERT_CHANNEL_ID,
                "Message & Link Security Alerts",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setSound(null, null)
                enableVibration(false)
                description = "Compact non-intrusive security alerts for suspicious notifications"
            }
        )
    }

    private fun postCompactSecurityNotification(appLabel: String, verdict: MessageVerdict) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (!nm.areNotificationsEnabled()) return
        ensureCompactAlertChannel(nm)

        val viewIntent = PendingIntent.getActivity(
            this,
            501,
            Intent(this, Home::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val prefix = when {
            verdict.risk == "HIGH" && verdict.extractedUrls.isNotEmpty() && verdict.category.contains("link", ignoreCase = true) -> "UNSAFE LINK"
            verdict.risk == "HIGH" -> "SCAM DETECTED"
            else -> "SUSPICIOUS"
        }
        val summary = "$appLabel · ${verdict.reasons.firstOrNull() ?: verdict.category}"
        val notif = Notification.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("$prefix · ${verdict.category}")
            .setContentText(summary)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setContentIntent(viewIntent)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "View Analysis", viewIntent).build())
            .build()
        nm.notify(5000 + (summary.hashCode() and 0xFF), notif)
    }

    private fun postUnableToVerifyNotification(appLabel: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (!nm.areNotificationsEnabled()) return
        ensureCompactAlertChannel(nm)
        val shareIntent = PendingIntent.getActivity(
            this,
            502,
            Intent(this, Home::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = Notification.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("UNABLE TO VERIFY · $appLabel")
            .setContentText("OS hid sensitive content. Use Share-to-Scan in CyberShield to inspect.")
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setContentIntent(shareIntent)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Share to Scan", shareIntent).build())
            .build()
        nm.notify(5400 + (appLabel.hashCode() and 0x3F), notif)
    }

    internal fun extractNotificationBody(extras: android.os.Bundle, isGroupSummary: Boolean = false): String {
        val segments = LinkedHashSet<String>()
        @Suppress("DEPRECATION")
        val rawMsgs = extras.getParcelableArray(Notification.EXTRA_MESSAGES)
        if (rawMsgs != null) {
            val start = maxOf(0, rawMsgs.size - 6)
            for (i in start until rawMsgs.size) {
                val b = rawMsgs[i] as? android.os.Bundle ?: continue
                val txt = b.getCharSequence("text")?.toString()?.trim().orEmpty()
                if (txt.isNotEmpty()) segments.add(txt)
            }
        }
        val textLines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
        if (textLines != null) {
            val start = maxOf(0, textLines.size - 6)
            for (i in start until textLines.size) {
                val line = textLines[i]?.toString()?.trim().orEmpty()
                if (line.isNotEmpty()) segments.add(line)
            }
        }
        if (segments.isEmpty() && !isGroupSummary) {
            val big = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim().orEmpty()
            val txt = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim().orEmpty()
            if (big.isNotEmpty()) segments.add(big)
            else if (txt.isNotEmpty()) segments.add(txt)
        }
        return segments.joinToString("\n").trim()
    }

    internal fun isOsRedactedNotification(notification: Notification?, body: String): Boolean {
        val b = body.trim().lowercase(java.util.Locale.ROOT)
        if (b == "sensitive notification content hidden" ||
            b == "notification content hidden" ||
            b == "contents hidden" ||
            b == "content hidden" ||
            b == "hidden sensitive content" ||
            (b.contains("sensitive") && b.contains("hidden")) ||
            (b.contains("content") && b.contains("hidden"))
        ) {
            return true
        }
        val extras = notification?.extras
        if (extras != null && extras.getBoolean("android.isSensitive", false) && b.isEmpty()) {
            return true
        }
        return false
    }
}
