package org.cybershield.lab

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.compose.runtime.mutableStateOf
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

class ShieldVpnService : VpnService() {
    companion object {
        const val ACTION_START = "org.cybershield.lab.VPN_START"
        const val ACTION_STOP = "org.cybershield.lab.VPN_STOP"
        private const val VPN_ADDR = "10.215.173.1"
        private const val VIRTUAL_DNS = "10.215.173.2"
        private const val VPN_ADDR_V6 = "fd00:10:215:173::1"
        private const val VIRTUAL_DNS_V6 = "fd00:10:215:173::2"
        private const val UPSTREAM_DNS_PRIMARY = "1.1.1.1"
        private const val UPSTREAM_DNS_SECONDARY = "8.8.8.8"
        private const val NOTIF_ID = 3001
        private const val ALERT_COOLDOWN_MS = 60_000L

        val running = mutableStateOf(false)
        val blockedCount = mutableStateOf(0)
        val statusText = mutableStateOf("Inactive")

        fun start(context: Context) {
            RecentDetectionsStore.setProtectionDesired(context, true)
            val intent = Intent(context, ShieldVpnService::class.java).setAction(ACTION_START)
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            RecentDetectionsStore.setProtectionDesired(context, false)
            val intent = Intent(context, ShieldVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }

    private var tunInterface: ParcelFileDescriptor? = null
    @Volatile private var active = false
    private var workerThread: Thread? = null
    private val recentAlertTimestamps = ConcurrentHashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        if (prepare(this) != null) {
            running.value = false
            statusText.value = "VPN permission required"
            stopSelf()
            return START_NOT_STICKY
        }
        ThreatIntelStore.ensureLoaded(this)
        startForegroundWithNotification()
        if (!active) {
            startTunnel()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        RecentDetectionsStore.setProtectionDesired(this, false)
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startForegroundWithNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.createNotificationChannel(
            NotificationChannel("vpn_shield", "Website & DNS Protection", NotificationManager.IMPORTANCE_LOW)
        )
        val openApp = PendingIntent.getActivity(
            this, 301, Intent(this, Home::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 302, Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val notif = Notification.Builder(this, "vpn_shield")
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("CyberShield AI · Website Protection Active")
            .setContentText("Local DNS reputation filtering · No HTTPS interception")
            .setOngoing(true)
            .setContentIntent(openApp)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Stop", stopIntent).build())
            .build()
        startForeground(NOTIF_ID, notif)
    }

    private fun startTunnel() {
        try {
            val builder = Builder()
                .setSession("CyberShield Local DNS Shield")
                .addAddress(VPN_ADDR, 32)
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)
                .addAddress(VPN_ADDR_V6, 128)
                .addDnsServer(VIRTUAL_DNS_V6)
                .addRoute(VIRTUAL_DNS_V6, 128)
                .setMtu(1500)
            // Exclude CyberShield itself so ThreatIntelStore feed sync never loops
            runCatching { builder.addDisallowedApplication(packageName) }

            tunInterface = builder.establish()
            if (tunInterface == null) {
                running.value = false
                statusText.value = "Could not establish VPN interface"
                stopSelf()
                return
            }
            active = true
            running.value = true
            statusText.value = "Active · Local DNS Sinkhole"
            workerThread = Thread({ runDnsLoop() }, "cs-vpn-dns").apply { start() }
        } catch (e: Exception) {
            running.value = false
            statusText.value = "VPN error: ${e.message ?: "unavailable"}"
            stopSelf()
        }
    }

    private fun runDnsLoop() {
        val pfd = tunInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(4096)

        while (active) {
            try {
                val len = input.read(buf)
                if (len <= 0) continue
                val parsed = DnsPacketInspector.parseUdpDns(buf, len) ?: continue
                val match = ThreatIntelStore.checkDomain(parsed.qname)
                if (match.matched && (match.risk == "HIGH" || match.risk == "SUSPICIOUS")) {
                    val nx = DnsPacketInspector.buildNxdomainResponse(parsed)
                    synchronized(output) { output.write(nx) }
                    blockedCount.value = blockedCount.value + 1
                    RecentDetectionsStore.record(
                        this,
                        source = "VPN_DNS",
                        risk = match.risk,
                        indicator = parsed.qname,
                        reason = match.reason
                    )
                    android.util.Log.i("CyberShieldVpn", "CS_VPN_DNS_BLOCK risk=${match.risk} domain=${parsed.qname} cat=${match.category}")
                    maybeNotifyBlockedDomain(parsed.qname, match.category, match.reason, match.risk)
                } else {
                    forwardDnsAsync(parsed, output)
                }
            } catch (_: Exception) {
                if (!active) break
            }
        }
    }

    private fun forwardDnsAsync(req: ParsedDnsPacket, output: FileOutputStream) {
        Thread {
            val respBuf = ByteArray(2048)
            for (upstream in arrayOf(UPSTREAM_DNS_PRIMARY, UPSTREAM_DNS_SECONDARY)) {
                var sock: DatagramSocket? = null
                try {
                    sock = DatagramSocket()
                    protect(sock)
                    sock.soTimeout = 2500
                    val addr = InetAddress.getByName(upstream)
                    sock.send(DatagramPacket(req.dnsPayload, req.dnsPayload.size, addr, 53))
                    val dp = DatagramPacket(respBuf, respBuf.size)
                    sock.receive(dp)
                    val pkt = DnsPacketInspector.buildForwardResponsePacket(req, respBuf, dp.length)
                    synchronized(output) {
                        if (active) output.write(pkt)
                    }
                    return@Thread
                } catch (_: Exception) {
                    // Try secondary upstream DNS
                } finally {
                    runCatching { sock?.close() }
                }
            }
        }.start()
    }

    private fun maybeNotifyBlockedDomain(domain: String, category: String, reason: String, risk: String) {
        val now = System.currentTimeMillis()
        val prev = recentAlertTimestamps[domain] ?: 0L
        if (now - prev < ALERT_COOLDOWN_MS) return
        recentAlertTimestamps[domain] = now

        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (!nm.areNotificationsEnabled()) return
        nm.createNotificationChannel(
            NotificationChannel(
                "threat_blocks_compact",
                "Blocked & Suspicious Websites",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setSound(null, null)
                enableVibration(false)
                description = "Compact non-intrusive alerts for blocked or suspicious domains"
            }
        )
        val openIntent = PendingIntent.getActivity(
            this, 303, Intent(this, Home::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val safeBrowserIntent = PendingIntent.getActivity(
            this,
            304 + (domain.hashCode() and 0x3F),
            Intent(this, SafeBrowserActivity::class.java).apply {
                action = Intent.ACTION_VIEW
                data = android.net.Uri.parse("https://$domain/")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val prefix = when {
            category.contains("Redirect", ignoreCase = true) || category.contains("Advertising", ignoreCase = true) -> "REDIRECTION BLOCKED"
            risk == "HIGH" -> "UNSAFE LINK"
            else -> "SUSPICIOUS WEBSITE"
        }
        val notif = Notification.Builder(this, "threat_blocks_compact")
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("$prefix · $domain")
            .setContentText("$category · $reason")
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Safe Browser", safeBrowserIntent).build())
            .build()
        nm.notify(3010 + (domain.hashCode() and 0xFF), notif)
    }

    private fun stopVpn() {
        active = false
        running.value = false
        statusText.value = "Inactive"
        runCatching { tunInterface?.close() }
        tunInterface = null
        workerThread?.interrupt()
        workerThread = null
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }
}
