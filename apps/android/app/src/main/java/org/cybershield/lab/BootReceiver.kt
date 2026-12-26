package org.cybershield.lab

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        ThreatIntelStore.ensureLoaded(context)
        if (!RecentDetectionsStore.isProtectionDesired(context)) return

        if (VpnService.prepare(context) == null) {
            runCatching { ShieldVpnService.start(context) }
        } else {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            if (!nm.areNotificationsEnabled()) return
            nm.createNotificationChannel(
                NotificationChannel("boot_resume", "Protection Recovery", NotificationManager.IMPORTANCE_DEFAULT)
            )
            val pi = PendingIntent.getActivity(
                context, 401, Intent(context, Home::class.java), PendingIntent.FLAG_IMMUTABLE
            )
            val notif = android.app.Notification.Builder(context, "boot_resume")
                .setSmallIcon(R.drawable.shield)
                .setContentTitle("CyberShield AI · Tap to Resume VPN Protection")
                .setContentText("Device restarted. Call screening remains active; tap to re-enable DNS shield.")
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()
            nm.notify(4001, notif)
        }
    }
}
