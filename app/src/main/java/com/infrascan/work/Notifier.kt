package com.infrascan.work

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.infrascan.MainActivity
import com.infrascan.R
import com.infrascan.net.Host
import com.infrascan.net.Severity
import com.infrascan.vuln.Groups

/** Whether an activity is on screen, so finished scans only notify when nobody is looking. */
object AppVisibility {
    @Volatile var foreground: Boolean = false
}

object Notifier {
    const val EXTRA_SCAN_ID = "com.infrascan.SCAN_ID"
    private const val CH_DEVICES = "new_devices"
    private const val CH_SCANS = "scan_results"
    private const val CH_RULES = "rules_updates"

    private fun channels(ctx: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_DEVICES, "New device alerts", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_SCANS, "Scan results", NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CH_RULES, "New findings after rules updates", NotificationManager.IMPORTANCE_DEFAULT))
    }

    private fun allowed(ctx: Context) = Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun open(ctx: Context, scanId: Long?, req: Int): PendingIntent = PendingIntent.getActivity(
        ctx, req,
        Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .apply { scanId?.let { putExtra(EXTRA_SCAN_ID, it) } },
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun post(ctx: Context, channel: String, id: Int, title: String, text: String, long: String?, scanId: Long?) {
        if (!allowed(ctx)) return
        channels(ctx)
        val n = NotificationCompat.Builder(ctx, channel)
            .setSmallIcon(R.drawable.ic_stat_shersec)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(long ?: text))
            .setContentIntent(open(ctx, scanId, id))
            .setAutoCancel(true)
            .build()
        runCatching { NotificationManagerCompat.from(ctx).notify(id, n) }
    }

    fun newDevices(ctx: Context, ssid: String?, names: List<String>) = post(
        ctx, CH_DEVICES, 42,
        "${names.size} new device${if (names.size > 1) "s" else ""} on ${ssid ?: "your network"}",
        names.take(4).joinToString(", "), names.joinToString("\n"), null,
    )

    /** "12 hosts · 1 critical, 3 high · 2 new devices" */
    fun summary(hosts: List<Host>, newDevices: Int?, newFindings: Int?): String {
        val c = Groups.counts(hosts)
        return buildString {
            append("${hosts.size} host${if (hosts.size != 1) "s" else ""}")
            val parts = listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM).filter { c.getValue(it) > 0 }
                .map { "${c.getValue(it)} ${it.name.lowercase()}" }
            append(" · ").append(if (parts.isEmpty()) "no significant findings" else parts.joinToString(", "))
            newDevices?.takeIf { it > 0 }?.let { append(" · $it new device${if (it > 1) "s" else ""}") }
            newFindings?.takeIf { it > 0 }?.let { append(" · $it new finding${if (it > 1) "s" else ""}") }
        }
    }

    fun scanDone(ctx: Context, title: String, text: String, scanId: Long) =
        post(ctx, CH_SCANS, 43, title, text, null, scanId)

    fun newFindings(ctx: Context, title: String, lines: List<String>, scanId: Long?) =
        post(ctx, CH_RULES, 44, title, lines.take(3).joinToString(" · "), lines.take(12).joinToString("\n"), scanId)
}
