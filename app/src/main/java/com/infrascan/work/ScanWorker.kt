package com.infrascan.work

import android.content.Context
import android.net.wifi.WifiManager
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.infrascan.data.CredentialStore
import com.infrascan.data.DeviceMemory
import com.infrascan.data.ScheduleConfig
import com.infrascan.data.Store
import com.infrascan.net.NetInfo
import com.infrascan.net.ScanEngine
import com.infrascan.net.ScanRecord
import com.infrascan.net.WifiScan
import com.infrascan.vuln.Family
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Calendar
import java.util.concurrent.TimeUnit

/**
 * Scheduled scan. Runs only when the phone is on the network the schedule was created on, so it
 * never scans a network the user did not choose. Saves the result and notifies a short summary.
 */
class ScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        val ctx = applicationContext
        val store = Store(ctx)
        val sch = store.schedule
        if (!sch.enabled || !store.acceptedTerms) return Result.success()
        val net = NetInfo.snapshot(ctx)
        val stamp = java.text.SimpleDateFormat("dd MMM HH:mm", java.util.Locale.US).format(java.util.Date())
        if (net.localIp == null || net.networkKey != sch.networkKey) {
            store.lastScheduleStatus = "Skipped $stamp: " + when {
                net.localIp == null -> "not connected"
                net.isWifi && net.ssid == null && net.bssid == null && net.mode == null ->
                    "Android hid the Wi-Fi name, so the network could not be confirmed. Set location to 'Allow all the time'."
                else -> "not on ${sch.networkLabel ?: "the scheduled network"}"
            }
            return Result.success()
        }

        Vuln.ensureLoaded(ctx)
        val t = Templates.resolve(Templates.byId(sch.templateId), store.advanced)
        val creds = if (t.credentialed) CredentialStore(ctx) else null
        val wm = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val lock = wm.createMulticastLock("infrascan-schedule").apply { setReferenceCounted(false); acquire() }
        val start = System.currentTimeMillis()
        val wifi = if (Family.WIFI in t.families) runCatching { WifiScan.read(ctx, net) }.getOrNull() else null
        val hosts = try {
            withTimeoutOrNull(9 * 60_000L) { ScanEngine(ctx).discover(net, t, creds, memory = { DeviceMemory(store.list(), net) }, onHost = {}, onProgress = {}) }
        } finally {
            lock.release()
        } ?: return Result.success()

        val now = System.currentTimeMillis()
        val rec = ScanRecord(start, start, now - start, net, hosts, policy = t.id, rulesVersion = Vuln.revision, evaluatedAt = now, wifi = wifi)
        val prev = store.previous(net.networkKey, start, t.id)
        store.save(rec)
        val newDevices = prev?.let { Store.diff(hosts, it.hosts).added.size }
        val newFindings = prev?.let { Vuln.diff(Vuln.reevaluate(it, t), rec).added.size }
        val summary = Notifier.summary(hosts, newDevices, newFindings)
        store.lastScheduleStatus = "Ran $stamp: $summary"
        Notifier.scanDone(ctx, "Scheduled ${t.name.lowercase()} · ${net.ssid ?: sch.networkLabel ?: "network"}", summary, rec.id)
        return Result.success()
    }

    companion object {
        private const val NAME = "infrascan-schedule"

        fun schedule(ctx: Context, s: ScheduleConfig) {
            val wm = WorkManager.getInstance(ctx)
            if (!s.enabled || s.networkKey == null) { wm.cancelUniqueWork(NAME); return }
            val req = PeriodicWorkRequestBuilder<ScanWorker>(s.frequency.days, TimeUnit.DAYS)
                .setInitialDelay(delayUntil(s.hour, System.currentTimeMillis()), TimeUnit.MILLISECONDS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).setRequiresBatteryNotLow(true).build())
                .build()
            wm.enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
        }

        /** Milliseconds from [now] to the next [hour]:00 local time. */
        fun delayUntil(hour: Int, now: Long): Long {
            val c = Calendar.getInstance().apply {
                timeInMillis = now
                set(Calendar.HOUR_OF_DAY, hour); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
                if (timeInMillis <= now) add(Calendar.DAY_OF_YEAR, 1)
            }
            return c.timeInMillis - now
        }
    }
}
