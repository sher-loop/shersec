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
import com.infrascan.data.DeviceMemory
import com.infrascan.data.Store
import com.infrascan.net.NetInfo
import com.infrascan.net.ScanEngine
import com.infrascan.net.ScanRecord
import com.infrascan.net.forHost
import com.infrascan.net.knows
import com.infrascan.vuln.Templates
import java.util.concurrent.TimeUnit

/** Periodic light scan; notifies when a device that isn't marked "known" joins the network. */
class MonitorWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        val ctx = applicationContext
        val store = Store(ctx)
        if (!store.monitorEnabled) return Result.success()
        val net = NetInfo.snapshot(ctx)
        if (!net.isWifi || net.localIp == null) return Result.success()

        val wm = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val lock = wm.createMulticastLock("infrascan-monitor").apply { setReferenceCounted(false); acquire() }
        val start = System.currentTimeMillis()
        val hosts = try {
            ScanEngine(ctx).discover(net, Templates.DISCOVERY, null, memory = { DeviceMemory(store.list(), net) }, onHost = {}, onProgress = {})
        } finally { lock.release() }

        // Compare with every recent scan of this network, not only monitor runs.
        val recent = store.list().filter { it.network.networkKey == net.networkKey }.take(10)
        val seenBefore = store.known(net.networkKey) + recent.flatMap { r -> r.hosts.map { it.key } }
        val newcomers = hosts.filter { !it.isSelf && !seenBefore.knows(it) }

        // Save only when something new appeared or the last saved discovery is old, so the monitor
        // does not push real scans out of the 60-scan history.
        val lastDiscovery = recent.firstOrNull { (it.policy ?: "discovery") == "discovery" && it.range == null }
        if (newcomers.isNotEmpty() || lastDiscovery == null || start - lastDiscovery.startedAt > 6 * 3_600_000L) {
            store.save(ScanRecord(start, start, System.currentTimeMillis() - start, net, hosts, policy = Templates.DISCOVERY.id))
        }
        if (newcomers.isNotEmpty() && recent.isNotEmpty()) Notifier.newDevices(ctx, net.ssid, store.labels(net).let { l -> newcomers.map { "${it.nameOrKind(l.forHost(it))} · ${it.ip}" } })
        return Result.success()
    }

    companion object {
        private const val NAME = "infrascan-monitor"

        fun schedule(ctx: Context, enabled: Boolean) {
            val wm = WorkManager.getInstance(ctx)
            if (!enabled) { wm.cancelUniqueWork(NAME); return }
            val req = PeriodicWorkRequestBuilder<MonitorWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build())
                .build()
            wm.enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
        }
    }
}
