package com.infrascan.work

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.infrascan.data.Store
import com.infrascan.net.Severity
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import com.infrascan.vuln.VulnUpdater
import java.util.concurrent.TimeUnit

/** Weekly refresh of CVE / KEV / EPSS data, then "live results" for the latest scan of each network. */
class RulesWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        val ctx = applicationContext
        val store = Store(ctx)
        if (!store.autoUpdateRules) return Result.success()
        val r = VulnUpdater.update(ctx, VulnUpdater.Mode.FULL, store.nvdApiKey)
        store.lastRulesStatus = r.message
        if (!r.ok) return Result.retry()
        store.lastRulesUpdate = System.currentTimeMillis()
        LiveResults.refresh(ctx, store, notify = true)
        return Result.success()
    }

    companion object {
        private const val NAME = "infrascan-rules"

        fun schedule(ctx: Context, enabled: Boolean) {
            val wm = WorkManager.getInstance(ctx)
            if (!enabled) { wm.cancelUniqueWork(NAME); return }
            val req = PeriodicWorkRequestBuilder<RulesWorker>(7, TimeUnit.DAYS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).setRequiresBatteryNotLow(true).build())
                .build()
            wm.enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}

/** Re-evaluates saved scans against the current rules without rescanning. */
object LiveResults {
    /** Updates the newest scan of every network; returns how many new critical/high findings appeared. */
    fun refresh(ctx: Context, store: Store, notify: Boolean): Int {
        Vuln.ensureLoaded(ctx)
        var total = 0
        val lines = ArrayList<String>()
        var firstId: Long? = null
        store.latestPerNetwork().forEach { rec ->
            if (rec.rulesVersion == Vuln.revision) return@forEach
            val t = Templates.resolve(Templates.byId(rec.policy ?: "discovery"), store.advanced)
            val now = Vuln.reevaluate(rec, t)
            val added = Vuln.diff(rec, now).added.filter { it.second.severity >= Severity.HIGH }
            store.save(now)
            if (added.isNotEmpty()) {
                total += added.size
                if (firstId == null) firstId = rec.id
                added.forEach { (h, f) -> lines += "${f.severity.name} ${h.ip}: ${f.title}" }
            }
        }
        if (notify && total > 0) Notifier.newFindings(ctx, "$total new critical/high finding${if (total > 1) "s" else ""} in saved scans", lines, firstId)
        return total
    }
}
