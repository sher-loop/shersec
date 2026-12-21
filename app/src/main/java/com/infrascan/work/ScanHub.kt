package com.infrascan.work

import android.content.Context
import android.net.wifi.WifiManager
import android.os.PowerManager
import com.infrascan.net.Targets
import com.infrascan.data.CredentialStore
import com.infrascan.data.DeviceMemory
import com.infrascan.data.Fmt
import com.infrascan.data.ScanDiff
import com.infrascan.data.Store
import com.infrascan.net.Host
import com.infrascan.net.NetInfo
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.Oui
import com.infrascan.net.ScanEngine
import com.infrascan.net.ScanRecord
import com.infrascan.net.WifiAudit
import com.infrascan.net.WifiScan
import com.infrascan.vuln.Family
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The scan being run (or the last one), shared by the app screens and the web panel. */
data class LiveScan(
    /** Start time, also the id of the saved record. 0 = no scan yet. */
    val id: Long = 0L,
    val running: Boolean = false,
    val progress: Float = 0f,
    val phase: String = "Idle",
    val templateId: String? = null,
    val network: NetworkSnapshot? = null,
    val hosts: Map<String, Host> = emptyMap(),
    val finishedAt: Long? = null,
    val saved: Boolean = false,
    val diff: ScanDiff? = null,
    /** "app" or "web". */
    val source: String = "app",
    /** The range being scanned, as typed; null = the whole network. */
    val range: String? = null,
    /** The Wi-Fi heard during the scan, when the scan type checks Wi-Fi. */
    val wifi: WifiAudit? = null,
) {
    fun toRecord(): ScanRecord? = network?.takeIf { id > 0 }?.let {
        ScanRecord(id, id, (finishedAt ?: System.currentTimeMillis()) - id, it, hosts.values.sortedBy { h -> h.ipSortKey },
            policy = templateId, rulesVersion = Vuln.revision, range = range, wifi = wifi)
    }
}

/**
 * Runs discovery scans outside any screen, so a scan started from the web panel keeps going
 * when the app is closed (the web panel's foreground service keeps the process alive).
 */
object ScanHub {
    val state = MutableStateFlow(LiveScan())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    @Volatile private var job: Job? = null

    val running: Boolean get() = job?.isActive == true

    /** Starts a scan of the network the phone is on, or of [range] ("10.0.0.0-10.0.1.254"). Returns why it could not start, or null. */
    suspend fun start(context: Context, templateId: String, source: String, range: String? = null): String? {
        val ctx = context.applicationContext
        if (running) return "A scan is already running"
        val net = withContext(Dispatchers.IO) { NetInfo.snapshot(ctx) }
        if (net.localIp == null) return "No LAN connection: join a Wi-Fi network first"
        val targets = range?.takeIf { it.isNotBlank() }?.let { text ->
            when (val p = Targets.parse(text, net)) {
                is Targets.Parsed.Bad -> return p.why
                is Targets.Parsed.Ok -> p.range
            }
        }
        synchronized(this) {
            if (running) return "A scan is already running"
            job = scope.launch { run(ctx, net, templateId, source, targets) }
        }
        return null
    }

    fun stop() { job?.cancel() }

    private suspend fun run(ctx: Context, net: NetworkSnapshot, templateId: String, source: String, targets: Targets.Range?) {
        val store = Store(ctx)
        withContext(Dispatchers.IO) { Oui.load(ctx); Vuln.ensureLoaded(ctx) }
        val t = Templates.resolve(Templates.byId(templateId), store.advanced)
        val creds = if (t.credentialed) CredentialStore(ctx) else null
        val start = System.currentTimeMillis()
        state.value = LiveScan(id = start, running = true, phase = "Starting · ${t.name}", templateId = t.id, network = net, source = source, range = targets?.text)
        val wm = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val lock = wm.createMulticastLock("infrascan").apply { setReferenceCounted(false); acquire() }
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        val wake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "shersec:scan").apply { setReferenceCounted(false); acquire(30 * 60_000L) }
        try {
            // The networks the radio heard: the phone's own scan list, read once at the start.
            val wifi = if (Family.WIFI in t.families) runCatching { WifiScan.read(ctx, net) }.getOrNull() else null
            if (wifi != null) state.update { it.copy(wifi = wifi) }
            val hosts = ScanEngine(ctx).discover(
                net, t, creds, memory = { DeviceMemory(store.list(), net) }, range = targets?.addresses,
                onHost = { h -> state.update { it.copy(hosts = it.hosts + (h.ip to h)) } },
                onProgress = { p -> state.update { it.copy(progress = p.fraction, phase = p.phase) } },
            )
            val now = System.currentTimeMillis()
            val rec = ScanRecord(start, start, now - start, net, hosts, policy = t.id, rulesVersion = Vuln.revision, evaluatedAt = now,
                range = targets?.text, wifi = wifi)
            val diff = withContext(Dispatchers.IO) {
                val prev = store.previous(net.networkKey, start, t.id, targets?.text)
                store.save(rec)
                prev?.let { Store.diff(hosts, it.hosts) }
            }
            state.update {
                it.copy(running = false, progress = 1f, hosts = hosts.associateBy { h -> h.ip }, finishedAt = now, saved = true,
                    diff = diff, phase = "Done · ${hosts.size} hosts in ${Fmt.duration(now - start)}")
            }
            if (!AppVisibility.foreground && store.notifyOnFinish) {
                Notifier.scanDone(ctx, "${t.name} finished · ${net.label}" + (targets?.let { " · ${it.text}" } ?: ""),
                    Notifier.summary(hosts, diff?.added?.size, null), rec.id)
            }
        } catch (e: CancellationException) {
            state.update { it.copy(running = false, phase = "Stopped", finishedAt = System.currentTimeMillis()) }
            throw e
        } catch (e: Exception) {
            state.update { it.copy(running = false, phase = "Failed: ${e.message ?: e.javaClass.simpleName}", finishedAt = System.currentTimeMillis()) }
        } finally {
            runCatching { lock.release() }
            runCatching { if (wake.isHeld) wake.release() }
        }
    }
}
