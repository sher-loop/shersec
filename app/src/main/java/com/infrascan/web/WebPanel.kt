package com.infrascan.web

import android.app.ActivityManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.infrascan.BuildConfig
import com.infrascan.MainActivity
import com.infrascan.R
import com.infrascan.data.ExportFormat
import com.infrascan.data.Fmt
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.data.Report
import com.infrascan.data.Store
import com.infrascan.net.NetInfo
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.ScanRecord
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import com.infrascan.work.LiveScan
import com.infrascan.work.ScanHub
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.net.InetAddress

data class WebPanelState(
    /** The panel is on: serving, or waiting for its network to come back. */
    val running: Boolean = false,
    val starting: Boolean = false,
    /** Address to open in a browser; null while paused or waiting for Wi-Fi. */
    val url: String? = null,
    /** Why it is not serving right now. */
    val status: String? = null,
    val sessions: Int = 0,
    val lastAccess: Long? = null,
    val blocked: Boolean = false,
    val error: String? = null,
)

/** Start/stop the LAN web panel and watch its state from the UI. */
object WebPanel {
    const val ACTION_START = "com.infrascan.web.START"
    const val ACTION_STOP = "com.infrascan.web.STOP"

    /** Auto-stop choices, in minutes without visits; 0 keeps the panel on until it is stopped. */
    val AUTO_STOP = listOf(0, 60, 480)

    val state = MutableStateFlow(WebPanelState())

    /** The running panel's login (same process), so a password change reaches it at once. */
    @Volatile internal var auth: WebAuth? = null

    /** Stops the running panel's server on the spot, before the service itself winds down. */
    @Volatile internal var halt: (() -> Unit)? = null

    fun start(ctx: Context) {
        state.value = state.value.copy(starting = true, error = null)
        try {
            ContextCompat.startForegroundService(ctx, Intent(ctx, WebPanelService::class.java).setAction(ACTION_START))
        } catch (e: Exception) {
            state.value = WebPanelState(error = "Android did not let the web panel start: ${e.message}")
        }
    }

    fun stop(ctx: Context) {
        halt?.invoke()
        state.value = WebPanelState()
        ctx.stopService(Intent(ctx, WebPanelService::class.java))
    }

    /** New password: every browser has to log in again. */
    fun passwordChanged(p: PasswordHash?) {
        auth?.setPassword(p)
        state.value = state.value.copy(sessions = 0, blocked = false)
    }

    /** Lets logins in again after too many wrong passwords. */
    fun unblock() {
        auth?.unblock()
        state.value = state.value.copy(blocked = false)
    }

    fun logoutAll() {
        auth?.logoutAll()
        state.value = state.value.copy(sessions = 0)
    }

    /**
     * Whether [b] is the network the panel was started on ([a]). The Wi-Fi name decides when both
     * are known, else the subnet and gateway; the phone's own hotspot always matches itself.
     */
    fun sameNetwork(a: NetworkSnapshot, b: NetworkSnapshot): Boolean = when {
        a.mode != null || b.mode != null -> a.mode != null && b.mode != null
        a.ssid != null && b.ssid != null -> a.ssid == b.ssid
        else -> a.cidr != null && a.cidr == b.cidr && a.gateway == b.gateway
    }

    fun networkName(n: NetworkSnapshot): String = n.ssid ?: n.mode ?: n.cidr ?: "its network"
}

/** Battery settings that decide whether the panel keeps running while the screen is off. */
object Power {
    fun unrestricted(ctx: Context): Boolean =
        (ctx.getSystemService(Context.POWER_SERVICE) as PowerManager).isIgnoringBatteryOptimizations(ctx.packageName)

    /** "Restricted" battery use: Android may stop background work, the panel included. */
    fun restricted(ctx: Context): Boolean =
        Build.VERSION.SDK_INT >= 28 && (ctx.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).isBackgroundRestricted

    private fun appSettings(ctx: Context) = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}"))

    /** The system "Let SherSec run in the background?" dialog, or the closest settings page this phone has. */
    fun askUnrestricted(ctx: Context) {
        val tries = listOf(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${ctx.packageName}")),
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
            appSettings(ctx),
        )
        for (i in tries) if (runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess) return
    }

    /** App info, where phones like OnePlus, Xiaomi and Samsung keep their own "background activity" switch. */
    fun openAppSettings(ctx: Context) {
        runCatching { ctx.startActivity(appSettings(ctx).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }
}

/** Real data for the panel: live scan from ScanHub, saved scans from Store, reports from Report. */
class AndroidBackend(private val ctx: Context) : WebBackend {
    private val store = Store(ctx)
    override val appName = "SherSec"
    override val appVersion: String = BuildConfig.VERSION_NAME
    override fun network(): NetworkSnapshot = NetInfo.snapshot(ctx)
    override fun live(): LiveScan = ScanHub.state.value
    override fun records(): List<ScanRecord> = store.list()

    override fun record(id: Long): ScanRecord? {
        val r = store.get(id) ?: return null
        Vuln.ensureLoaded(ctx)
        if (r.rulesVersion == Vuln.revision) return r
        val t = Templates.resolve(Templates.byId(r.policy ?: Templates.DISCOVERY.id), store.advanced)
        return Vuln.reevaluate(r, t).also { store.save(it) }
    }

    override fun labels(net: NetworkSnapshot?): Map<String, String> = store.labels(net)
    override fun known(networkKey: String): Set<String> = store.known(networkKey)
    override fun palette(): Palette = Palettes.app(store.themeId)
    override fun startScan(templateId: String, range: String?): String? = runBlocking { ScanHub.start(ctx, templateId, "web", range) }
    override fun stopScan() = ScanHub.stop()
    override fun export(r: ScanRecord, f: ExportFormat): ByteArray = Report.render(r, f, store.labels(r.network), store.reportOptions)
}

/**
 * Foreground service hosting the web panel, bound to the phone's LAN address only (never all
 * interfaces) and guarded by the password set in the app.
 *
 * It keeps serving with the screen off: a partial wake lock keeps the CPU up and Wi-Fi locks
 * keep the radio responsive (Android 14+ honours those only with the screen on, so replies can
 * be a little slower then). Android restarts it if it is killed. When Wi-Fi drops it waits; on
 * any other network it pauses rather than open itself there. It stops only when told to, or
 * after the auto-stop time if one is set.
 */
class WebPanelService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()
    @Volatile private var stopping = false
    private var loop: Job? = null
    @Volatile private var server: HttpServer? = null
    private var api: WebApi? = null
    private var auth: WebAuth? = null
    private var home: NetworkSnapshot? = null
    @Volatile private var boundIp: String? = null
    @Volatile private var boundPort: Int = 0
    @Volatile private var lastAccess = System.currentTimeMillis()
    @Volatile private var status: String? = null
    @Volatile private var shown: String? = null
    private val wifiLocks = mutableListOf<WifiManager.WifiLock>()
    private var wakeLock: PowerManager.WakeLock? = null
    private lateinit var store: Store
    private val halt: () -> Unit = { shutdown() }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        store = Store(applicationContext)
        WebPanel.halt = halt
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == WebPanel.ACTION_STOP) {
            shutdown()
            WebPanel.state.value = WebPanelState()
            stopSelf()
            return START_NOT_STICKY
        }
        // Started with startForegroundService, or restarted by Android: foreground first, always.
        if (!goForeground(shown ?: "Starting…", server?.running == true)) {
            fail("Android did not let the web panel run in the background. Open SherSec and start it again.")
            return START_NOT_STICKY
        }
        if (loop == null && !stopping) {
            val pw = store.webPassword
            if (pw == null) {
                fail("Set a web panel password first.")
                return START_NOT_STICKY
            }
            loop = scope.launch { run(pw) }
        }
        return START_STICKY
    }

    private suspend fun run(pw: PasswordHash) {
        val a = WebAuth(pw)
        auth = a
        WebPanel.auth = a
        api = WebApi(
            AndroidBackend(applicationContext), a,
            asset = { name -> runCatching { assets.open("web/$name").use { it.readBytes() } }.getOrNull() },
            hosts = { setOf("$boundIp:$boundPort") },
            onAccess = { lastAccess = System.currentTimeMillis() },
        )
        val first = NetInfo.snapshot(this)
        val ip = first.localIp
        if (ip == null) { fail("Not connected to a network. Join Wi-Fi or start the hotspot first."); return }
        home = first
        if (!bind(ip)) { fail("Ports ${PORTS.first}–${PORTS.last} are all in use."); return }
        acquireLocks()
        lastAccess = System.currentTimeMillis()
        publish()
        while (!stopping) {
            delay(if (server != null) 15_000 else 5_000)
            if (stopping) return
            watchNetwork()
            val limit = store.webAutoStopMin
            if (limit > 0 && System.currentTimeMillis() - lastAccess > limit * 60_000L && !ScanHub.running) {
                fail("Stopped after ${Fmt.duration(limit * 60_000L)} without visits.")
                return
            }
            runCatching { wakeLock?.acquire(WAKE_MS) }
            publish()
        }
    }

    /** Follows the phone to a new address on the same network; pauses offline or on any other network. */
    private fun watchNetwork() {
        val n = NetInfo.snapshot(this)
        val ip = n.localIp
        val h = home ?: n.also { home = it }
        status = when {
            ip == null -> { unbind(); "Waiting for Wi-Fi…" }
            !WebPanel.sameNetwork(h, n) -> { unbind(); "Paused on another network. It resumes on ${WebPanel.networkName(h)}." }
            ip != boundIp || server?.running != true -> if (rebind(ip)) null else "Could not open a port. Retrying…"
            else -> null
        }
    }

    private fun url() = "http://$boundIp:$boundPort"

    /** Listens on [ip], keeping the previous port when it is free so open tabs and bookmarks still work. */
    private fun bind(ip: String): Boolean = synchronized(lock) {
        if (stopping) return false
        val a = api ?: return false
        val order = (listOf(boundPort).filter { it in PORTS } + PORTS).distinct()
        for (p in order) {
            try {
                server = HttpServer(InetAddress.getByName(ip), p, a::handle).start()
                boundIp = ip
                boundPort = p
                return true
            } catch (_: IOException) {
                // Port taken: try the next.
            }
        }
        false
    }

    private fun unbind() = synchronized(lock) {
        server?.stop()
        server = null
    }

    private fun rebind(ip: String): Boolean {
        unbind()
        return bind(ip)
    }

    private fun fail(msg: String) {
        WebPanel.state.value = WebPanelState(error = msg)
        stopSelf()
    }

    private fun publish() {
        val a = auth ?: return
        if (stopping) return
        val serving = server?.running == true
        val text = if (serving) url() else status ?: "Starting…"
        WebPanel.state.value = WebPanelState(
            running = true, url = if (serving) url() else null, status = if (serving) null else text,
            sessions = a.sessionCount, lastAccess = lastAccess, blocked = a.blocked,
        )
        if (text != shown) goForeground(text, serving)
    }

    private fun goForeground(text: String, serving: Boolean): Boolean {
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, "Web panel", NotificationManager.IMPORTANCE_LOW),
            )
        }
        val open = PendingIntent.getActivity(
            this, 70, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stop = PendingIntent.getService(
            this, 71, Intent(this, WebPanelService::class.java).setAction(WebPanel.ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shersec)
            .setContentTitle(if (serving) "SherSec web panel is on" else "SherSec web panel")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setContentIntent(open)
            .addAction(0, "Stop", stop)
            .build()
        return try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIFICATION_ID, n)
            shown = text
            true
        } catch (_: Exception) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun acquireLocks() {
        synchronized(lock) {
            // shutdown() may already have run; it would never release locks taken after it.
            if (stopping) return
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            // HIGH_PERF keeps Wi-Fi out of power save with the screen off (up to Android 13); LOW_LATENCY helps while it is on.
            val modes = listOf(WifiManager.WIFI_MODE_FULL_HIGH_PERF) +
                if (Build.VERSION.SDK_INT >= 29) listOf(WifiManager.WIFI_MODE_FULL_LOW_LATENCY) else emptyList()
            modes.forEach { m ->
                runCatching { wm.createWifiLock(m, "shersec:web:$m").apply { setReferenceCounted(false); acquire() } }
                    .getOrNull()?.let { wifiLocks += it }
            }
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "shersec:web").apply { setReferenceCounted(false); acquire(WAKE_MS) }
        }
    }

    private fun releaseLocks() {
        synchronized(lock) {
            wifiLocks.forEach { runCatching { if (it.isHeld) it.release() } }
            wifiLocks.clear()
            runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
            wakeLock = null
        }
    }

    /** Closes the server and every open connection now. Safe to call more than once. */
    private fun shutdown() {
        stopping = true
        synchronized(lock) {
            server?.stop()
            server = null
        }
        if (WebPanel.auth === auth) WebPanel.auth = null
        scope.cancel()
        releaseLocks()
    }

    override fun onDestroy() {
        shutdown()
        if (WebPanel.halt === halt) WebPanel.halt = null
        val s = WebPanel.state.value
        WebPanel.state.value = WebPanelState(error = s.error?.takeIf { !s.running })
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL = "web_panel"
        private const val NOTIFICATION_ID = 77
        private const val WAKE_MS = 30 * 60_000L
        val PORTS = 8787..8797
    }
}
