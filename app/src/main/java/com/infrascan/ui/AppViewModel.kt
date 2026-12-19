package com.infrascan.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.infrascan.data.CredentialEntry
import com.infrascan.data.CredentialStore
import com.infrascan.data.ExportFormat
import com.infrascan.data.Glyphs
import com.infrascan.data.ListFormat
import com.infrascan.data.Palettes
import com.infrascan.data.Report
import com.infrascan.data.ReportOptions
import com.infrascan.data.ScanDiff
import com.infrascan.data.ScheduleConfig
import com.infrascan.data.Store
import com.infrascan.net.DeviceType
import com.infrascan.net.DiscoveryDepth
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.NetInfo
import com.infrascan.net.NetTools
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.Oui
import com.infrascan.net.PortProfile
import com.infrascan.net.PortScanner
import com.infrascan.net.Ports
import com.infrascan.net.ScanEngine
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.Subnet
import com.infrascan.net.Tools
import com.infrascan.net.TopPorts
import com.infrascan.vuln.AdvancedConfig
import com.infrascan.vuln.FindingFilter
import com.infrascan.vuln.Groups
import com.infrascan.vuln.RuleAction
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Templates
import com.infrascan.vuln.UserRule
import com.infrascan.vuln.Vuln
import com.infrascan.vuln.VulnUpdater
import com.infrascan.web.PasswordHash
import com.infrascan.web.WebPanel
import com.infrascan.web.WebPanelState
import com.infrascan.work.LiveResults
import com.infrascan.work.MonitorWorker
import com.infrascan.work.RulesWorker
import com.infrascan.work.ScanHub
import com.infrascan.work.ScanWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class Tab(val label: String, val title: String, val icon: String) {
    SCAN("SCAN", "Scan", Glyphs.SCAN),
    MAP("MAP", "Network map", Glyphs.MAP),
    VULNS("VULNS", "Vulnerabilities", Glyphs.SHIELD),
    TOOLS("TOOLS", "Tools", Glyphs.TERMINAL),
    HISTORY("LOG", "Scan log", Glyphs.CLOCK),
    SETTINGS("SETTINGS", "Settings", Glyphs.SLIDERS),
    WEB("WEB", "Web panel", Glyphs.GLOBE);

    companion object {
        /** Tabs in the bottom bar; the rest open from the sidebar. */
        val BOTTOM = listOf(SCAN, MAP, VULNS, TOOLS, HISTORY)
    }
}

enum class HostSort(val label: String) { IP("IP"), NAME("Name"), RISK("Risk"), TYPE("Type") }

/** What a tool's input is, so the host picker can fill it in. */
enum class ToolTarget { HOST, HOST_PORT, NAME, MAC, NONE }

enum class ToolKind(val label: String, val title: String, val hint: String, val icon: String, val target: ToolTarget, val about: String) {
    PING("PING", "Ping", "host or IP", Glyphs.PULSE, ToolTarget.HOST, "Round-trip time and packet loss"),
    TRACE("TRACE", "Traceroute", "host or IP", Glyphs.ROUTE, ToolTarget.HOST, "Every router between this phone and the target"),
    PORTS("PORTS", "Port scan", "IP  [ports e.g. 22,80,8000-8100]", Glyphs.TARGET, ToolTarget.HOST, "TCP connect scan; nmap's top 1000 ports by default"),
    CHECK("CHECK", "Safe checks", "IP of a scanned device", Glyphs.SHIELD_OK, ToolTarget.HOST, "Run the policy's checks on one device and show the evidence"),
    BANNER("BANNER", "Banner grab", "IP:port", Glyphs.FLAG, ToolTarget.HOST_PORT, "What a service says when you connect to it"),
    HTTP("HTTP", "HTTP headers", "IP[:port][/path] or URL", Glyphs.BROWSER, ToolTarget.HOST_PORT, "Headers, security-header grade and cookie flags"),
    TLS("TLS", "TLS certificate", "host[:port]", Glyphs.LOCK, ToolTarget.HOST_PORT, "Certificate, expiry, names, fingerprint, old TLS versions"),
    NAMES("NAMES", "Name lookup", "IP", Glyphs.TAG, ToolTarget.HOST, "Reverse DNS, NetBIOS and mDNS names of a device"),
    DNS("DNS", "DNS lookup", "domain or IP", Glyphs.GLOBE, ToolTarget.NAME, "DNS records of a domain, or the PTR of an IP"),
    WHOIS("WHOIS", "Whois", "domain or IP", Glyphs.DOC, ToolTarget.NAME, "Who registered a domain or owns an IP block"),
    WOL("WAKE", "Wake-on-LAN", "MAC address", Glyphs.POWER, ToolTarget.MAC, "Send a magic packet to wake a sleeping computer"),
    MAC("MAC", "MAC vendor", "MAC address or OUI", Glyphs.CARD, ToolTarget.MAC, "Manufacturer and address type of a MAC"),
    SUBNET("SUBNET", "Subnet calc", "IP/prefix e.g. 192.168.1.37/26", Glyphs.SUBNET, ToolTarget.NONE, "Network, mask, broadcast and host range"),
}

enum class VulnView(val label: String) { ISSUES("BY ISSUE"), HOSTS("BY HOST"), CVES("BY CVE") }

data class PortScanState(val ip: String, val done: Int, val total: Int, val running: Boolean)

/** Opens the detail of one issue; with [hostKey] the rule buttons default to that host. */
data class DetailRef(val groupKey: String, val hostKey: String? = null)

data class RulesInfo(
    val revision: String,
    val cves: Int,
    val kev: Int,
    val kevVersion: String?,
    val epssDate: String?,
    val lastUpdate: Long,
    val status: String?,
    val hasApiKey: Boolean,
)

/** One saved scan next to the one before it on the same network. */
data class CompareResult(
    val now: ScanRecord,
    val before: ScanRecord?,
    val diff: ScanDiff?,
    val newFindings: List<Pair<Host, Finding>>,
    val fixed: List<Pair<Host, Finding>>,
)

data class ToolRun(val kind: ToolKind, val arg: String, val at: Long)

data class UiState(
    val tab: Tab = Tab.SCAN,
    val network: NetworkSnapshot? = null,
    val hosts: Map<String, Host> = emptyMap(),
    val scanning: Boolean = false,
    val progress: Float = 0f,
    val phase: String = "Idle",
    /** Start of the scan on screen (also its id). */
    val lastScanAt: Long? = null,
    val finishedAt: Long? = null,
    /** "web" when the scan on screen was started from the web panel. */
    val scanSource: String? = null,
    val viewingHistory: ScanRecord? = null,
    val diff: ScanDiff? = null,
    val known: Set<String> = emptySet(),
    val labels: Map<String, String> = emptyMap(),
    val selectedIp: String? = null,
    val portScan: PortScanState? = null,
    val history: List<ScanRecord> = emptyList(),
    val query: String = "",
    val typeFilter: DeviceType? = null,
    val sort: HostSort = HostSort.IP,
    val monitor: Boolean = false,
    val portTimeout: Int = 350,
    val acceptedTerms: Boolean = false,
    val toast: String? = null,
    // ---- appearance & web panel ----
    val themeId: String = Palettes.NOIR.id,
    val fontMode: String = "auto",
    val web: WebPanelState = WebPanelState(),
    val webPasswordSet: Boolean = false,
    /** Minutes without visits before the panel stops itself; 0 = never. */
    val webAutoStop: Int = 0,
    val webBatteryAsked: Boolean = false,
    // ---- tools ----
    val toolKind: ToolKind = ToolKind.PING,
    val toolInput: String = "",
    val toolLines: List<String> = emptyList(),
    val toolRunning: Boolean = false,
    val toolRecent: List<ToolRun> = emptyList(),
    // ---- policies & vulnerability management ----
    val templateId: String = "basic",
    val advanced: AdvancedConfig = AdvancedConfig(),
    /** Template of the scan on screen. */
    val policy: String? = null,
    val vulnFilter: FindingFilter = FindingFilter(),
    val vulnView: VulnView = VulnView.ISSUES,
    val detail: DetailRef? = null,
    val rules: List<UserRule> = emptyList(),
    val rulesInfo: RulesInfo? = null,
    val rulesUpdating: Boolean = false,
    val rulesProgress: String? = null,
    val rulesFraction: Float = 0f,
    val autoUpdate: Boolean = false,
    val notifyFinish: Boolean = true,
    val schedule: ScheduleConfig = ScheduleConfig(),
    val report: ReportOptions = ReportOptions(),
    val credentials: List<CredentialEntry> = emptyList(),
    val pins: Map<String, String> = emptyMap(),
    val credAudit: String? = null,
    val scheduleStatus: String? = null,
    val compare: CompareResult? = null,
) {
    val hostList: List<Host> get() = hosts.values.sortedBy { it.ipSortKey }
    val selected: Host? get() = selectedIp?.let { hosts[it] }
    val depth: DiscoveryDepth get() = advanced.depth
    val template: ScanTemplate get() = Templates.resolve(Templates.byId(templateId), advanced)

    /** Device count per type group (phones and "this phone" together). */
    val typeCounts: Map<DeviceType, Int> get() = hosts.values.groupingBy { it.type.group }.eachCount()

    fun matchesType(h: Host) = typeFilter == null || h.type.group == typeFilter

    /** Hosts after the search box and type filter, in the chosen order. */
    val visibleHosts: List<Host>
        get() {
            val q = query.trim().lowercase()
            val list = hosts.values.filter { h ->
                matchesType(h) && (q.isEmpty() || listOfNotNull(h.ip, h.mac, h.vendor, h.hostname, labels[h.key], h.type.label, h.os)
                    .any { q in it.lowercase() } || h.openPorts.any { it.port.toString() == q || q in it.service })
            }
            return when (sort) {
                HostSort.IP -> list.sortedBy { it.ipSortKey }
                HostSort.NAME -> list.sortedWith(compareBy<Host> { it.title(labels[it.key]) == null }
                    .thenBy { it.title(labels[it.key])?.lowercase() ?: it.vendor?.lowercase() ?: "~" }.thenBy { it.ipSortKey })
                HostSort.RISK -> list.sortedWith(compareByDescending<Host> { Groups.hostScore(it) }.thenByDescending { it.riskRank }
                    .thenByDescending { it.openPorts.size }.thenBy { it.ipSortKey })
                HostSort.TYPE -> list.sortedWith(compareBy<Host> { it.type.group.ordinal }.thenBy { it.ipSortKey })
            }
        }
}

class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context get() = getApplication()
    private val store = Store(app)
    private val creds = CredentialStore(app)
    private val engine = ScanEngine(app)
    val state = MutableStateFlow(
        UiState(
            monitor = store.monitorEnabled, portTimeout = store.portTimeoutMs,
            acceptedTerms = store.acceptedTerms, labels = store.labels(),
            templateId = store.templateId, advanced = store.advanced,
            autoUpdate = store.autoUpdateRules, notifyFinish = store.notifyOnFinish,
            schedule = store.schedule, report = store.reportOptions, scheduleStatus = store.lastScheduleStatus,
            themeId = store.themeId, fontMode = store.fontMode,
            webAutoStop = store.webAutoStopMin, webBatteryAsked = store.webBatteryAsked,
            sort = runCatching { HostSort.valueOf(store.hostSort) }.getOrDefault(HostSort.IP),
        )
    )

    private var portJob: Job? = null
    private var toolJob: Job? = null
    private var rulesJob: Job? = null

    init {
        viewModelScope.launch(Dispatchers.IO) {
            Oui.load(ctx)
            Vuln.ensureLoaded(ctx)
            state.update { it.copy(rules = Vuln.rules, rulesInfo = rulesInfo()) }
            state.update { it.copy(webPasswordSet = store.webPassword != null) }
            refreshCreds()
        }
        refreshNetwork()
        loadHistory()
        followScans()
        viewModelScope.launch { WebPanel.state.collect { w -> state.update { it.copy(web = w) } } }
    }

    fun setTab(t: Tab) {
        state.update { it.copy(tab = t) }
        // Background workers write these; pick up their latest results when Settings opens.
        if (t == Tab.SETTINGS) viewModelScope.launch(Dispatchers.IO) {
            state.update { it.copy(scheduleStatus = store.lastScheduleStatus, rulesInfo = if (Vuln.db.cveCount > 0) rulesInfo() else it.rulesInfo) }
        }
    }
    fun select(ip: String?) = state.update { it.copy(selectedIp = ip) }
    fun setQuery(q: String) = state.update { it.copy(query = q) }
    fun setTypeFilter(t: DeviceType?) = state.update { it.copy(typeFilter = t) }
    fun setSort(s: HostSort) { store.hostSort = s.name; state.update { it.copy(sort = s) } }
    fun consumeToast() = state.update { it.copy(toast = null) }
    private fun toast(msg: String) = state.update { it.copy(toast = msg) }
    fun acceptTerms() { store.acceptedTerms = true; state.update { it.copy(acceptedTerms = true) } }

    // ---------------- appearance ----------------
    fun setTheme(id: String) {
        val p = Palettes.app(id)
        store.themeId = p.id
        AppTheme.palette = p
        state.update { it.copy(themeId = p.id) }
    }

    fun setFontMode(mode: String) {
        store.fontMode = mode
        AppTheme.fontMode = mode
        state.update { it.copy(fontMode = mode) }
    }

    // ---------------- web panel ----------------
    fun startWeb() {
        if (!state.value.webPasswordSet) { toast("Set a web panel password first"); return }
        WebPanel.start(ctx)
    }

    fun stopWeb() = WebPanel.stop(ctx)

    /**
     * Saves a new web panel password: only a salted hash is kept, encrypted with the Keystore.
     * Returns why the password was refused, or null. Every logged-in browser has to log in again.
     */
    fun setWebPassword(password: String, confirm: String, startAfter: Boolean = false): String? {
        PasswordHash.problem(password)?.let { return it }
        if (password != confirm) return "The two passwords don't match"
        viewModelScope.launch(Dispatchers.Default) {
            val h = PasswordHash.create(password)
            withContext(Dispatchers.IO) { store.webPassword = h }
            WebPanel.passwordChanged(h)
            state.update { it.copy(webPasswordSet = true) }
            when {
                startAfter -> WebPanel.start(ctx)
                state.value.web.running -> toast("Password changed. Browsers have to log in again.")
                else -> toast("Password saved")
            }
        }
        return null
    }

    fun unblockWeb() { WebPanel.unblock(); toast("Logins allowed again") }

    fun logoutWebBrowsers() { WebPanel.logoutAll(); toast("Every browser is logged out") }

    fun setWebAutoStop(minutes: Int) { store.webAutoStopMin = minutes; state.update { it.copy(webAutoStop = minutes) } }

    fun markBatteryAsked() { store.webBatteryAsked = true; state.update { it.copy(webBatteryAsked = true) } }

    fun refreshNetwork() {
        viewModelScope.launch(Dispatchers.IO) {
            val n = NetInfo.snapshot(ctx)
            state.update { if (it.viewingHistory != null || it.scanning) it else it.copy(network = n, known = store.known(n.networkKey)) }
        }
    }

    // ---------------- templates ----------------
    /** Template used to rate the scan on screen. */
    private fun templateFor(policy: String?): ScanTemplate = Templates.resolve(Templates.byId(policy ?: Templates.DISCOVERY.id), store.advanced)

    private fun currentTemplate() = templateFor(state.value.policy ?: store.templateId)

    /** A deep scan of one device on a discovery-only scan still gets the full checks. */
    private fun deviceTemplate() = currentTemplate().let { if (it.id == Templates.DISCOVERY.id) Templates.BASIC else it }

    fun setTemplate(id: String) { store.templateId = id; state.update { it.copy(templateId = id) } }

    fun setAdvanced(a: AdvancedConfig) { store.advanced = a; state.update { it.copy(advanced = a) } }

    fun setDepth(d: DiscoveryDepth) = setAdvanced(state.value.advanced.copy(depth = d))

    // ---------------- discovery (runs in ScanHub, shared with the web panel) ----------------
    fun startScan() {
        if (ScanHub.running) return
        viewModelScope.launch { ScanHub.start(ctx, state.value.templateId, "app")?.let { toast(it) } }
    }

    fun stopScan() = ScanHub.stop()

    /** Mirrors ScanHub into the screen. A new scan takes over the screen; a saved scan being viewed is left alone. */
    private fun followScans() {
        viewModelScope.launch {
            var current = 0L
            ScanHub.state.collect { live ->
                if (live.id == 0L) return@collect
                val fresh = live.id != current
                current = live.id
                state.update { s ->
                    val takeOver = fresh && (live.running || (s.viewingHistory == null && s.lastScanAt == null))
                    val follow = takeOver || (s.viewingHistory == null && s.lastScanAt == live.id)
                    val base = s.copy(scanning = live.running, progress = live.progress,
                        phase = if (follow || live.running) live.phase else s.phase)
                    if (!follow) base
                    else base.copy(
                        network = live.network ?: s.network, hosts = live.hosts, policy = live.templateId,
                        lastScanAt = live.id, finishedAt = live.finishedAt, diff = live.diff, scanSource = live.source,
                        viewingHistory = null,
                        known = if (takeOver) live.network?.let { store.known(it.networkKey) } ?: s.known else s.known,
                        detail = if (takeOver) null else s.detail,
                        selectedIp = if (takeOver && live.running) null else s.selectedIp,
                    )
                }
                if (live.saved) loadHistory()
            }
        }
    }

    // ---------------- port scan ----------------
    fun scanPorts(ip: String, profile: PortProfile, custom: String = "") {
        val host = state.value.hosts[ip] ?: return
        val ports = Ports.forProfile(profile, custom)
        if (ports.isEmpty()) { toast("No valid ports"); return }
        portJob?.cancel()
        portJob = viewModelScope.launch {
            state.update { it.copy(portScan = PortScanState(ip, 0, ports.size, true)) }
            try {
                val label = if (profile == PortProfile.CUSTOM) "Custom · ${ports.size} ports" else profile.label
                val t = deviceTemplate()
                if (state.value.policy == null || state.value.policy == Templates.DISCOVERY.id) state.update { it.copy(policy = t.id) }
                val updated = engine.scanPorts(
                    host, ports, label, store.portTimeoutMs, t, if (t.credentialed) creds else null,
                    onProgress = { d, total -> state.update { s -> s.copy(portScan = PortScanState(ip, d, total, true)) } },
                    onOpen = { p ->
                        state.update { s ->
                            val h = s.hosts[ip] ?: return@update s
                            s.copy(hosts = s.hosts + (ip to h.copy(openPorts = (h.openPorts.filter { it.port != p.port } + p).sortedBy { it.port })))
                        }
                    },
                )
                state.update { s -> s.copy(hosts = s.hosts + (ip to updated)) }
                persistCurrent()
            } finally {
                state.update { s -> s.copy(portScan = s.portScan?.copy(running = false)) }
            }
        }
    }

    fun stopPortScan() { portJob?.cancel() }

    // ---------------- credentialed audit ----------------
    fun credentialedAudit(ip: String) {
        val host = state.value.hosts[ip] ?: return
        if (state.value.credAudit != null) return
        if (state.value.credentials.none { CredentialStore.scopeMatches(it.scope, ip) }) {
            toast("No saved credential covers $ip. Add one in Settings > Credentials."); return
        }
        if (host.openPorts.none { it.banner?.startsWith("SSH-") == true }) {
            toast("No SSH service found on $ip. Run a port scan first."); return
        }
        viewModelScope.launch {
            state.update { it.copy(credAudit = ip) }
            try {
                val updated = engine.credentialedAudit(host, deviceTemplate(), creds)
                val msg = updated.facts["cred.error"]
                    ?: "Audit done: ${updated.facts["cred.os.pretty"] ?: "logged in"} · ${updated.facts["cred.updates.security"] ?: "?"} security updates pending"
                state.update { s -> s.copy(hosts = s.hosts + (ip to updated), toast = msg) }
                persistCurrent()
                refreshCreds()
            } finally {
                state.update { it.copy(credAudit = null) }
            }
        }
    }

    private suspend fun persistCurrent() {
        val s = state.value
        val net = s.network ?: return
        val id = s.viewingHistory?.id ?: s.lastScanAt ?: return
        withContext(Dispatchers.IO) {
            val old = store.get(id)
            store.save(ScanRecord(id, id, old?.durationMs ?: 0, old?.network ?: net, s.hostList,
                policy = s.policy ?: old?.policy, rulesVersion = Vuln.revision, evaluatedAt = System.currentTimeMillis()))
        }
        loadHistory()
    }

    /** Live results: rate the scan on screen again with the current rules, without rescanning. */
    private suspend fun reevaluateCurrent() {
        val s = state.value
        if (s.hosts.isEmpty()) return
        val t = currentTemplate()
        val hosts = withContext(Dispatchers.Default) { s.hosts.mapValues { (_, h) -> h.copy(findings = Vuln.evaluate(h, t)) } }
        state.update { it.copy(hosts = hosts) }
        persistCurrent()
    }

    // ---------------- known devices / labels ----------------
    fun toggleKnown(h: Host) {
        val net = state.value.network ?: return
        val k = state.value.known.let { if (h.key in it) it - h.key else it + h.key }
        store.setKnown(net.networkKey, k)
        state.update { it.copy(known = k) }
    }

    fun markAllKnown() {
        val net = state.value.network ?: return
        val k = state.value.known + state.value.hosts.values.map { it.key }
        store.setKnown(net.networkKey, k)
        state.update { it.copy(known = k, toast = "${k.size} devices marked as known") }
    }

    fun setLabel(h: Host, label: String) {
        store.setLabel(h.key, label)
        state.update { it.copy(labels = store.labels()) }
    }

    // ---------------- history ----------------
    fun loadHistory() {
        viewModelScope.launch(Dispatchers.IO) { state.update { it.copy(history = store.list()) } }
    }

    private fun current(r: ScanRecord): ScanRecord =
        if (r.rulesVersion == Vuln.revision) r else Vuln.reevaluate(r, templateFor(r.policy)).also { store.save(it) }

    fun openHistory(r0: ScanRecord) {
        viewModelScope.launch {
            val (r, added) = withContext(Dispatchers.IO) {
                Vuln.ensureLoaded(ctx)
                if (r0.rulesVersion == Vuln.revision) r0 to null
                else current(r0).let { it to Vuln.diff(r0, it).added.size }
            }
            val prev = withContext(Dispatchers.IO) { store.previous(r.network.networkKey, r.id, r.policy ?: Templates.DISCOVERY.id) }
            state.update {
                it.copy(
                    viewingHistory = r, hosts = r.hosts.associateBy { h -> h.ip }, network = r.network, policy = r.policy,
                    lastScanAt = r.id, finishedAt = r.finishedAt, scanSource = null,
                    diff = prev?.let { p -> Store.diff(r.hosts, p.hosts) }, selectedIp = null, detail = null,
                    known = store.known(r.network.networkKey), tab = Tab.SCAN, phase = "Viewing saved scan",
                    toast = added?.let { n -> "Live results: rated again with current rules" + if (n > 0) " · $n new finding${if (n > 1) "s" else ""}" else "" },
                )
            }
            if (added != null) loadHistory()
        }
    }

    fun openScanById(id: Long) {
        viewModelScope.launch {
            val r = withContext(Dispatchers.IO) { store.get(id) } ?: return@launch
            openHistory(r)
            state.update { it.copy(tab = Tab.VULNS) }
        }
    }

    fun deleteHistory(r: ScanRecord) {
        viewModelScope.launch(Dispatchers.IO) { store.delete(r.id); loadHistory() }
    }

    /** What changed between a saved scan and the previous scan of the same network and policy. */
    fun compare(r0: ScanRecord) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                Vuln.ensureLoaded(ctx)
                val r = current(r0)
                val p = store.previous(r.network.networkKey, r.id, r.policy ?: Templates.DISCOVERY.id)?.let { current(it) }
                val fd = p?.let { Vuln.diff(it, r) }
                CompareResult(r, p, p?.let { Store.diff(r.hosts, it.hosts) }, fd?.added.orEmpty(), fd?.removed.orEmpty())
            }
            state.update { it.copy(compare = res) }
        }
    }

    fun closeCompare() = state.update { it.copy(compare = null) }

    // ---------------- reports ----------------
    fun setReport(o: ReportOptions) { store.reportOptions = o; state.update { it.copy(report = o) } }

    /** The scan on screen as a record: a saved scan being viewed, or the latest results. */
    private fun screenRecord(s: UiState): ScanRecord? =
        s.viewingHistory?.copy(hosts = s.hostList, policy = s.policy) ?: s.network?.let {
            val id = s.lastScanAt ?: System.currentTimeMillis()
            val saved = s.history.firstOrNull { h -> h.id == id }
            ScanRecord(id, id, saved?.durationMs ?: s.finishedAt?.let { f -> f - id } ?: 0, saved?.network ?: it, s.hostList,
                policy = s.policy, rulesVersion = Vuln.revision)
        }

    private fun exportWith(record: ScanRecord?, share: (ScanRecord) -> Unit) {
        val r = record ?: screenRecord(state.value)
        if (r == null || r.hosts.isEmpty()) { toast("Nothing to export yet"); return }
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    share(if (r.rulesVersion == Vuln.revision) r else Vuln.reevaluate(r, templateFor(r.policy)))
                }
            }.onFailure { e -> toast("Export failed: ${e.message}") }
        }
    }

    /** The full report: PDF, HTML, findings CSV or JSON. */
    fun export(fmt: ExportFormat, record: ScanRecord? = null) {
        val labels = state.value.labels
        exportWith(record) { Report.share(ctx, it, fmt, labels, store.reportOptions) }
    }

    /** The device list: IP, hostname, MAC, vendor, type, OS, open ports and risk of every device. */
    fun exportDevices(fmt: ListFormat, record: ScanRecord? = null) {
        val labels = state.value.labels
        exportWith(record) { Report.shareDevices(ctx, it, fmt, labels, store.known(it.network.networkKey)) }
    }

    // ---------------- vulnerabilities view ----------------
    fun setVulnFilter(f: FindingFilter) = state.update { it.copy(vulnFilter = f) }
    fun setVulnView(v: VulnView) = state.update { it.copy(vulnView = v) }
    fun openDetail(ref: DetailRef?) = state.update { it.copy(detail = ref) }

    // ---------------- user rules (recast / accept / snooze) ----------------
    fun addRule(pluginId: String, title: String, action: RuleAction, hostKey: String?, severity: Severity? = null, days: Int? = null, note: String? = null) {
        val until = days?.let { System.currentTimeMillis() + it * 86_400_000L }
        val rule = UserRule(System.currentTimeMillis(), pluginId, title, action, hostKey, severity, until, note?.takeIf { it.isNotBlank() })
        // One rule per plugin, scope and kind: a new one replaces the old.
        val kind = { r: UserRule -> if (r.action == RuleAction.RECAST) "R" else "S" }
        val list = Vuln.rules.filterNot { it.pluginId == pluginId && it.host == hostKey && kind(it) == kind(rule) } + rule
        saveRules(list, "${action.label} · ${if (hostKey == null) "all hosts" else "this host"}")
    }

    fun deleteRule(id: Long) = saveRules(Vuln.rules.filterNot { it.id == id }, "Rule removed")

    private fun saveRules(list: List<UserRule>, msg: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { Vuln.saveRules(ctx, list) }
            state.update { it.copy(rules = Vuln.rules, toast = msg) }
            reevaluateCurrent()
        }
    }

    // ---------------- vulnerability data ----------------
    private fun rulesInfo(): RulesInfo {
        val db = Vuln.db
        return RulesInfo(db.revision, db.cveCount, db.kevCount, db.kevVersion, db.epssDate, store.lastRulesUpdate, store.lastRulesStatus, store.hasNvdApiKey)
    }

    fun updateRules(mode: VulnUpdater.Mode) {
        if (rulesJob?.isActive == true) return
        rulesJob = viewModelScope.launch {
            state.update { it.copy(rulesUpdating = true, rulesProgress = "Starting", rulesFraction = 0f) }
            try {
                val r = VulnUpdater.update(ctx, mode, store.nvdApiKey) { p ->
                    state.update { it.copy(rulesProgress = p.step, rulesFraction = p.fraction) }
                }
                store.lastRulesStatus = r.message
                if (r.ok) {
                    store.lastRulesUpdate = System.currentTimeMillis()
                    reevaluateCurrent()
                    val n = withContext(Dispatchers.IO) { LiveResults.refresh(ctx, store, notify = false) }
                    toast(r.message + if (n > 0) " $n new critical/high findings in saved scans." else "")
                } else toast(r.message)
            } finally {
                state.update { it.copy(rulesUpdating = false, rulesProgress = null, rulesInfo = rulesInfo()) }
                loadHistory()
            }
        }
    }

    fun stopRulesUpdate() { rulesJob?.cancel() }

    fun setAutoUpdate(on: Boolean) {
        store.autoUpdateRules = on
        RulesWorker.schedule(ctx, on)
        state.update { it.copy(autoUpdate = on) }
    }

    fun setNvdKey(key: String?) {
        viewModelScope.launch(Dispatchers.IO) {
            store.nvdApiKey = key
            state.update { it.copy(rulesInfo = rulesInfo(), toast = if (key.isNullOrBlank()) "NVD API key removed" else "NVD API key saved (encrypted)") }
        }
    }

    // ---------------- schedule ----------------
    fun setSchedule(c: ScheduleConfig) {
        viewModelScope.launch {
            var cfg = c
            if (cfg.enabled && cfg.networkKey == null) {
                val n = withContext(Dispatchers.IO) { NetInfo.snapshot(ctx) }
                if (!identifiable(n)) return@launch
                cfg = cfg.copy(networkKey = n.networkKey, networkLabel = n.ssid ?: n.cidr)
            }
            store.schedule = cfg
            ScanWorker.schedule(ctx, cfg)
            state.update { it.copy(schedule = cfg) }
        }
    }

    /** Ties the schedule to the network the phone is on now. */
    fun bindScheduleHere() {
        viewModelScope.launch {
            val n = withContext(Dispatchers.IO) { NetInfo.snapshot(ctx) }
            if (!identifiable(n)) return@launch
            setSchedule(state.value.schedule.copy(networkKey = n.networkKey, networkLabel = n.ssid ?: n.cidr))
        }
    }

    /**
     * A schedule is tied to one network by its Wi-Fi BSSID/SSID (or to this phone's own hotspot),
     * never to a bare subnet: many unrelated networks share 192.168.1.0/24.
     */
    private fun identifiable(n: NetworkSnapshot): Boolean {
        val ok = when {
            n.localIp == null -> { toast("Connect to the network you want to schedule first"); false }
            n.mode == null && n.ssid == null && n.bssid == null -> {
                toast(if (n.isWifi) "Allow location for SherSec so the schedule can be tied to this Wi-Fi network" else "Scheduled scans need Wi-Fi or this phone's hotspot")
                false
            }
            else -> true
        }
        return ok
    }

    fun setNotifyFinish(on: Boolean) { store.notifyOnFinish = on; state.update { it.copy(notifyFinish = on) } }

    // ---------------- credentials ----------------
    private fun refreshCreds() = state.update { it.copy(credentials = creds.list(), pins = creds.pinnedHosts()) }

    fun addCredential(label: String, username: String, password: String, key: String, passphrase: String, scope: String) {
        if (username.isBlank() || (password.isEmpty() && key.isBlank())) { toast("Enter a username and a password or private key"); return }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { creds.add(label, username.trim(), password, key, passphrase, scope.trim()) }
                .onSuccess { toast("Credential saved (encrypted with the Android Keystore)") }
                .onFailure { toast("Could not save: ${it.message}") }
            refreshCreds()
        }
    }

    fun deleteCredential(id: Long) {
        viewModelScope.launch(Dispatchers.IO) { creds.delete(id); refreshCreds() }
    }

    fun unpin(host: String) {
        viewModelScope.launch(Dispatchers.IO) { creds.unpin(host); refreshCreds(); toast("Pinned key for $host cleared") }
    }

    // ---------------- tools ----------------
    fun setToolKind(k: ToolKind) = state.update { it.copy(toolKind = k) }
    fun setToolInput(s: String) = state.update { it.copy(toolInput = s) }

    /** Fills the tool input from a scanned device, using the port the tool needs. */
    fun pickToolHost(h: Host, port: Int? = null) {
        val k = state.value.toolKind
        val arg = when (k.target) {
            ToolTarget.HOST_PORT -> {
                val p = port ?: when (k) {
                    ToolKind.TLS -> h.openPorts.firstOrNull { it.port in setOf(443, 8443, 9443, 993, 995, 465, 636, 3389) || it.banner?.startsWith("TLS:") == true }?.port ?: 443
                    ToolKind.HTTP -> h.openPorts.firstOrNull { it.port in setOf(80, 8080, 8000, 8008, 8888, 443, 8443) || it.service.startsWith("http") }?.port ?: 80
                    else -> h.openPorts.firstOrNull()?.port
                }
                when {
                    p == null -> h.ip
                    k == ToolKind.HTTP && p in setOf(443, 8443, 9443) -> "https://${h.ip}${if (p == 443) "" else ":$p"}/"
                    else -> "${h.ip}:$p"
                }
            }
            ToolTarget.MAC -> h.mac ?: h.ip
            else -> h.ip
        }
        state.update { it.copy(toolInput = arg) }
    }

    fun runTool(kind: ToolKind = state.value.toolKind, input: String = state.value.toolInput) {
        toolJob?.cancel()
        val arg = input.trim()
        if (arg.isEmpty()) { toast("Enter a ${kind.hint}"); return }
        state.update { s ->
            s.copy(toolKind = kind, toolInput = arg,
                toolRecent = (listOf(ToolRun(kind, arg, System.currentTimeMillis())) + s.toolRecent.filterNot { it.kind == kind && it.arg == arg }).take(8))
        }
        toolJob = viewModelScope.launch {
            state.update { it.copy(toolLines = listOf("> ${kind.label.lowercase()} $arg"), toolRunning = true) }
            try {
                val flow: Flow<String>? = when (kind) {
                    ToolKind.PING -> Tools.ping(arg)
                    ToolKind.TRACE -> Tools.traceroute(arg)
                    ToolKind.DNS -> Tools.dnsLookup(arg, state.value.network?.dns?.firstOrNull())
                    ToolKind.WHOIS -> Tools.whois(arg)
                    ToolKind.BANNER -> NetTools.banner(arg)
                    ToolKind.HTTP -> NetTools.http(arg)
                    ToolKind.TLS -> NetTools.tls(arg)
                    ToolKind.NAMES -> NetTools.names(arg)
                    ToolKind.MAC -> { NetTools.mac(arg).forEach(::append); null }
                    ToolKind.SUBNET -> { NetTools.subnet(arg).forEach(::append); null }
                    ToolKind.CHECK -> {
                        val h = state.value.hosts[arg]
                        if (h == null) { append("$arg is not in the scan on screen. Scan the network, then pick the device."); null }
                        else NetTools.checks(h, deviceTemplate())
                    }
                    ToolKind.WOL -> {
                        val n = state.value.network
                        val bc = n?.localIp?.let { Tools.broadcastOf(it, n.prefix) } ?: "255.255.255.255"
                        val r = withContext(Dispatchers.IO) { Tools.wakeOnLan(arg, bc) }
                        append(r); null
                    }
                    ToolKind.PORTS -> {
                        val ip = arg.substringBefore(' ')
                        val spec = arg.substringAfter(' ', "")
                        val ports = if (spec.isBlank()) TopPorts.top(1000) else Ports.parse(spec)
                        if (!Subnet.isValidIp(ip) || ports.isEmpty()) { append("usage: <ip> [ports]  e.g. 192.168.1.10 22,80,8000-8100"); return@launch }
                        append("Scanning ${ports.size} TCP ports on $ip${if (spec.isBlank()) " (nmap top 1000)" else ""}")
                        val t0 = System.currentTimeMillis()
                        val seen = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()
                        val r = PortScanner.scan(ip, ports, timeoutMs = store.portTimeoutMs,
                            onOpen = { p -> if (seen.add(p.port)) append("found ${p.port}/tcp open") })
                        append("")
                        append("PORT       STATE  SERVICE")
                        r.open.forEach { p ->
                            append("${"${p.port}/tcp".padEnd(10)} open   ${p.service}")
                            p.banner?.let { append("           ${it.take(90)}") }
                        }
                        fun list(l: List<Int>) = l.take(30).joinToString(", ") { "$it/${Ports.name(it)}" } + if (l.size > 30) " …" else ""
                        if (r.closed.isNotEmpty() && r.closed.size <= 30) append("closed: ${list(r.closed)}")
                        if (r.filtered.isNotEmpty() && r.filtered.size <= 30) append("filtered: ${list(r.filtered)}")
                        append("Not shown: ${r.closed.size} closed (reset) · ${r.filtered.size} filtered (no reply)")
                        append("Done in ${(System.currentTimeMillis() - t0) / 1000.0}s · ${r.open.size} open")
                        null
                    }
                }
                flow?.collect { append(it) }
            } catch (e: Exception) {
                if (e !is kotlinx.coroutines.CancellationException) append("error: ${e.message}")
            } finally {
                state.update { it.copy(toolRunning = false) }
            }
        }
    }

    private fun append(line: String) = state.update { it.copy(toolLines = (it.toolLines + line).takeLast(600)) }

    fun stopTool() { toolJob?.cancel(); append("^C") }

    fun clearTool() { toolJob?.cancel(); state.update { it.copy(toolLines = emptyList(), toolRunning = false) } }

    // ---------------- settings ----------------
    fun setMonitor(on: Boolean) {
        store.monitorEnabled = on
        MonitorWorker.schedule(ctx, on)
        state.update { it.copy(monitor = on) }
    }

    fun setPortTimeout(ms: Int) { store.portTimeoutMs = ms; state.update { it.copy(portTimeout = ms) } }
}
