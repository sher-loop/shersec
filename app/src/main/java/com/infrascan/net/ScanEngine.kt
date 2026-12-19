package com.infrascan.net

import android.content.Context
import android.os.Build
import com.infrascan.data.CredentialStore
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

object Discovery {
    /**
     * TCP ports used to find live hosts. Any answer, open or reset, means "up". Linux, Android
     * and macOS reset closed ports; firewalled Windows boxes usually leave one of the SMB/RPC/WSD
     * ports open; iPhones keep 62078 open.
     */
    val SWEEP_PORTS = listOf(80, 443, 22, 445, 139, 135, 3389, 5357, 62078, 8080, 7000, 8008, 554, 53, 9100, 49152)

    fun icmp(ip: String, timeoutMs: Int): Int? {
        val t0 = System.nanoTime()
        val ok = runCatching { InetAddress.getByName(ip).isReachable(timeoutMs) }.getOrDefault(false)
        return if (ok) ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1) else null
    }

    /** Kernel neighbour table. Readable on older Android; newer releases block it for apps. */
    fun arpTable(): Map<String, String> {
        val m = HashMap<String, String>()
        runCatching {
            File("/proc/net/arp").readLines().drop(1).forEach { line ->
                val p = line.trim().split(Regex("\\s+"))
                if (p.size >= 4 && p[2] != "0x0") Oui.normalize(p[3])?.let { m[p[0]] = it }
            }
        }
        if (m.isEmpty()) runCatching {
            val proc = ProcessBuilder("ip", "neigh", "show").redirectErrorStream(true).start()
            proc.inputStream.bufferedReader().readLines().forEach { line ->
                val r = Regex("^(\\d+\\.\\d+\\.\\d+\\.\\d+) .*lladdr ([0-9a-fA-F:]{17})").find(line)
                if (r != null && !line.contains("FAILED")) Oui.normalize(r.groupValues[2])?.let { m[r.groupValues[1]] = it }
            }
            proc.destroy()
        }
        return m
    }

    /** Timeout that adapts to the host: a slow device (extender, VPN) gets more time. */
    fun timeoutFor(latencyMs: Int?, baseMs: Int): Int =
        maxOf(baseMs, minOf(2500, (latencyMs ?: 0) * 4 + 150))
}

class ScanEngine(private val ctx: Context) {

    data class Progress(val fraction: Float, val phase: String)

    /** For lookups we stop waiting on (reverse DNS can hang for seconds inside the system resolver). */
    private val background = CoroutineScope(NET + SupervisorJob())

    /**
     * Finds every host, names it, scans the template's ports, then runs the template's safe checks
     * and rules. The template must already be resolved (Templates.resolve) so its ports are set.
     */
    suspend fun discover(
        net: NetworkSnapshot,
        template: ScanTemplate = Templates.BASIC,
        creds: CredentialStore? = null,
        onHost: (Host) -> Unit,
        onProgress: (Progress) -> Unit,
    ): List<Host> = withContext(NET) {
        Oui.load(ctx)
        Vuln.ensureLoaded(ctx)
        val localIp = net.localIp ?: return@withContext emptyList()
        val targets = Subnet.hosts(localIp, net.prefix)
        val inSubnet = targets.toHashSet()
        val others = targets.filter { it != localIp }
        val hosts = ConcurrentHashMap<String, Host>()

        fun base(ip: String) = Host(ip = ip, isGateway = ip == net.gateway, isSelf = ip == localIp)
        fun update(ip: String, f: (Host) -> Host) {
            val h = hosts.compute(ip) { _, old -> f(old ?: base(ip)) }!!
            onHost(h)
        }
        fun alive(ip: String, rtt: Int?) {
            if (ip !in inSubnet) return
            update(ip) { h -> if (rtt != null && (h.latencyMs == null || rtt < h.latencyMs)) h.copy(latencyMs = rtt) else h }
        }

        coroutineScope {
            // Multicast / broadcast listeners run alongside the sweep.
            val mdns = async { NameResolvers.mdnsBrowse(3000) }
            val ssdp = async { NameResolvers.ssdp(3000) }
            val nbns = async { NameResolvers.netbiosSweep(others, 2000) { ip, _ -> alive(ip, null) } }

            // ---- Phase 1: sweep (ICMP + TCP on a few ports, all non-blocking) ----
            onProgress(Progress(0f, "Sweeping ${targets.size} addresses"))
            update(localIp) { it.copy(latencyMs = 0) }
            val icmp = launch {
                val sem = Semaphore(128)
                others.map { ip -> launch { sem.withPermit { Discovery.icmp(ip, 600)?.let { alive(ip, it) } } } }.joinAll()
            }
            PortScanner.probeMany(others, Discovery.SWEEP_PORTS, timeoutMs = 600, maxInFlight = 768,
                onProgress = { d, t -> onProgress(Progress(0.35f * d / t, "Sweeping · ${hosts.size} live")) },
            ) { ip, _, state, rtt -> if (state != PortState.FILTERED) alive(ip, rtt) }
            icmp.join()

            // ---- Phase 2: merge neighbour table and broadcast / multicast replies ----
            onProgress(Progress(0.35f, "Collecting NetBIOS / mDNS / UPnP replies"))
            val arp = Discovery.arpTable()
            val nb = nbns.await()
            val md = mdns.await()
            val up = ssdp.await()
            (arp.keys + nb.keys + md.keys + up.keys).forEach { alive(it, null) }

            // ---- Phase 3: names and ports for every host, in parallel ----
            val live = hosts.keys.toList()
            val portList = template.ports ?: DiscoveryDepth.TOP100.ports()
            val checks = template.serviceChecks || template.credentialed
            val portTargets = live.filter { it != localIp }.map { ip -> ip to Discovery.timeoutFor(hosts[ip]?.latencyMs, 400) }
            val namesDone = AtomicInteger(0)
            var portFrac = if (portList.isEmpty()) 1f else 0f
            fun report() {
                val f = 0.4f + (if (checks) 0.45f else 0.6f) * (0.75f * portFrac + 0.25f * namesDone.get() / live.size.coerceAtLeast(1))
                onProgress(Progress(f, "Identifying · names ${namesDone.get()}/${live.size} · ports ${(portFrac * 100).toInt()}%"))
            }

            val nameSem = Semaphore(48)
            val nameJobs = live.map { ip ->
                async {
                    nameSem.withPermit {
                        val apply = resolveNames(ip, net, arp, nb[ip], md[ip], up[ip])
                        update(ip, apply)
                        namesDone.incrementAndGet(); report()
                    }
                }
            }
            val portJob = if (portList.isEmpty() || portTargets.isEmpty()) null else async {
                PortScanner.scanHosts(
                    portTargets, portList, maxInFlight = 512,
                    onProgress = { d, t -> portFrac = d.toFloat() / t; report() },
                    onOpen = { ip, op -> update(ip) { h -> h.copy(openPorts = (h.openPorts.filter { it.port != op.port } + op).sortedBy { it.port }) } },
                )
            }
            nameJobs.awaitAll()
            val results = portJob?.await().orEmpty()

            val label = "${template.name} · ${portList.size} ports"
            live.forEach { ip ->
                update(ip) { h0 ->
                    var h = h0
                    results[ip]?.let { r -> h = h.copy(openPorts = r.open, portStats = PortStats.of(label, r)) }
                    if (h.isSelf) h = h.copy(os = "Android ${Build.VERSION.RELEASE}", osSource = "this phone")
                    h.copy(type = Classifier.guess(h))
                }
            }

            // ---- Phase 4: safe service checks, OS, rules ----
            val checkSem = Semaphore(12)
            val checked = AtomicInteger(0)
            val targetsForChecks = live.filter { it != localIp }
            targetsForChecks.map { ip ->
                async {
                    checkSem.withPermit {
                        val facts = if (checks) hosts[ip]?.let { ServiceChecks.collect(it, template, creds) } else null
                        update(ip) { h -> ServiceChecks.finish(h, facts, template) }
                        val n = checked.incrementAndGet()
                        onProgress(Progress(0.85f + 0.15f * n / targetsForChecks.size.coerceAtLeast(1),
                            if (checks) "Checking services · $n/${targetsForChecks.size} hosts" else "Rating · $n/${targetsForChecks.size}"))
                    }
                }
            }.awaitAll()
        }
        onProgress(Progress(1f, "Done · ${hosts.size} devices"))
        hosts.values.sortedBy { it.ipSortKey }
    }

    /** Resolves names for one host; returns the change to apply to whatever the host record is by then. */
    private suspend fun resolveNames(
        ip: String,
        net: NetworkSnapshot,
        arp: Map<String, String>,
        nb: NameHint?,
        mdns: NameHint?,
        ssdp: NameHint?,
    ): (Host) -> Host = coroutineScope {
        val isSelf = ip == net.localIp
        val rdJob = if (isSelf) null else background.async { NameResolvers.reverseDns(ip) }
        val mdJob = async { if (isSelf || mdns?.name != null) null else NameResolvers.mdnsReverse(ip) }
        val snJob = async { if (isSelf) null else NameResolvers.snmp(ip) }
        val rd = rdJob?.let { withTimeoutOrNull(2000) { it.await() } }?.takeUnless { it.equals(ip, true) }
        val mdName = mdJob.await()
        val sn = snJob.await()

        var mac = arp[ip] ?: nb?.mac
        var vendor: String? = null
        if (isSelf) {
            mac = NetInfo.ownMac()
            vendor = Build.MANUFACTURER.replaceFirstChar { it.uppercase() }
        }
        val extra = linkedMapOf<String, String>()
        listOfNotNull(mdns, ssdp, nb, sn).forEach { extra.putAll(it.info) }
        if (ip == net.gateway && !isSelf && mac == null && net.bssid != null) {
            extra["Wi-Fi BSSID"] = net.bssid
            vendor = Oui.vendor(net.bssid)?.let { "$it (from BSSID)" }
        }
        if (isSelf && net.mode != null) extra["Role"] = "${net.mode} for this network"
        vendor = vendor ?: Oui.vendor(mac) ?: extra["Manufacturer"]

        val (name, src) = when {
            isSelf -> Build.MODEL to "This phone"
            mdns?.name != null -> mdns.name to mdns.source
            mdName != null -> mdName to "mDNS"
            nb?.name != null -> nb.name to "NetBIOS"
            ssdp?.name != null -> ssdp.name to "UPnP"
            rd != null -> rd to "DNS"
            sn?.name != null -> sn.name to "SNMP"
            else -> null to null
        }
        val result: (Host) -> Host = { h ->
            h.copy(mac = mac ?: h.mac, vendor = vendor ?: h.vendor, hostname = name ?: h.hostname,
                nameSource = src ?: h.nameSource, extra = h.extra + extra)
        }
        result
    }

    /** Deep port scan of one host, then its safe checks and rules; merges into the existing record. */
    suspend fun scanPorts(
        host: Host,
        ports: List<Int>,
        label: String,
        timeoutMs: Int,
        template: ScanTemplate = Templates.BASIC,
        creds: CredentialStore? = null,
        onProgress: (Int, Int) -> Unit,
        onOpen: (OpenPort) -> Unit,
    ): Host {
        Vuln.ensureLoaded(ctx)
        val r = PortScanner.scan(
            host.ip, ports, timeoutMs = Discovery.timeoutFor(host.latencyMs, timeoutMs),
            onProgress = onProgress, onOpen = onOpen,
        )
        val scanned = ports.toHashSet()
        var out = host.copy(
            openPorts = (host.openPorts.filter { it.port !in scanned } + r.open).sortedBy { it.port },
            portsScanned = true,
            portStats = PortStats.of(label, r),
        )
        if (out.isSelf) return out.copy(type = Classifier.guess(out))
        val t = template.copy(serviceChecks = true)
        val facts = withContext(NET) { ServiceChecks.collect(out, t, creds) }
        return ServiceChecks.finish(out, facts, t)
    }

    /** Re-runs only the SSH credentialed audit for one host. */
    suspend fun credentialedAudit(host: Host, template: ScanTemplate, creds: CredentialStore): Host {
        Vuln.ensureLoaded(ctx)
        val facts = withContext(NET) { ServiceChecks.credentialed(host, creds) }
        if (facts.isEmpty()) return host
        val merged = host.facts.filterKeys { !it.startsWith("cred.") && !it.startsWith("pkg.") } + facts
        return ServiceChecks.finish(host.copy(facts = merged), null, template)
    }
}
