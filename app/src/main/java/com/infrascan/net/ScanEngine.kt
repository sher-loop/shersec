package com.infrascan.net

import android.content.Context
import android.os.Build
import com.infrascan.data.CredentialStore
import com.infrascan.data.DeviceMemory
import com.infrascan.vuln.Family
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
     * ports open; iPhones keep 62078 open. A wider set also finds printers, NAS, switches and media
     * boxes that open none of the common six.
     */
    val SWEEP_PORTS = listOf(
        80, 443, 22, 445, 139, 135, 3389, 5357, 8080, 23, 3306, 5900, 9100, 631, 515,
        548, 88, 2179, 62078, 7547, 5000, 1025, 32400, 7000, 8008, 554, 53, 49152,
    )

    /**
     * Ports a transparent proxy or security gateway (FTP / SMTP / web scanning, e.g. Sophos, Fortinet) may answer for
     * every address. Kept out of the silent-host retry so the retry can never invent ghost hosts behind such a gateway.
     */
    internal val PROXY_PRONE = setOf(21, 25, 80, 443, 554, 8008, 8080, 8443)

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
        /** Loads what earlier scans know, for devices that stay silent now. */
        memory: (() -> DeviceMemory)? = null,
        /** Addresses to scan instead of the phone's subnet; they may lie behind a router. */
        range: List<String>? = null,
        onHost: (Host) -> Unit,
        onProgress: (Progress) -> Unit,
    ): List<Host> = withContext(NET) {
        Oui.load(ctx)
        Vuln.ensureLoaded(ctx)
        val localIp = net.localIp ?: return@withContext emptyList()
        val targets = range ?: Subnet.hosts(localIp, net.prefix)
        val inSubnet = targets.toHashSet()
        val others = targets.filter { it != localIp }
        val hosts = ConcurrentHashMap<String, Host>()
        val foundBy = ConcurrentHashMap<String, String>() // how each address was first seen: ping, tcp:<port>, mDNS, NetBIOS...

        fun base(ip: String) = Host(ip = ip, isGateway = ip == net.gateway, isSelf = ip == localIp)
        fun update(ip: String, f: (Host) -> Host) {
            val h = hosts.compute(ip) { _, old -> f(old ?: base(ip)) }!!
            onHost(h)
        }
        fun alive(ip: String, rtt: Int?) {
            if (ip !in inSubnet) return
            update(ip) { h -> if (rtt != null && (h.latencyMs == null || rtt < h.latencyMs)) h.copy(latencyMs = rtt) else h }
        }
        fun seen(ip: String, how: String) { if (ip in inSubnet) foundBy.putIfAbsent(ip, how) }

        coroutineScope {
            val earlier = memory?.let { load -> async { runCatching(load).getOrNull() } }
            // Multicast / broadcast listeners run alongside the sweep.
            val mdns = async { Mdns.browse(3000, localIp) }
            val ssdp = async { NameResolvers.ssdp(3000, localIp) }
            val wsd = async { WsDiscovery.discover(2500, localIp) }
            val nbns = async { NameResolvers.netbiosSweep(others, 2200) { ip, _ -> alive(ip, null); seen(ip, "NetBIOS") } }
            val pings = ConcurrentHashMap.newKeySet<String>()
            val swept = ConcurrentHashMap<String, MutableSet<Int>>() // open ports the sweep ran into

            // ---- Phase 1: ping every address, then knock on a few TCP ports ----
            // Ping goes first and alone: hundreds of TCP probes in flight at the same time cost ping replies on Wi-Fi.
            onProgress(Progress(0f, "Pinging ${targets.size} addresses"))
            if (localIp in inSubnet) update(localIp) { it.copy(latencyMs = 0) }
            val pinged = PingSweep.run(others, rounds = if (others.size > 1024) 2 else 3,
                onRound = { r, n -> onProgress(Progress(0.1f * r / n, "Pinging · ${hosts.size} live")) },
            ) { ip, rtt -> pings += ip; seen(ip, "ping"); alive(ip, rtt) }
            // No ping socket, or a socket that was created but answered nothing (some phones allow the socket yet drop
            // the replies): fall back to one isReachable per address, so ping-only hosts are still found.
            if (!pinged || pings.isEmpty()) {
                val sem = Semaphore(128)
                others.map { ip -> launch { sem.withPermit { Discovery.icmp(ip, 600)?.let { pings += ip; seen(ip, "ping"); alive(ip, it) } } } }.joinAll()
            }
            PortScanner.probeMany(others, Discovery.SWEEP_PORTS, timeoutMs = 600, maxInFlight = 768,
                onProgress = { d, t -> onProgress(Progress(0.1f + 0.25f * d / t, "Sweeping · ${hosts.size} live")) },
            ) { ip, port, state, rtt ->
                if (state != PortState.FILTERED) { seen(ip, "tcp:$port"); alive(ip, rtt) }
                if (state == PortState.OPEN) swept.getOrPut(ip) { ConcurrentHashMap.newKeySet() } += port
            }

            // ---- Phase 2: merge neighbour table and broadcast / multicast replies ----
            onProgress(Progress(0.35f, "Collecting names"))
            val arp = Discovery.arpTable()
            val heard = Clues(net, arp, mdns.await(), nbns.await(), ssdp.await(), wsd.await())
            heard.addresses.forEach { ip ->
                alive(ip, null)
                seen(ip, when {
                    ip in heard.arp -> "neighbour table"
                    ip in heard.mdns -> "mDNS"
                    ip in heard.wsd -> "WS-Discovery"
                    ip in heard.upnp -> "UPnP/SSDP"
                    else -> "NetBIOS"
                })
            }

            // Retry the addresses still silent, on device-specific ports with a longer timeout: Wi-Fi loses the odd SYN
            // and a device that woke late answers the second knock. Proxy-prone ports are left out so a gateway that
            // answers for every address cannot invent ghosts. Reuses SWEEP_PORTS (the tests zero it, so this no-ops there).
            val retryPorts = Discovery.SWEEP_PORTS.filter { it != 0 && it !in Discovery.PROXY_PRONE }.take(12)
            val stillSilent = others.filter { !hosts.containsKey(it) }
            if (retryPorts.isNotEmpty() && stillSilent.isNotEmpty() && stillSilent.size <= 2048) {
                onProgress(Progress(0.36f, "Re-checking ${stillSilent.size} quiet addresses"))
                PortScanner.probeMany(stillSilent, retryPorts, timeoutMs = 1200, maxInFlight = 512) { ip, port, state, rtt ->
                    if (state != PortState.FILTERED) { seen(ip, "tcp:$port"); alive(ip, rtt) }
                    if (state == PortState.OPEN) swept.getOrPut(ip) { ConcurrentHashMap.newKeySet() } += port
                }
            }

            // ---- Phase 3: names and ports for every host, in parallel ----
            val live = hosts.keys.toList()
            val portList = template.ports ?: DiscoveryDepth.TOP100.ports()
            val checks = template.serviceChecks || template.credentialed
            val portTargets = live.filter { it != localIp }.map { ip -> ip to Discovery.timeoutFor(hosts[ip]?.latencyMs, 400) }
            var portFrac = if (portList.isEmpty()) 1f else 0f
            var named = false
            fun report() {
                val f = 0.4f + (if (checks) 0.45f else 0.6f) * (0.75f * portFrac + if (named) 0.25f else 0f)
                onProgress(Progress(f, "${live.size} devices" + (if (named) "" else " · looking up names") +
                    if (portList.isEmpty()) "" else " · ports ${(portFrac * 100).toInt()}%"))
            }
            live.forEach { ip -> update(ip) { identify(it, heard) } }
            report()

            val nameJob = async {
                val dnsHosts = swept.filterValues { 53 in it }.keys.filter { it != localIp }.sortedBy { Subnet.toInt(it).toLong() and 0xffffffffL }.take(3)
                val all = lookUpNames(heard, live.filter { it != localIp }, if (checks) emptySet() else swept.filterValues { 445 in it }.keys, dnsHosts)
                live.forEach { ip -> update(ip) { identify(it, all) } }
                named = true; report()
            }
            // Without service checks the TTL still tells Windows from the rest.
            val ttls = if (checks) null else async {
                val sem = Semaphore(32)
                pings.map { ip -> async { sem.withPermit { ip to Checks.ttl(ip) } } }.awaitAll().toMap()
            }
            val portJob = if (portList.isEmpty() || portTargets.isEmpty()) null else async {
                PortScanner.scanHosts(
                    portTargets, portList, maxInFlight = 512,
                    onProgress = { d, t -> portFrac = d.toFloat() / t; report() },
                    onOpen = { ip, op -> update(ip) { h -> h.copy(openPorts = (h.openPorts.filter { it.port != op.port } + op).sortedBy { it.port }) } },
                )
            }
            nameJob.await()
            var results = portJob?.await().orEmpty()
            var notes = emptyMap<String, String>()
            if (results.isNotEmpty()) {
                onProgress(Progress(0.4f + if (checks) 0.45f else 0.6f, "${live.size} devices · double-checking ports"))
                // Addresses where nothing answered. (containsKey: `in` on a ConcurrentHashMap would look at the values.)
                val mb = Middlebox.check(results, others.filter { !hosts.containsKey(it) })
                results = mb.results
                notes = mb.notes
                net.gateway?.takeIf { mb.proxied.isNotEmpty() && hosts.containsKey(it) }?.let { gw ->
                    update(gw) { it.copy(extra = it.extra + (Gear.INTERCEPTED to mb.proxied.sorted().joinToString(", "))) }
                }
            }

            val label = "${template.name} · ${portList.size} ports"
            live.forEach { ip ->
                update(ip) { h0 ->
                    var h = h0
                    results[ip]?.let { r -> h = h.copy(openPorts = r.open, portStats = PortStats.of(label, r)) }
                    notes[ip]?.let { h = h.copy(extra = h.extra + (Middlebox.NOTE to it)) }
                    if (h.isSelf) h = h.copy(os = "Android ${Build.VERSION.RELEASE}", osSource = "this phone")
                    if (portList.isEmpty()) swept[ip]?.let { h = h.copy(extra = h.extra + (Host.ANSWERED_ON to "tcp " + it.sorted().joinToString(", "))) }
                    h.copy(type = Classifier.guess(h))
                }
            }

            // ---- Phase 4: safe service checks, OS, rules ----
            val checkSem = Semaphore(12)
            val checked = AtomicInteger(0)
            val targetsForChecks = live.filter { it != localIp }
            // Ubiquiti devices answer UDP 10001 whatever else they show: one packet to each device, all at once.
            if (template.serviceChecks && Family.NETWORK in template.families) {
                withContext(NET) { Ubnt.sweep(targetsForChecks) }.forEach { (ip, info) -> update(ip) { it.copy(facts = it.facts + info.facts()) } }
            }
            targetsForChecks.map { ip ->
                async {
                    checkSem.withPermit {
                        val facts = if (checks) hosts[ip]?.let { ServiceChecks.collect(it, template, creds) }
                            else ttls?.await()?.get(ip)?.let { mapOf("ttl" to it.toString()) }
                        update(ip) { h -> ServiceChecks.finish(h, facts, template) }
                        val n = checked.incrementAndGet()
                        onProgress(Progress(0.85f + 0.15f * n / targetsForChecks.size.coerceAtLeast(1),
                            if (checks) "Checking services · $n/${targetsForChecks.size} hosts" else "Rating · $n/${targetsForChecks.size}"))
                    }
                }
            }.awaitAll()
            earlier?.await()?.fill(hosts.values.toList())?.forEach { h -> update(h.ip) { h } }
        }
        // Record how each device was first seen, for the device page and the summary line below. If ping found nothing
        // on a network with many devices, ping is not working on this phone — the summary makes that visible.
        hosts.keys.forEach { ip ->
            val how = foundBy[ip] ?: if (ip == localIp) "this phone" else "earlier scan"
            update(ip) { if ("Found via" in it.extra) it else it.copy(extra = it.extra + ("Found via" to how)) }
        }
        val pingN = foundBy.values.count { it == "ping" }
        val tcpN = foundBy.values.count { it.startsWith("tcp") }
        val annN = foundBy.size - pingN - tcpN
        onProgress(Progress(1f, "Done · ${hosts.size} devices · ping $pingN, ports $tcpN" + if (annN > 0) ", announced $annN" else ""))
        hosts.values.sortedBy { it.ipSortKey }
    }

    /** What the name services said, keyed by address. */
    internal data class Clues(
        val net: NetworkSnapshot,
        val arp: Map<String, String>,
        val mdns: Map<String, NameHint>,
        val netbios: Map<String, NameHint>,
        val upnp: Map<String, NameHint>,
        val wsd: Map<String, NameHint>,
        val reverse: NameResolvers.ReverseNames? = null,
        val snmp: Map<String, NameHint> = emptyMap(),
        val smb: Map<String, NameHint> = emptyMap(),
        val system: Map<String, NameHint> = emptyMap(),
    ) {
        val addresses: Set<String> get() = arp.keys + mdns.keys + netbios.keys + upnp.keys + wsd.keys

        /** MACs devices announce. One claimed by several addresses (a repeater, or a box with two interfaces) identifies none. */
        val announcedMac: Map<String, String> = (mdns.entries + wsd.entries).mapNotNull { (ip, h) -> h.mac?.let { it to ip } }.distinct()
            .groupBy({ it.first }, { it.second }).filterValues { it.size == 1 }.entries.associate { (mac, ips) -> ips[0] to mac }

        /** What the device calls itself comes first, then what others call it. */
        fun name(ip: String): Pair<String, String?>? {
            val hints = listOf(mdns[ip], reverse?.byHost?.get(ip), netbios[ip], smb[ip], wsd[ip], upnp[ip], reverse?.byDns?.get(ip), system[ip], snmp[ip])
            val best = DeviceNames.pick(ip, hints) ?: return null
            if (best.second != "NetBIOS" || best.first.length != 15) return best
            // NetBIOS keeps 15 characters: DNS knows "OFFICE-PC-7Q2W9" as OFFICE-PC-7Q2W9X.
            return hints.firstNotNullOfOrNull { h ->
                DeviceNames.clean(h?.name, ip)?.substringBefore('.')?.takeIf { it.length > 15 && it.startsWith(best.first, ignoreCase = true) }?.let { it to h?.source }
            } ?: best
        }
    }

    /**
     * Second round of name lookups, for devices that announced nothing: asks each of them and the router directly. Devices in
     * [smb] have file sharing open, where Windows states its name even when its firewall hides it from everything else.
     */
    @OptIn(ExperimentalCoroutinesApi::class) // getCompleted
    private suspend fun lookUpNames(c: Clues, ips: List<String>, smb: Set<String>, dnsHosts: List<String> = emptyList()): Clues = coroutineScope {
        val silent = ips.filter { c.mdns[it]?.name == null && c.netbios[it]?.name == null }
        // A NetBIOS name stops at 15 characters, so one that long may be cut short; DNS and file sharing have all of it.
        val ask = silent + ips.filter { c.mdns[it]?.name == null && c.netbios[it]?.name?.length == 15 }
        // Besides the router, DNS servers found on the LAN (a Windows domain controller, a Pi-hole) know the names devices registered.
        val servers = (NameResolvers.lanDnsServers(c.net) + dnsHosts).distinct().take(5)
        val reverse = async { NameResolvers.reverseNames(ask, servers, c.net.localIp) }
        val netbios = async { NameResolvers.netbiosSweep(silent.filter { it !in c.netbios }, 1500) }
        val snmp = async { NameResolvers.snmpSweep(ips) }
        val smbNames = ask.filter { it in smb }.map { ip ->
            async { Checks.smbIdentity(ip).let { f -> ip to NameHint(f["smb.dnsName"] ?: f["smb.netbios"], "SMB") } }
        }
        val r = reverse.await()
        val found = c.copy(netbios = c.netbios + netbios.await(), reverse = r, snmp = snmp.await(), smb = smbNames.awaitAll().toMap())
        // Android's resolver can hang for seconds, so it is only asked where no local DNS server answered.
        val sem = Semaphore(48)
        val system = silent.filter { found.name(it) == null && it !in r.dnsAnswered }
            .map { ip -> ip to background.async { sem.withPermit { NameResolvers.reverseDns(ip) } } }
        withTimeoutOrNull(2000) { system.forEach { it.second.join() } }
        val done = system.filter { it.second.isCompleted }
        system.forEach { it.second.cancel() } // those still waiting for their turn
        found.copy(system = done.associate { (ip, j) -> ip to NameHint(j.getCompleted(), "DNS") })
    }

    /** Adds name, MAC, vendor and announced details to a host. */
    private fun identify(h: Host, c: Clues): Host {
        val ip = h.ip
        if (h.isSelf) {
            val vendor = Build.MANUFACTURER.replaceFirstChar { it.uppercase() }
            return h.copy(mac = h.mac ?: NetInfo.ownMac(), vendor = vendor, hostname = Build.MODEL, nameSource = "This phone",
                extra = if (c.net.mode != null) h.extra + ("Role" to "${c.net.mode} for this network") else h.extra)
        }
        val extra = LinkedHashMap(h.extra)
        listOfNotNull(c.mdns[ip], c.upnp[ip], c.netbios[ip], c.wsd[ip], c.snmp[ip]).forEach { extra.putAll(it.info) }
        val mac = c.arp[ip] ?: c.netbios[ip]?.mac?.takeIf { Oui.plausible(it) } ?: c.announcedMac[ip] ?: h.mac
        var vendor = Oui.vendor(mac) ?: extra["Manufacturer"]
        if (h.isGateway && mac == null && c.net.bssid != null) {
            extra["Wi-Fi BSSID"] = c.net.bssid
            vendor = Oui.vendor(c.net.bssid)?.let { "$it (from BSSID)" } ?: vendor
        }
        val name = c.name(ip)
        return h.copy(mac = mac, vendor = vendor ?: h.vendor, hostname = name?.first ?: h.hostname,
            nameSource = if (name != null) name.second else h.nameSource, extra = extra)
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
        val scan = PortScanner.scan(
            host.ip, ports, timeoutMs = Discovery.timeoutFor(host.latencyMs, timeoutMs),
            onProgress = onProgress, onOpen = onOpen,
        )
        // One device gives no empty addresses to compare with, but an FTP port without an FTP server still shows.
        val mb = Middlebox.check(mapOf(host.ip to scan), emptyList())
        val r = mb.results.getValue(host.ip)
        val scanned = ports.toHashSet()
        var out = host.copy(
            openPorts = (host.openPorts.filter { it.port !in scanned } + r.open).sortedBy { it.port },
            portsScanned = true,
            portStats = PortStats.of(label, r),
            extra = mb.notes[host.ip]?.let { host.extra + (Middlebox.NOTE to it) } ?: host.extra,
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
