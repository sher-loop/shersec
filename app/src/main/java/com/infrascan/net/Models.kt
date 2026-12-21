package com.infrascan.net

import org.json.JSONArray
import org.json.JSONObject

enum class Severity {
    INFO, LOW, MEDIUM, HIGH, CRITICAL;

    companion object {
        /** CVSS v3 qualitative rating scale (same bands Nessus uses). */
        fun fromCvss(score: Double): Severity = when {
            score >= 9.0 -> CRITICAL
            score >= 7.0 -> HIGH
            score >= 4.0 -> MEDIUM
            score > 0.0 -> LOW
            else -> INFO
        }
    }
}

internal fun JSONArray?.strings(): List<String> = this?.let { a -> (0 until a.length()).map { a.optString(it) } }.orEmpty()

/** One CVE inside a finding, with its own score and exploit data. */
data class CveRef(
    val id: String,
    val cvss: Double? = null,
    val kev: Boolean = false,
    val epss: Double? = null,
    val summary: String? = null,
    val fix: String? = null,
) {
    fun toJson() = JSONObject().apply {
        put("id", id); cvss?.let { put("cvss", it) }; if (kev) put("kev", true); epss?.let { put("epss", it) }
        summary?.let { put("summary", it) }; fix?.let { put("fix", it) }
    }

    companion object {
        fun fromJson(o: JSONObject) = CveRef(
            o.getString("id"), if (o.has("cvss")) o.getDouble("cvss") else null, o.optBoolean("kev"),
            if (o.has("epss")) o.getDouble("epss") else null, o.optString("summary").ifEmpty { null }, o.optString("fix").ifEmpty { null },
        )
    }
}

/**
 * A vulnerability or observation on a host, produced by a rule ("plugin") or by the CVE database.
 * `pluginId` is stable across scans, so findings can be grouped, snoozed and re-severitied.
 */
data class Finding(
    val severity: Severity,
    val title: String,
    val detail: String,
    val port: Int? = null,
    val pluginId: String = "",
    /** Family enum name, see com.infrascan.vuln.Family. */
    val family: String = "GENERAL",
    val cvss: Double? = null,
    val vector: String? = null,
    val cves: List<String> = emptyList(),
    val kev: Boolean = false,
    val epss: Double? = null,
    val priority: Double? = null,
    val solution: String? = null,
    val seeAlso: List<String> = emptyList(),
    val evidence: String? = null,
    /** false = matched only on a version string that a Linux distro may have patched (backport). */
    val confirmed: Boolean = true,
    val cveDetails: List<CveRef> = emptyList(),
    /** Set when a user rule changed the severity. */
    val originalSeverity: Severity? = null,
    /** Why the finding is hidden: accepted risk or snoozed until a date. Null = active. */
    val suppressed: String? = null,
) {
    val active: Boolean get() = suppressed == null

    /** Groups the same issue across hosts. */
    val groupKey: String get() = pluginId.ifEmpty { title }

    fun toJson() = JSONObject().apply {
        put("severity", severity.name); put("title", title); put("detail", detail)
        port?.let { put("port", it) }
        if (pluginId.isNotEmpty()) put("pluginId", pluginId)
        put("family", family)
        cvss?.let { put("cvss", it) }; vector?.let { put("vector", it) }
        if (cves.isNotEmpty()) put("cves", JSONArray(cves))
        if (kev) put("kev", true)
        epss?.let { put("epss", it) }; priority?.let { put("priority", it) }
        solution?.let { put("solution", it) }
        if (seeAlso.isNotEmpty()) put("seeAlso", JSONArray(seeAlso))
        evidence?.let { put("evidence", it) }
        if (!confirmed) put("confirmed", false)
        if (cveDetails.isNotEmpty()) put("cveDetails", JSONArray().apply { cveDetails.forEach { put(it.toJson()) } })
        originalSeverity?.let { put("originalSeverity", it.name) }
        suppressed?.let { put("suppressed", it) }
    }

    companion object {
        fun fromJson(o: JSONObject): Finding {
            val cd = o.optJSONArray("cveDetails")
            return Finding(
                severity = runCatching { Severity.valueOf(o.optString("severity", "INFO")) }.getOrDefault(Severity.INFO),
                title = o.optString("title"), detail = o.optString("detail"),
                port = if (o.has("port")) o.getInt("port") else null,
                pluginId = o.optString("pluginId"),
                family = o.optString("family", "GENERAL"),
                cvss = if (o.has("cvss")) o.getDouble("cvss") else null,
                vector = o.optString("vector").ifEmpty { null },
                cves = o.optJSONArray("cves").strings(),
                kev = o.optBoolean("kev"),
                epss = if (o.has("epss")) o.getDouble("epss") else null,
                priority = if (o.has("priority")) o.getDouble("priority") else null,
                solution = o.optString("solution").ifEmpty { null },
                seeAlso = o.optJSONArray("seeAlso").strings(),
                evidence = o.optString("evidence").ifEmpty { null },
                confirmed = o.optBoolean("confirmed", true),
                cveDetails = cd?.let { a -> (0 until a.length()).map { CveRef.fromJson(a.getJSONObject(it)) } }.orEmpty(),
                originalSeverity = o.optString("originalSeverity").ifEmpty { null }?.let { runCatching { Severity.valueOf(it) }.getOrNull() },
                suppressed = o.optString("suppressed").ifEmpty { null },
            )
        }
    }
}

data class OpenPort(
    val port: Int,
    val service: String,
    val banner: String? = null,
    /** Software identified from the banner, e.g. "OpenSSH 8.9p1". */
    val product: String? = null,
) {
    fun toJson() = JSONObject().apply {
        put("port", port); put("service", service); banner?.let { put("banner", it) }; product?.let { put("product", it) }
    }

    companion object {
        fun fromJson(o: JSONObject) = OpenPort(
            o.getInt("port"), o.optString("service"), o.optString("banner").ifEmpty { null }, o.optString("product").ifEmpty { null },
        )
    }
}

/**
 * Outcome of the last port scan of a host, nmap style. Port lists are kept only when short,
 * since a firewalled host can have hundreds of filtered ports.
 */
data class PortStats(
    val label: String,
    val scanned: Int,
    val open: Int,
    val closed: Int,
    val filtered: Int,
    val closedPorts: List<Int> = emptyList(),
    val filteredPorts: List<Int> = emptyList(),
) {
    fun summary() = "$scanned scanned · $open open · $closed closed · $filtered filtered"

    fun toJson() = JSONObject().apply {
        put("label", label); put("scanned", scanned); put("open", open); put("closed", closed); put("filtered", filtered)
        put("closedPorts", JSONArray(closedPorts)); put("filteredPorts", JSONArray(filteredPorts))
    }

    companion object {
        private const val KEEP = 64

        fun of(label: String, r: PortScanResult) = PortStats(
            label, r.scanned, r.open.size, r.closed.size, r.filtered.size,
            if (r.closed.size <= KEEP) r.closed else emptyList(),
            if (r.filtered.size <= KEEP) r.filtered else emptyList(),
        )

        fun fromJson(o: JSONObject): PortStats {
            fun ints(k: String) = o.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.getInt(it) } }.orEmpty()
            return PortStats(
                o.optString("label"), o.optInt("scanned"), o.optInt("open"), o.optInt("closed"), o.optInt("filtered"),
                ints("closedPorts"), ints("filteredPorts"),
            )
        }
    }
}

enum class DeviceType(val label: String, val glyph: String, val plural: String) {
    ROUTER("Router / Gateway", "◈", "Routers"),
    FIREWALL("Firewall / VPN", "▩", "Firewalls"),
    SWITCH("Switch", "≡", "Switches"),
    ACCESS_POINT("Access point", "◬", "Access points"),
    SELF("This device", "◉", "This phone"),
    PHONE("Phone / Tablet", "▯", "Phones"),
    COMPUTER("Computer", "▭", "Computers"),
    SERVER("Server", "▤", "Servers"),
    PRINTER("Printer", "⎙", "Printers"),
    TV("TV / Media", "▣", "TV & media"),
    CAMERA("Camera", "◎", "Cameras"),
    IOT("IoT device", "◇", "IoT"),
    NAS("NAS / Storage", "▥", "Storage"),
    UNKNOWN("Unidentified", "○", "Other");

    /** Filter group: the scanning phone counts as a phone. */
    val group: DeviceType get() = if (this == SELF) PHONE else this
}

data class Host(
    val ip: String,
    val mac: String? = null,
    val vendor: String? = null,
    val hostname: String? = null,
    val nameSource: String? = null,
    val latencyMs: Int? = null,
    val type: DeviceType = DeviceType.UNKNOWN,
    val isGateway: Boolean = false,
    val isSelf: Boolean = false,
    val openPorts: List<OpenPort> = emptyList(),
    val findings: List<Finding> = emptyList(),
    val extra: Map<String, String> = emptyMap(),
    val portsScanned: Boolean = false,
    val portStats: PortStats? = null,
    val firstSeen: Long = System.currentTimeMillis(),
    /** Best OS guess and how it was reached (TTL, banners, SNMP, SSH login). */
    val os: String? = null,
    val osSource: String? = null,
    /**
     * Everything the safe checks learned, e.g. "smb.v1"="true", "tls.443.proto"="TLSv1.2".
     * Rules run on facts, so saved scans can be re-evaluated against new rules without rescanning.
     */
    val facts: Map<String, String> = emptyMap(),
) {
    /** Stable identity across scans: MAC when we have a real (non-random) one, else IP. */
    val key: String get() = mac?.takeIf { !Oui.isRandomized(it) } ?: ip

    val displayName: String get() = hostname ?: vendor ?: ip

    /** The user's label or the hostname; null when the device announced no name. */
    fun title(label: String?): String? = label?.takeIf { it.isNotBlank() } ?: hostname

    /** Name for the first line of a host row: the label, the hostname, or what it looks like ("Samsung phone"). */
    fun nameOrKind(label: String?): String = title(label) ?: DeviceNames.describe(this)

    /** Ports known to be open, also the few that discovery touches when no port scan was run. */
    val seenPorts: Set<Int>
        get() = openPorts.mapTo(LinkedHashSet()) { it.port }.apply {
            extra[ANSWERED_ON]?.split(Regex("\\D+"))?.forEach { p -> p.toIntOrNull()?.let { add(it) } }
        }

    /** Worst active severity as a sortable number (-1 = none). */
    val riskRank: Int get() = worstSeverity?.ordinal ?: -1

    /** Findings not accepted or snoozed by a user rule. */
    val activeFindings: List<Finding> get() = findings.filter { it.active }

    val worstSeverity: Severity?
        get() = activeFindings.filter { it.severity != Severity.INFO }.maxByOrNull { it.severity.ordinal }?.severity

    val ipSortKey: Long
        get() = ip.split('.').fold(0L) { acc, s -> (acc shl 8) or (s.toLongOrNull() ?: 0L) }

    fun toJson() = JSONObject().apply {
        put("ip", ip); mac?.let { put("mac", it) }; vendor?.let { put("vendor", it) }
        hostname?.let { put("hostname", it) }; nameSource?.let { put("nameSource", it) }
        latencyMs?.let { put("latencyMs", it) }
        put("type", type.name); put("isGateway", isGateway); put("isSelf", isSelf)
        put("portsScanned", portsScanned); put("firstSeen", firstSeen)
        portStats?.let { put("portStats", it.toJson()) }
        os?.let { put("os", it) }; osSource?.let { put("osSource", it) }
        if (facts.isNotEmpty()) put("facts", JSONObject(facts))
        put("openPorts", JSONArray().apply { openPorts.forEach { put(it.toJson()) } })
        put("findings", JSONArray().apply { findings.forEach { put(it.toJson()) } })
        put("extra", JSONObject(extra))
    }

    companion object {
        const val ANSWERED_ON = "Answered on"

        fun fromJson(o: JSONObject): Host {
            val ports = o.optJSONArray("openPorts") ?: JSONArray()
            val finds = o.optJSONArray("findings") ?: JSONArray()
            val ex = o.optJSONObject("extra") ?: JSONObject()
            return Host(
                ip = o.getString("ip"),
                mac = o.optString("mac").ifEmpty { null },
                vendor = o.optString("vendor").ifEmpty { null },
                hostname = o.optString("hostname").ifEmpty { null },
                nameSource = o.optString("nameSource").ifEmpty { null },
                latencyMs = if (o.has("latencyMs")) o.getInt("latencyMs") else null,
                type = runCatching { DeviceType.valueOf(o.optString("type")) }.getOrDefault(DeviceType.UNKNOWN),
                isGateway = o.optBoolean("isGateway"),
                isSelf = o.optBoolean("isSelf"),
                portsScanned = o.optBoolean("portsScanned"),
                portStats = o.optJSONObject("portStats")?.let { PortStats.fromJson(it) },
                os = o.optString("os").ifEmpty { null },
                osSource = o.optString("osSource").ifEmpty { null },
                facts = o.optJSONObject("facts")?.let { f -> f.keys().asSequence().associateWith { f.optString(it) } }.orEmpty(),
                firstSeen = o.optLong("firstSeen", System.currentTimeMillis()),
                openPorts = (0 until ports.length()).map { OpenPort.fromJson(ports.getJSONObject(it)) },
                findings = (0 until finds.length()).map { Finding.fromJson(finds.getJSONObject(it)) },
                extra = ex.keys().asSequence().associateWith { ex.optString(it) },
            )
        }
    }
}

data class NetworkSnapshot(
    val ssid: String?,
    val bssid: String?,
    val localIp: String?,
    val prefix: Int,
    val gateway: String?,
    val dns: List<String>,
    val rssi: Int?,
    val linkSpeedMbps: Int?,
    val frequencyMhz: Int?,
    val security: String?,
    val isWifi: Boolean,
    /** Set when this phone is the router: "Wi-Fi hotspot", "USB tethering" or "Bluetooth tethering". */
    val mode: String? = null,
) {
    val cidr: String? get() = localIp?.let { "${Subnet.networkOf(it, prefix)}/$prefix" }

    /** Name to show for this network: the Wi-Fi name, the sharing mode, or the subnet when Android hides the name. */
    val label: String get() = mode?.let { "$it · this phone" } ?: ssid ?: cidr ?: "Network"

    /**
     * Identifies "the same network" between scans for diffing. A phone hotspot gets a new random
     * subnet each time it starts, so it is keyed by mode alone.
     */
    val networkKey: String get() = mode?.let { "tether|$it" } ?: ((bssid ?: ssid ?: "net") + "|" + (cidr ?: ""))

    val channel: Int?
        get() = frequencyMhz?.let { f ->
            when {
                f == 2484 -> 14
                f in 2412..2472 -> (f - 2407) / 5
                f in 5000..5900 -> (f - 5000) / 5
                f in 5955..7115 -> (f - 5950) / 5
                else -> null
            }
        }

    val band: String?
        get() = frequencyMhz?.let { f -> if (f < 3000) "2.4 GHz" else if (f < 5925) "5 GHz" else "6 GHz" }

    fun toJson() = JSONObject().apply {
        put("ssid", ssid ?: ""); put("bssid", bssid ?: ""); put("localIp", localIp ?: "")
        put("prefix", prefix); put("gateway", gateway ?: ""); put("dns", JSONArray(dns))
        rssi?.let { put("rssi", it) }; linkSpeedMbps?.let { put("linkSpeed", it) }
        frequencyMhz?.let { put("freq", it) }; put("security", security ?: ""); put("isWifi", isWifi)
        mode?.let { put("mode", it) }
    }

    companion object {
        fun fromJson(o: JSONObject): NetworkSnapshot {
            val d = o.optJSONArray("dns") ?: JSONArray()
            return NetworkSnapshot(
                ssid = o.optString("ssid").ifEmpty { null },
                bssid = o.optString("bssid").ifEmpty { null },
                localIp = o.optString("localIp").ifEmpty { null },
                prefix = o.optInt("prefix", 24),
                gateway = o.optString("gateway").ifEmpty { null },
                dns = (0 until d.length()).map { d.getString(it) },
                rssi = if (o.has("rssi")) o.getInt("rssi") else null,
                linkSpeedMbps = if (o.has("linkSpeed")) o.getInt("linkSpeed") else null,
                frequencyMhz = if (o.has("freq")) o.getInt("freq") else null,
                security = o.optString("security").ifEmpty { null },
                isWifi = o.optBoolean("isWifi"),
                mode = o.optString("mode").ifEmpty { null },
            )
        }
    }
}

data class ScanRecord(
    val id: Long,
    val startedAt: Long,
    val durationMs: Long,
    val network: NetworkSnapshot,
    val hosts: List<Host>,
    val policy: String? = null,
    /** Rule pack version the findings were last evaluated with ("live results"). */
    val rulesVersion: String? = null,
    val evaluatedAt: Long? = null,
    /** The range that was scanned, as typed ("10.20.0.0-10.20.1.254"); null = the network the phone was on. */
    val range: String? = null,
    /** What the phone's Wi-Fi radio heard during the scan; null when the scan type has no Wi-Fi checks. */
    val wifi: WifiAudit? = null,
) {
    /** When the scan completed (start + duration); null for records saved without a duration. */
    val finishedAt: Long? get() = if (durationMs > 0) startedAt + durationMs else null

    /** What was scanned: the range typed in, else the network's subnet. */
    val scope: String? get() = range ?: network.cidr

    fun toJson() = JSONObject().apply {
        put("id", id); put("startedAt", startedAt); put("durationMs", durationMs)
        finishedAt?.let { put("finishedAt", it) }
        put("network", network.toJson())
        policy?.let { put("policy", it) }; rulesVersion?.let { put("rulesVersion", it) }; evaluatedAt?.let { put("evaluatedAt", it) }
        range?.let { put("range", it) }
        wifi?.let { put("wifi", it.toJson()) }
        put("hosts", JSONArray().apply { hosts.forEach { put(it.toJson()) } })
    }

    companion object {
        fun fromJson(o: JSONObject): ScanRecord {
            val h = o.getJSONArray("hosts")
            return ScanRecord(
                o.getLong("id"), o.getLong("startedAt"), o.optLong("durationMs"),
                NetworkSnapshot.fromJson(o.getJSONObject("network")),
                (0 until h.length()).map { Host.fromJson(h.getJSONObject(it)) },
                policy = o.optString("policy").ifEmpty { null },
                rulesVersion = o.optString("rulesVersion").ifEmpty { null },
                evaluatedAt = if (o.has("evaluatedAt")) o.getLong("evaluatedAt") else null,
                range = o.optString("range").ifEmpty { null },
                wifi = o.optJSONObject("wifi")?.let { runCatching { WifiAudit.fromJson(it) }.getOrNull() },
            )
        }
    }
}

object Subnet {
    fun toInt(ip: String): Int =
        ip.split('.').fold(0) { acc, s -> (acc shl 8) or (s.toInt() and 0xff) }

    fun fromInt(v: Int): String =
        "${v ushr 24 and 0xff}.${v ushr 16 and 0xff}.${v ushr 8 and 0xff}.${v and 0xff}"

    fun mask(prefix: Int): Int = if (prefix == 0) 0 else (-1 shl (32 - prefix))

    fun networkOf(ip: String, prefix: Int): String = fromInt(toInt(ip) and mask(prefix))

    /**
     * Usable host addresses of ip/prefix. Very large networks are clamped to the /22
     * around our own address (1022 hosts) so a sweep stays fast on a phone.
     */
    fun hosts(ip: String, prefix: Int): List<String> {
        val p = prefix.coerceIn(22, 30)
        val net = toInt(ip) and mask(p)
        val size = 1 shl (32 - p)
        return (1 until size - 1).map { fromInt(net + it) }
    }

    /** The block [hosts] covers: the network itself, or the /22 around our address on a larger one. */
    fun scanned(ip: String, prefix: Int): String = prefix.coerceIn(22, 30).let { p -> "${networkOf(ip, p)}/$p" }

    fun isValidIp(s: String): Boolean {
        val parts = s.trim().split('.')
        return parts.size == 4 && parts.all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
    }
}
