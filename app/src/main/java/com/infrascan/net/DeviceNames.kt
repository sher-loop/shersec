package com.infrascan.net

/** Cleans up names from the network, and describes devices that announce none ("Samsung phone"). */
object DeviceNames {
    /** Endings added by home routers and mDNS; they say nothing about the device. */
    private val SUFFIXES = listOf(".home.arpa", ".fritz.box", ".localdomain", ".localnet", ".internal", ".intranet", ".private",
        ".local", ".home", ".lan", ".router", ".gateway", ".dhcp")
    private val NOT_NAMES = setOf("localhost", "unknown", "none", "(none)", "null", "undefined", "host", "n/a", "default", "blank", "_gateway", "gateway")
    private val ADDRESS_WORDS = setOf("", "ip", "host", "dhcp", "client", "dyn", "dynamic", "static", "pool", "user", "unknown")

    /** A name fit to show, or null when it names nothing: empty, "localhost", or just the address written differently. */
    fun clean(raw: String?, ip: String): String? {
        var n = raw?.filter { !it.isISOControl() }?.trim()?.trimEnd('.') ?: return null
        SUFFIXES.firstOrNull { n.length > it.length && n.endsWith(it, ignoreCase = true) }?.let { n = n.dropLast(it.length) }
        n = n.trim().take(80)
        if (n.none { it.isLetterOrDigit() } || n.lowercase() in NOT_NAMES || isAddress(n, ip)) return null
        return n
    }

    /** "192-168-1-20", "ip-192-168-1-20", "20.1.168.192.in-addr.arpa": the address, not a name. */
    private fun isAddress(n: String, ip: String): Boolean {
        if (n.endsWith(".in-addr.arpa", true)) return true
        val numbers = Regex("\\d+").findAll(n).map { it.value.toIntOrNull() ?: -1 }.toList()
        val octets = ip.split('.').map { it.toIntOrNull() ?: -2 }
        return (numbers == octets || numbers == octets.reversed()) && n.filter { it.isLetter() }.lowercase() in ADDRESS_WORDS
    }

    /** Machine-made identifiers such as "b3f0c2e1-77aa-…" or "amzn.dmgr:…", worse than any other name. */
    fun looksGenerated(n: String): Boolean =
        ':' in n || n.startsWith("amzn", true) || Regex("(?i)[0-9a-f]{12,}|^\\{?[0-9a-f]{8}-[0-9a-f]{4}-").containsMatchIn(n)

    /** The first usable name, best source first, with where it came from. */
    fun pick(ip: String, hints: List<NameHint?>): Pair<String, String?>? =
        hints.firstNotNullOfOrNull { h -> clean(h?.name, ip)?.let { it to h?.source } }

    // ------------------------------------------------------------------ description

    private val PLACE = Regex("(?i)^(shenzhen|beijing|shanghai|guangdong|guangzhou|hangzhou|dongguan|zhejiang|nanjing|sichuan|fujian|xiamen|hong kong)( city| shi)?\\s+")
    private val LEGAL = Regex("(?i)(\\s*[,，.(].*|\\s+(co|company|corp|corporate|corporation|inc|incorporated|ltd|limited|llc|gmbh|ag|srl|spa|bv|plc|pty|pte|" +
        "intl|international|electronics?|technolog\\w*|communications?|telecommunications?|mobile|devices?|systems?|networks?|computer|precision|" +
        "software|semiconductor|enterprise|industries|foundation|trading)\\b.*)$")

    /** Short maker name from the IEEE list: "Samsung Electronics Co.,Ltd" -> "Samsung". */
    fun brand(vendor: String?): String? {
        if (vendor.isNullOrBlank() || vendor.startsWith("Private (")) return null
        val v = vendor.removeSuffix(" (from BSSID)").trim()
        return v.replace(PLACE, "").replace(LEGAL, "").trim().ifEmpty { v }.take(28).replaceFirstChar { it.uppercase() }
    }

    /** What a device without a name looks like, from its model, maker, type and system. */
    fun describe(h: Host): String {
        val maker = brand(h.vendor ?: h.extra["Manufacturer"])
        h.extra["Model"]?.trim()?.take(48)?.takeIf { it.isNotEmpty() }?.let { m ->
            return if (maker == null || m.contains(maker, true)) m else "$maker $m"
        }
        // A TTL only separates Windows from everything else.
        val os = h.os.orEmpty().takeUnless { it.startsWith("Linux / Unix") }.orEmpty()
        val windows = os.startsWith("Windows")
        val linux = listOf("Linux", "Ubuntu", "Debian", "CentOS", "Red Hat", "Raspberry").any { it in os }
        val kind = when (h.type) {
            DeviceType.SELF -> return "This phone"
            DeviceType.PHONE -> if (62078 in h.seenPorts || "iOS" in os) return "iPhone or iPad" else if ("Android" in os) "Android phone" else "phone"
            DeviceType.COMPUTER -> if ("macOS" in os) return "Mac" else if (windows) "Windows computer" else if (linux) "Linux computer" else "computer"
            DeviceType.SERVER -> if (windows) "Windows server" else if (linux) "Linux server" else "server"
            DeviceType.ROUTER -> "router"
            DeviceType.FIREWALL -> "firewall"
            DeviceType.SWITCH -> "switch"
            DeviceType.ACCESS_POINT -> "access point"
            DeviceType.PRINTER -> "printer"
            DeviceType.TV -> "TV or media player"
            DeviceType.CAMERA -> "camera"
            DeviceType.IOT -> "smart device"
            DeviceType.NAS -> "network storage"
            DeviceType.UNKNOWN -> when {
                windows -> "Windows device"
                "macOS" in os || "iOS" in os -> return "Apple device"
                linux -> "Linux device"
                os.startsWith("Network device") -> "network device"
                maker != null -> "device"
                else -> return "Unnamed device"
            }
        }
        return (if (maker == null) kind else "$maker $kind").replaceFirstChar { it.uppercase() }
    }
}

// ---------------------------------------------------------------------- identity
//
// A device is known by its MAC when there is one, else by its address (Host.key). Android hides most MACs, so a MAC may be
// learned in one scan and missed in the next. These helpers keep labels, trust and comparisons attached to the device.

/** The entry stored for a device: under its MAC, or under its address from when the MAC was not known. */
fun <V> Map<String, V>.forHost(h: Host): V? = this[h.key] ?: this[h.ip]

/** True when the device is in a set of keys, by MAC or by address. */
fun Set<String>.knows(h: Host): Boolean = h.key in this || h.ip in this

/** The same devices in an earlier scan: address now -> host then. Matches by MAC, then by address when one side has no MAC. */
fun sameDevices(now: List<Host>, before: List<Host>): Map<String, Host> {
    val out = LinkedHashMap<String, Host>()
    val byKey = before.associateBy { it.key }
    now.forEach { h -> byKey[h.key]?.let { out[h.ip] = it } }
    val used = out.values.mapTo(HashSet()) { it.ip }
    val byIp = before.filter { it.ip !in used }.associateBy { it.ip }
    now.forEach { h ->
        if (h.ip !in out) byIp[h.ip]?.takeIf { it.key == it.ip || h.key == h.ip }?.let { out[h.ip] = it }
    }
    return out
}
