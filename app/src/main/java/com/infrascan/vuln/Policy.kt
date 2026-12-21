package com.infrascan.vuln

import com.infrascan.net.DiscoveryDepth
import com.infrascan.net.TopPorts

/** Check families, like Nessus plugin families. Each can be switched off in the Advanced template. */
enum class Family(val label: String) {
    SOFTWARE("Vulnerable software (CVE)"),
    UNSUPPORTED("Unsupported software"),
    REMOTE_ACCESS("Remote access"),
    NETWORK("Firewalls, switches & access points"),
    WIFI("Wi-Fi security"),
    WINDOWS("Windows & SMB"),
    SSH("SSH"),
    TLS("SSL / TLS"),
    WEB("Web servers"),
    DATABASES("Databases & caches"),
    IOT("IoT & embedded"),
    SERVICES("Network services"),
    CONTAINERS("Containers & DevOps"),
    LOCAL("Local checks (credentialed)"),
    GENERAL("General / informational"),
}

/**
 * A scan policy. Exposure templates narrow the ports and checks to one risk area and only report
 * what is relevant to it (for example only CISA known-exploited CVEs).
 */
data class ScanTemplate(
    val id: String,
    val name: String,
    val description: String,
    /** null = use the depth chosen for the Advanced template. Empty = no port scan. */
    val ports: List<Int>?,
    val families: Set<Family>,
    val serviceChecks: Boolean = true,
    val webChecks: Boolean = false,
    val credentialed: Boolean = false,
    /** Only keep findings that mention one of these CVEs. */
    val focusCves: Set<String> = emptySet(),
    /** Only keep findings from these plugins. */
    val focusPlugins: Set<String> = emptySet(),
    val kevOnly: Boolean = false,
    val exposure: Boolean = false,
) {
    fun keeps(pluginId: String, cves: List<String>, kev: Boolean): Boolean {
        if (kevOnly && !kev) return false
        if (focusCves.isEmpty() && focusPlugins.isEmpty()) return true
        return pluginId in focusPlugins || cves.any { it in focusCves }
    }
}

/** User choices for the Advanced template. */
data class AdvancedConfig(
    val depth: DiscoveryDepth = DiscoveryDepth.TOP100,
    val families: Set<Family> = Family.entries.toSet(),
    val serviceChecks: Boolean = true,
    val webChecks: Boolean = true,
    val credentialed: Boolean = false,
)

object Templates {
    private val ALL = Family.entries.toSet()
    private val SSH_PORTS = listOf(22, 222, 2222, 2200, 8022, 22222)
    private val REMOTE_PORTS = listOf(22, 23, 512, 513, 514, 3389, 5555, 5800, 5900, 5901, 5938, 5985, 5986, 6568, 7070, 2179, 3283)
    private val DB_PORTS = listOf(1433, 1521, 2375, 3306, 5432, 5984, 6379, 7000, 8086, 9042, 9200, 9300, 11211, 27017, 27018, 28017, 50000)
    private val IOT_PORTS = listOf(21, 23, 80, 81, 443, 502, 554, 1883, 1900, 4433, 5000, 5683, 7547, 8000, 8080, 8081, 8443, 8554, 8883, 9000, 9100, 10554, 37777, 34567, 49152)
    private val TLS_PORTS = listOf(443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 1443, 3389, 4433, 4443, 5001, 5061, 5986, 6443, 8443, 8883, 9443, 10443)
    private val WEB_PORTS = listOf(80, 81, 443, 591, 3000, 5000, 5001, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443, 10000)
    private val SMB_PORTS = listOf(135, 137, 139, 445)
    /** Admin, VPN and management ports of firewalls, routers, switches and access points. */
    private val GEAR_PORTS = listOf(
        22, 23, 80, 81, 264, 443, 541, 830, 1723, 2000, 2323, 4343, 4433, 4443, 4444, 4786, 5000, 7547, 8000, 8008, 8043,
        8080, 8081, 8088, 8181, 8291, 8443, 8728, 8729, 8843, 8880, 8888, 9090, 9443, 10000, 10443, 18264,
    )
    /** The radio checks stay out of the quick scans: they only describe the Wi-Fi around the phone. */
    private val NO_RADIO = ALL - Family.LOCAL - Family.WIFI

    val DISCOVERY = ScanTemplate(
        "discovery", "Host discovery", "Find live hosts, names and vendors. No port scan and no active checks; only what devices announce (UPnP, mDNS, NetBIOS) is rated.",
        ports = emptyList(), families = NO_RADIO, serviceChecks = false,
    )
    val BASIC = ScanTemplate(
        "basic", "Basic network scan",
        "nmap top 100 ports on every host, service and version detection, CVE matching and safe configuration checks.",
        ports = DiscoveryDepth.TOP100.ports(), families = NO_RADIO, webChecks = true,
    )
    val ADVANCED = ScanTemplate(
        "advanced", "Advanced scan", "Your own port depth, check families, web checks and credentials (set in Settings).",
        ports = null, families = ALL,
    )
    val FULL = ScanTemplate(
        "full", "Full audit",
        "nmap top 1000 ports, every check family, web checks and SSH credentialed checks where credentials match.",
        ports = DiscoveryDepth.TOP1000.ports(), families = ALL, webChecks = true, credentialed = true,
    )

    val GEAR = ScanTemplate(
        "x-gear", "Firewalls, switches & access points",
        "Finds firewalls, routers, switches and access points and checks their admin pages, Telnet, SNMP, Smart Install, " +
            "VPN portals with known exploited flaws, and the Wi-Fi security around you.",
        ports = GEAR_PORTS,
        families = setOf(
            Family.NETWORK, Family.WIFI, Family.REMOTE_ACCESS, Family.SSH, Family.TLS, Family.WEB,
            Family.SOFTWARE, Family.UNSUPPORTED, Family.SERVICES, Family.IOT,
        ),
        webChecks = true, exposure = true,
    )

    val EXPOSURE = listOf(
        GEAR,
        ScanTemplate(
            "x-kev", "Known exploited (CISA KEV)",
            "Top 1000 ports. Reports only CVEs that CISA lists as exploited in the wild.",
            ports = TopPorts.top(1000), families = setOf(Family.SOFTWARE, Family.UNSUPPORTED, Family.WINDOWS, Family.NETWORK),
            webChecks = true, kevOnly = true, exposure = true,
        ),
        ScanTemplate(
            "x-regresshion", "regreSSHion · CVE-2024-6387",
            "SSH ports only. OpenSSH 8.5p1 to 9.7p1 on glibc Linux allows unauthenticated remote code execution.",
            ports = SSH_PORTS, families = setOf(Family.SOFTWARE, Family.SSH), focusCves = setOf("CVE-2024-6387"), exposure = true,
        ),
        ScanTemplate(
            "x-smb", "SMBv1 / EternalBlue exposure",
            "SMB ports only. Checks SMBv1 (the WannaCry / MS17-010 attack surface), signing and Windows build.",
            ports = SMB_PORTS, families = setOf(Family.WINDOWS, Family.UNSUPPORTED),
            focusPlugins = setOf("IS-SMB-V1", "IS-SMB-SIGNING", "IS-SMB-EXPOSED", "IS-WIN-EOL", "IS-NETBIOS"), exposure = true,
        ),
        ScanTemplate(
            "x-remote", "Remote access exposure",
            "RDP, VNC, Telnet, ADB, WinRM, AnyDesk, TeamViewer and SSH: what lets someone take control remotely.",
            ports = REMOTE_PORTS, families = setOf(Family.REMOTE_ACCESS, Family.SSH, Family.SOFTWARE), exposure = true,
        ),
        ScanTemplate(
            "x-db", "Exposed databases",
            "Database and cache ports. Checks which answer without authentication.",
            ports = DB_PORTS, families = setOf(Family.DATABASES, Family.CONTAINERS, Family.SOFTWARE), exposure = true,
        ),
        ScanTemplate(
            "x-iot", "IoT & cameras",
            "Ports used by cameras, DVRs, routers and smart devices: Telnet, RTSP, TR-069, UPnP, MQTT, Modbus.",
            ports = IOT_PORTS, families = setOf(Family.IOT, Family.SERVICES, Family.WEB, Family.SOFTWARE, Family.REMOTE_ACCESS),
            webChecks = true, exposure = true,
        ),
        ScanTemplate(
            "x-tls", "SSL / TLS audit",
            "TLS ports only. Certificates, legacy protocol versions and weak signatures.",
            ports = TLS_PORTS, families = setOf(Family.TLS), exposure = true,
        ),
        ScanTemplate(
            "x-web", "Web server audit",
            "Web ports. Security headers, HTTP methods, directory listing, exposed .git and status pages, CVEs.",
            ports = WEB_PORTS, families = setOf(Family.WEB, Family.TLS, Family.SOFTWARE, Family.UNSUPPORTED), webChecks = true, exposure = true,
        ),
    )

    /** Everything the other templates look at: the full audit plus the ports of every exposure check. */
    val ALL_IN_ONE = ScanTemplate(
        "all", "All-in-one scan",
        "Everything in one run: host discovery, ports, known vulnerabilities, web servers, TLS, Windows shares, databases, IoT, " +
            "network gear, Wi-Fi and remote access.",
        ports = (FULL.ports.orEmpty() + EXPOSURE.flatMap { it.ports.orEmpty() }).distinct().sorted(),
        families = ALL, webChecks = true, credentialed = true,
    )

    val SCANS: List<ScanTemplate> = listOf(ALL_IN_ONE, DISCOVERY, BASIC, ADVANCED, FULL)

    val ALL_TEMPLATES: List<ScanTemplate> = SCANS + EXPOSURE

    fun byId(id: String?): ScanTemplate = ALL_TEMPLATES.firstOrNull { it.id == id } ?: BASIC

    /** The template with the Advanced settings filled in. */
    fun resolve(t: ScanTemplate, adv: AdvancedConfig): ScanTemplate =
        if (t.id != ADVANCED.id) t
        else t.copy(
            ports = adv.depth.ports(), families = adv.families, serviceChecks = adv.serviceChecks,
            webChecks = adv.webChecks, credentialed = adv.credentialed,
        )
}
