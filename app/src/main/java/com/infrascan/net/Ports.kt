package com.infrascan.net

enum class PortProfile(val label: String) {
    TOP100("Top 100"),
    TOP1000("Top 1000 · nmap default"),
    CRITICAL("Critical services"),
    FULL("All 65535"),
    CUSTOM("Custom"),
}

/** How many ports discovery checks on every live host. */
enum class DiscoveryDepth(val label: String) {
    OFF("Off"),
    TOP100("Top 100"),
    TOP1000("Top 1000");

    fun ports(): List<Int> = when (this) {
        OFF -> emptyList()
        TOP100 -> Ports.DISCOVERY
        TOP1000 -> (TopPorts.top(1000) + Ports.EXTRA_DISCOVERY).distinct().sorted()
    }
}

object Ports {
    /** Friendlier names that win over nmap's (e.g. 445 "smb" rather than "microsoft-ds"). */
    private val FRIENDLY: Map<Int, String> = mapOf(
        7 to "echo", 20 to "ftp-data", 21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp", 53 to "dns",
        67 to "dhcp", 69 to "tftp", 80 to "http", 81 to "http-alt", 88 to "kerberos", 110 to "pop3",
        111 to "rpcbind", 119 to "nntp", 123 to "ntp", 135 to "msrpc", 137 to "netbios-ns", 139 to "netbios-ssn",
        143 to "imap", 161 to "snmp", 179 to "bgp", 389 to "ldap", 443 to "https", 445 to "smb", 464 to "kpasswd",
        465 to "smtps", 500 to "isakmp", 502 to "modbus", 513 to "rlogin", 514 to "rsh", 515 to "lpd",
        548 to "afp", 554 to "rtsp", 587 to "submission", 623 to "ipmi", 631 to "ipp", 636 to "ldaps",
        873 to "rsync", 902 to "vmware", 993 to "imaps", 995 to "pop3s", 1080 to "socks", 1194 to "openvpn",
        1433 to "mssql", 1521 to "oracle", 1723 to "pptp", 1883 to "mqtt", 1900 to "upnp", 2049 to "nfs",
        2179 to "vmrdp", 2375 to "docker", 2376 to "docker-tls", 3000 to "http-dev", 3128 to "squid",
        3306 to "mysql", 3389 to "rdp", 3478 to "stun", 4443 to "https-alt", 4840 to "opc-ua",
        5000 to "upnp/http", 5001 to "https-alt", 5060 to "sip", 5353 to "mdns", 5357 to "wsdapi",
        5432 to "postgres", 5555 to "adb", 5672 to "amqp", 5900 to "vnc", 5901 to "vnc-1", 5985 to "winrm",
        5986 to "winrm-tls", 6379 to "redis", 6443 to "k8s-api", 6667 to "irc", 7000 to "airplay",
        7547 to "tr-069", 8000 to "http-alt", 8008 to "chromecast",
        8009 to "chromecast-tls", 8080 to "http-proxy", 8081 to "http-alt", 8086 to "influxdb", 8088 to "http-alt",
        8443 to "https-alt", 8888 to "http-alt", 9000 to "http-alt", 9090 to "http-alt", 9100 to "jetdirect",
        9200 to "elasticsearch", 9443 to "https-alt", 10000 to "webmin", 11211 to "memcached", 27017 to "mongodb",
        32400 to "plex", 37777 to "dahua-dvr", 49152 to "upnp", 62078 to "iphone-sync",
    )

    val CRITICAL = listOf(
        20, 21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 161, 389, 443, 445, 464, 465, 502, 515, 554, 587,
        623, 631, 636, 873, 993, 995, 1433, 1521, 1883, 2049, 2179, 2375, 3306, 3389, 5432, 5555, 5900, 5901,
        5985, 5986, 6379, 7070, 7547, 8080, 8443, 9100, 9200, 11211, 27017, 37777,
    )

    /** Outside nmap's top 100 but they identify phones / IoT or are high-risk when open. */
    val EXTRA_DISCOVERY = listOf(502, 1883, 2179, 2375, 5555, 5985, 6379, 7547, 9200, 11211, 27017, 37777, 62078)

    val DISCOVERY: List<Int> by lazy { (TopPorts.top(100) + EXTRA_DISCOVERY).distinct().sorted() }

    fun forProfile(p: PortProfile, custom: String = ""): List<Int> = when (p) {
        PortProfile.TOP100 -> TopPorts.top(100)
        PortProfile.TOP1000 -> TopPorts.top(1000)
        PortProfile.CRITICAL -> CRITICAL
        PortProfile.FULL -> (1..65535).toList()
        PortProfile.CUSTOM -> parse(custom)
    }

    /** "22,80,8000-8100" -> sorted unique list */
    fun parse(spec: String): List<Int> = spec.split(',', ' ', ';').filter { it.isNotBlank() }.flatMap { part ->
        val r = part.trim().split('-')
        val a = r[0].toIntOrNull() ?: return@flatMap emptyList()
        val b = r.getOrNull(1)?.toIntOrNull() ?: a
        (minOf(a, b).coerceIn(1, 65535)..maxOf(a, b).coerceIn(1, 65535)).toList()
    }.distinct().sorted()

    fun name(port: Int): String = FRIENDLY[port] ?: TopPorts.names[port] ?: "unknown"
}
