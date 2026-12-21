package com.infrascan.net

import com.infrascan.vuln.Lifecycle

/** Best OS guess from everything a scan learned, strongest evidence first. Returns (os, source). */
object OsGuess {
    private val UBUNTU_SSH = listOf(
        "Ubuntu-3ubuntu13" to "Ubuntu 24.04", "Ubuntu-1ubuntu3" to "Ubuntu 23.10", "Ubuntu-3ubuntu0" to "Ubuntu 22.04",
        "Ubuntu-4ubuntu0" to "Ubuntu 20.04", "Ubuntu-4ubuntu2" to "Ubuntu 16.04",
    )

    fun guess(h: Host): Pair<String, String>? {
        val f = h.facts
        f["cred.os.pretty"]?.let { return it to "SSH login" }
        f["smb.osVersion"]?.split('.')?.mapNotNull { it.toIntOrNull() }?.takeIf { it.size == 3 }?.let { v ->
            return Lifecycle.windowsName(v[0], v[1], v[2]) to "SMB"
        }
        f["smb.lanman"]?.takeIf { "Samba" in it }?.let { return "Linux / Unix ($it)" to "SMB" }
        Gear.identify(h)?.takeIf { !it.weak }?.let { g ->
            // A bare version says little in the OS column: "Ubiquiti firmware 6.5.59".
            g.firmwareLabel?.let { return (if (g.os == null) "${g.vendor} firmware $it" else it) to g.source } ?: g.os?.let { return it to g.source }
        }
        h.extra["sysDescr"]?.let { d -> snmp(d)?.let { return it to "SNMP" } }
        h.openPorts.mapNotNull { it.banner }.forEach { b -> ssh(b)?.let { return it to "SSH banner" } }
        val banners = h.openPorts.mapNotNull { it.banner } + listOfNotNull(h.extra["UPnP server"])
        banners.forEach { b -> header(b)?.let { return it to "service banner" } }
        val ports = h.seenPorts
        val vendor = h.vendor.orEmpty().lowercase()
        val mdns = h.extra["mDNS"].orEmpty()
        when {
            isMacName(h) -> return "Apple macOS" to "name"
            62078 in ports || "_apple-mobdev" in mdns -> return "Apple iOS / iPadOS" to "services"
            "apple" in vendor && (548 in ports || 5900 in ports || "_afpovertcp" in mdns || "_ssh" in mdns) -> return "Apple macOS" to "services"
            "_googlecast" in mdns || 8008 in ports && 8009 in ports -> return "Android TV / Google Cast (Linux)" to "services"
            "raspberry" in vendor -> return "Linux (Raspberry Pi)" to "vendor"
            "espressif" in vendor -> return "ESP32 / ESP8266 firmware" to "vendor"
            135 in ports && 445 in ports -> return "Windows" to "services"
            h.extra["WS-Discovery"] == "Windows computer" -> return "Windows" to "WS-Discovery"
        }
        f["ttl"]?.toIntOrNull()?.let { t -> ttl(t)?.let { return it to "TTL $t" } }
        return null
    }

    private val MAC_NAME = Regex("(?i)(^|[^a-z])(macbook|imac|mac[- ]?mini|mac[- ]?pro|mac[- ]?studio)")

    /** A Mac by its name or model: "Office-MacBook-Pro", "Office-Mac-mini", model "MacBookPro18,3". */
    fun isMacName(h: Host): Boolean = listOfNotNull(h.hostname, h.extra["Model"]).any { MAC_NAME.containsMatchIn(it) }

    fun ttl(t: Int): String? = when (t) {
        in 1..64 -> "Linux / Unix / Android / iOS"
        in 65..128 -> "Windows"
        in 129..255 -> "Network device (Cisco / embedded)"
        else -> null
    }

    fun ssh(b: String): String? {
        if (!b.startsWith("SSH-")) return null
        UBUNTU_SSH.firstOrNull { it.first in b }?.let { return it.second }
        Regex("deb(\\d+)u").find(b)?.let { return "Debian ${it.groupValues[1]}" }
        return when {
            "Ubuntu" in b -> "Ubuntu Linux"
            "Raspbian" in b -> "Raspberry Pi OS"
            "Debian" in b -> "Debian Linux"
            "FreeBSD" in b -> "FreeBSD"
            "OpenSSH_for_Windows" in b -> "Windows (OpenSSH)"
            "dropbear" in b.lowercase() -> "Embedded Linux (Dropbear)"
            "ROSSSH" in b -> "MikroTik RouterOS"
            "Cisco" in b -> "Cisco IOS"
            else -> null
        }
    }

    fun header(b: String): String? = when {
        Regex("Microsoft-Windows/(10|6\\.[0-3])").containsMatchIn(b) -> "Windows"
        "Microsoft-IIS" in b || "Microsoft-HTTPAPI" in b -> "Windows"
        "(Win64)" in b || "(Win32)" in b -> "Windows"
        "(Ubuntu)" in b -> "Ubuntu Linux"
        "(Debian)" in b -> "Debian Linux"
        "(CentOS)" in b -> "CentOS Linux"
        "(Red Hat" in b -> "Red Hat Enterprise Linux"
        "(Raspbian)" in b -> "Raspberry Pi OS"
        Regex("Linux/([0-9]+\\.[0-9]+)").find(b) != null -> "Linux " + Regex("Linux/([0-9]+\\.[0-9]+)").find(b)!!.groupValues[1]
        "Darwin" in b -> "Apple macOS / iOS"
        "MikroTik" in b -> "MikroTik RouterOS"
        else -> null
    }

    fun snmp(d: String): String? = when {
        d.startsWith("Linux ") -> "Linux " + d.split(' ').getOrNull(2).orEmpty().substringBefore('-').ifEmpty { "" }.trim()
        "Windows" in d -> Regex("Windows Version [0-9.]+").find(d)?.value ?: "Windows"
        "Cisco IOS" in d -> Regex("Cisco IOS[^,]*").find(d)?.value ?: "Cisco IOS"
        "RouterOS" in d -> "MikroTik RouterOS"
        "FreeBSD" in d -> "FreeBSD"
        "Darwin" in d -> "Apple macOS"
        "JUNOS" in d -> "Juniper JunOS"
        else -> null
    }
}
