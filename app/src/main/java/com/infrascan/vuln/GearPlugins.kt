package com.infrascan.vuln

import com.infrascan.net.DeviceType
import com.infrascan.net.Gear
import com.infrascan.net.Severity

/**
 * Checks for firewalls, routers, switches and access points (family NETWORK): exposed management, Smart Install,
 * PPTP, Ubiquiti discovery, VPN portals, and the maker advisories that CISA lists as exploited in the wild.
 * Advisories never claim more than the evidence: a firmware match is "version-only", an unknown firmware asks for a check.
 */
object GearPlugins {
    private const val NVD = "https://nvd.nist.gov/vuln/detail/"
    private const val KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

    private val FW = DeviceType.FIREWALL
    private val SW = DeviceType.SWITCH
    private val AP = DeviceType.ACCESS_POINT

    private fun re(p: String) = Regex(p, RegexOption.IGNORE_CASE)

    /** Management ports by name, for the evidence. */
    private val MGMT = linkedMapOf(
        443 to "HTTPS", 4444 to "HTTPS admin", 8443 to "HTTPS", 4443 to "HTTPS", 9443 to "HTTPS", 4343 to "HTTPS admin",
        80 to "HTTP", 8080 to "HTTP", 8000 to "HTTP", 22 to "SSH", 23 to "Telnet", 830 to "NETCONF", 8291 to "Winbox",
        8728 to "RouterOS API", 8729 to "RouterOS API (TLS)", 541 to "FortiManager link",
    )
    private val WEB_ORDER = listOf(443, 8443, 4443, 4444, 9443, 4343, 10443, 80, 8080, 8000, 8888)

    /** A web admin port, leaving out the ports that serve a VPN portal. */
    private fun web(c: Ctx): Hit? {
        val portals = c.ports("gear").toSet()
        val p = WEB_ORDER.firstOrNull { it in c.open && it !in portals } ?: c.host.openPorts.firstOrNull { o ->
            o.port !in portals && (c.isHttp(o) || c.isTls(o.port))
        }?.port ?: return null
        return Hit(p, evidence = "web admin on port $p" + (c.fact("http", p, "title")?.let { " (\"$it\")" } ?: ""))
    }

    /** The first port whose VPN portal or login page has one of these names. */
    private fun portal(c: Ctx, names: Regex): Hit? {
        for (p in (c.ports("gear") + c.ports("http")).distinct()) {
            val path = c.fact("gear", p, "path") ?: c.fact("http", p, "landing")
            val name = c.fact("gear", p, "portal") ?: Gear.portalOf(path) ?: continue
            if (names.containsMatchIn(name)) return Hit(p, evidence = "$name on port $p" + (path?.let { " ($it)" } ?: ""))
        }
        return null
    }

    private class Advisory(
        val id: String,
        val keys: Set<String>,
        val title: String,
        val synopsis: String,
        val solution: String,
        val cves: List<String>,
        val cvss: Double,
        /** Affected firmware as [from, to) ranges; null when the version alone can't decide it (hotfix trains). */
        val affected: List<Pair<String, String>>? = null,
        /** Every release of the matching models is affected: they get no more fixes. */
        val allVersions: Boolean = false,
        val kinds: Set<DeviceType?>? = null,
        val model: Regex? = null,
        /** Report when the firmware could not be read. */
        val whenUnknown: Boolean = true,
        /** The version to judge, when it is not the device's own firmware (a controller application). */
        val version: (Ctx, Gear.Identity) -> String? = { _, g -> g.firmware },
        /** The affected part, when it is seen answering: a VPN portal, the web admin, a port. */
        val component: (Ctx) -> Hit?,
    )

    private fun check(a: Advisory, c: Ctx): List<Hit> {
        val g = Gear.identify(c.host) ?: return emptyList()
        if (g.key !in a.keys || (a.kinds != null && g.kind !in a.kinds)) return emptyList()
        if (a.model != null && listOfNotNull(g.model, c.host.extra["Model"]).none { a.model.containsMatchIn(it) }) return emptyList()
        val comp = a.component(c)
        if (g.weak && comp == null) return emptyList()
        val v = a.version(c, g)
        val inRange: Boolean? = when {
            a.allVersions -> true
            v != null && a.affected != null -> a.affected.any { (lo, hi) -> Version.compare(v, lo) >= 0 && Version.compare(v, hi) < 0 }
            else -> null
        }
        val label = v?.let { "${g.os ?: "version"} $it" }
        val evidence = listOfNotNull(g.name, label, comp?.evidence).joinToString("; ")
        return when (inRange) {
            false -> emptyList()
            true -> listOf(Hit(comp?.port, evidence = evidence, confirmed = false,
                severity = if (comp != null && a.cvss >= 9.0) Severity.CRITICAL else Severity.HIGH,
                detail = if (a.allVersions) "No fixed firmware exists for this model." else "$label is in the affected range."))
            null -> if (!a.whenUnknown && v == null) emptyList() else listOf(Hit(comp?.port, evidence = evidence, confirmed = false,
                severity = if (comp != null) Severity.MEDIUM else Severity.LOW,
                detail = if (v == null) "The firmware version could not be read: compare it with the fixed releases."
                else "Compare $label with the fixed releases."))
        }
    }

    private val ADVISORIES = listOf(
        Advisory("IS-GEAR-FORTIOS-VPN", setOf("fortinet"), "FortiOS SSL-VPN flaws exploited in the wild",
            "FortiGate SSL-VPN bugs let attackers read files and run code without a login (path traversal and heap overflows). They are mass-exploited and used by ransomware groups.",
            "Update FortiOS to 7.4.3, 7.2.7, 7.0.14, 6.4.15, 6.2.16 or later (7.6 is not affected). Turn the SSL-VPN off if it is not used.",
            listOf("CVE-2024-21762", "CVE-2023-27997", "CVE-2022-42475", "CVE-2018-13379"), 9.8,
            affected = listOf("0" to "6.0.18", "6.2.0" to "6.2.16", "6.4.0" to "6.4.15", "7.0.0" to "7.0.14", "7.2.0" to "7.2.7", "7.4.0" to "7.4.3"),
            kinds = setOf(FW)) { c -> portal(c, re("fortigate ssl-vpn")) },
        Advisory("IS-GEAR-FORTIOS-ADMIN", setOf("fortinet"), "FortiOS admin login bypass exploited in the wild",
            "Crafted requests to the FortiGate admin interface give super-admin rights without a password.",
            "Update FortiOS to 7.0.17 or later (7.2.2 or later on 7.2), and allow the admin interface only from trusted admin addresses.",
            listOf("CVE-2024-55591", "CVE-2025-24472", "CVE-2022-40684"), 9.8,
            affected = listOf("7.0.0" to "7.0.17", "7.2.0" to "7.2.2"), kinds = setOf(FW)) { c -> web(c) },
        Advisory("IS-GEAR-SOPHOS", setOf("sophos"), "Sophos Firewall portal flaws exploited in the wild",
            "Bugs in the User Portal and Webadmin allow login bypass, SQL injection and code execution (used in the Asnarök attacks).",
            "Update Sophos Firewall to v19.0 MR2 or later with automatic hotfixes on, and don't expose the User Portal or Webadmin to the internet.",
            listOf("CVE-2022-3236", "CVE-2022-1040", "CVE-2020-12271"), 9.8,
            affected = listOf("0" to "19.0.2"), kinds = setOf(FW)) { c -> portal(c, re("sophos")) ?: web(c) },
        Advisory("IS-GEAR-PANOS-GP", setOf("paloalto"), "PAN-OS GlobalProtect flaws exploited in the wild",
            "GlobalProtect portals and gateways had a command injection that gives root without a login (CVE-2024-3400) and a SAML login bypass.",
            "Update PAN-OS to a fixed release from the Palo Alto advisories (for CVE-2024-3400: 10.2.9-h1, 11.0.4-h1, 11.1.2-h3 or later).",
            listOf("CVE-2024-3400", "CVE-2020-2021"), 10.0) { c -> portal(c, re("globalprotect")) },
        Advisory("IS-GEAR-PANOS-MGMT", setOf("paloalto"), "PAN-OS management login bypass exploited in the wild",
            "The PAN-OS management web interface could be logged into without a password and then used to run commands as root.",
            "Allow the management interface only from trusted admin addresses, and update PAN-OS (for CVE-2024-0012: 10.2.12-h2, 11.0.6-h1, 11.1.5-h1, 11.2.4-h1 or later).",
            listOf("CVE-2024-0012", "CVE-2024-9474", "CVE-2025-0108"), 9.8) { c -> web(c) },
        Advisory("IS-GEAR-SONICOS", setOf("sonicwall"), "SonicOS SSL-VPN and management flaws exploited in the wild",
            "An access-control bug in SonicOS management and SSL-VPN, and an SSL-VPN session bypass, are used by ransomware groups.",
            "Update SonicOS (Gen7 7.1.3-7015 or later, Gen6 6.5.4.15-116n or later), limit management and SSL-VPN to trusted sources, and reset local SSL-VPN passwords.",
            listOf("CVE-2024-40766", "CVE-2024-53704"), 9.3,
            affected = listOf("0" to "5.9.2.14-13o", "6.0" to "6.5.4.15-116n", "7.0" to "7.1.3-7015", "8.0.0" to "8.0.0-8037"),
            kinds = setOf(FW)) { c -> portal(c, re("sonicwall")) ?: web(c) },
        Advisory("IS-GEAR-ASA", setOf("cisco-asa"), "Cisco ASA WebVPN flaws exploited in the wild",
            "The ASA / Firepower remote-access VPN had file read, unauthorised access and code execution bugs, used in the ArcaneDoor and 2025 campaigns.",
            "Update ASA / FTD to a fixed release from Cisco's advisories, and require MFA for remote-access VPN.",
            listOf("CVE-2025-20333", "CVE-2025-20362", "CVE-2024-20353", "CVE-2024-20359", "CVE-2023-20269", "CVE-2020-3452"), 9.9) { c -> portal(c, re("webvpn")) },
        Advisory("IS-GEAR-IOSXE", setOf("cisco-iosxe"), "Cisco IOS XE web UI takeover exploited in the wild",
            "The IOS XE web UI let anyone create an admin account and then run commands as root. Tens of thousands of devices were taken over in 2023.",
            "Turn the HTTP server off ('no ip http server' and 'no ip http secure-server') or update IOS XE (17.9.4a, 17.6.6a, 17.3.8a or later).",
            listOf("CVE-2023-20198", "CVE-2023-20273"), 10.0) { c -> web(c) },
        Advisory("IS-GEAR-WINBOX", setOf("mikrotik"), "MikroTik Winbox file read exploited in the wild",
            "Winbox on RouterOS up to 6.42 lets anyone read files, including the user database with passwords. It was used to build large botnets.",
            "Update RouterOS to 6.42.1 or later (6.40.8 or later on long-term), change all passwords, and allow Winbox only from admin addresses.",
            listOf("CVE-2018-14847"), 9.1, affected = listOf("0" to "6.40.8", "6.41" to "6.42.1")) { c ->
            if (c.has(8291)) Hit(8291, evidence = "Winbox port 8291 open") else null
        },
        Advisory("IS-GEAR-ZYXEL", setOf("zyxel"), "Zyxel firewall flaws exploited in the wild",
            "Zyxel ATP, USG FLEX and VPN firewalls had command injection, buffer overflow and path traversal bugs that need no login.",
            "Update the firewall firmware (ZLD) to 5.39 or later, and don't expose the web admin or VPN to the internet.",
            listOf("CVE-2024-11667", "CVE-2023-28771", "CVE-2023-33009", "CVE-2023-33010", "CVE-2022-30525"), 9.8,
            affected = listOf("4.32" to "5.39"), kinds = setOf(FW)) { c -> web(c) },
        Advisory("IS-GEAR-JWEB", setOf("juniper"), "Juniper J-Web flaws exploited in the wild",
            "Chained J-Web bugs on SRX firewalls and EX switches let anyone upload a file and run code without a login.",
            "Update Junos OS to a fixed release, or turn J-Web off (or allow it only from trusted hosts).",
            listOf("CVE-2023-36844", "CVE-2023-36845", "CVE-2023-36846", "CVE-2023-36847", "CVE-2023-36851"), 9.8,
            kinds = setOf(FW, SW)) { c -> web(c) },
        Advisory("IS-GEAR-CHECKPOINT", setOf("checkpoint"), "Check Point VPN file read exploited in the wild",
            "Gateways with Remote Access VPN or Mobile Access let anyone read files, including password hashes.",
            "Install the Check Point hotfix for CVE-2024-24919 and reset the passwords of local accounts.",
            listOf("CVE-2024-24919"), 8.6) { c -> portal(c, re("check point")) },
        Advisory("IS-GEAR-WATCHGUARD", setOf("watchguard"), "WatchGuard Firebox flaws exploited in the wild",
            "Fireware OS had bugs in the web UI and the IKEv2 VPN that let attackers run code without a login.",
            "Update Fireware OS to the latest release (2025.1.1, 12.11.4 or later), and don't expose the web UI to the internet.",
            listOf("CVE-2025-9242", "CVE-2022-26318", "CVE-2022-23176"), 9.8, kinds = setOf(FW)) { c -> web(c) },
        Advisory("IS-GEAR-CITRIX", setOf("citrix"), "NetScaler Gateway flaws exploited in the wild",
            "Citrix Bleed, Citrix Bleed 2 and older NetScaler bugs leak session tokens or run code without a login.",
            "Update NetScaler ADC / Gateway to a supported fixed release and end all active sessions after the update.",
            listOf("CVE-2025-5777", "CVE-2025-6543", "CVE-2023-4966", "CVE-2023-3519", "CVE-2019-19781"), 9.8) { c ->
            portal(c, re("netscaler")) ?: web(c)
        },
        Advisory("IS-GEAR-IVANTI", setOf("ivanti"), "Ivanti Connect Secure flaws exploited in the wild",
            "Ivanti (Pulse) Connect Secure had login bypass, command injection and buffer overflow bugs used by state groups.",
            "Update Ivanti Connect Secure to 22.7R2.6 or later and run Ivanti's Integrity Checker Tool.",
            listOf("CVE-2025-22457", "CVE-2025-0282", "CVE-2024-21887", "CVE-2023-46805"), 9.1) { c -> portal(c, re("ivanti")) ?: web(c) },
        Advisory("IS-GEAR-UNIFI-LOG4J", setOf("ubiquiti"), "UniFi Network controller with Log4Shell",
            "UniFi Network before 6.5.54 includes Log4j with the Log4Shell bug: a crafted text logged by the controller runs code.",
            "Update the UniFi Network application to 6.5.55 or later.",
            listOf("CVE-2021-44228"), 10.0, affected = listOf("0" to "6.5.54"), whenUnknown = false,
            version = { c, _ -> c.f.entries.firstOrNull { it.key.startsWith("unifi.") && it.key.endsWith(".version") }?.value }) { c ->
            c.ports("unifi").firstOrNull()?.let { p -> Hit(p, evidence = "UniFi Network ${c.fact("unifi", p, "version")} on port $p") }
        },
        Advisory("IS-GEAR-AX21", setOf("tplink"), "TP-Link Archer AX21 command injection exploited in the wild",
            "A command injection in the AX21 web management needs no login and is used by Mirai botnets.",
            "Update the router firmware to 1.1.4 Build 20230219 or later.",
            listOf("CVE-2023-1389"), 8.8, affected = listOf("0" to "1.1.4 Build 20230219"), model = re("ax21|ax1800")) { c -> web(c) },
        Advisory("IS-GEAR-DLINK-EOL", setOf("dlink"), "D-Link end-of-life router with remote code execution",
            "These D-Link routers run commands sent to their web page without a login, and D-Link no longer fixes them.",
            "This model gets no more updates: replace it.",
            listOf("CVE-2019-16920"), 9.8, allVersions = true, model = re("dir-655|dir-866l|dir-652|dhp-1565")) { c -> web(c) },
    )

    /** Every CVE the advisories name; a test checks they are all in CISA's list. */
    val ADVISORY_CVES: List<String> get() = ADVISORIES.flatMap { it.cves } + "CVE-2018-0171"

    val ALL: List<Plugin> by lazy {
        listOf(
            Plugin("IS-GEAR-SMI", Family.NETWORK, Severity.CRITICAL, "Cisco Smart Install open",
                "Port 4786 (Cisco Smart Install) accepts connections. Smart Install has no login: anyone on the network can copy or " +
                    "replace the switch configuration and firmware, and CVE-2018-0171 gives remote code execution. Attackers scan for it.",
                "Run 'no vstack' on the switch to turn Smart Install off, and block port 4786.",
                seeAlso = listOf(NVD + "CVE-2018-0171", KEV), cves = listOf("CVE-2018-0171"), cvss = 9.8, exploitability = 0.9,
            ) { c -> if (c.has(4786)) listOf(Hit(4786, evidence = "TCP 4786 accepts connections")) else emptyList() },
            Plugin("IS-GEAR-MGMT", Family.NETWORK, Severity.LOW, "Network gear management reachable",
                "The admin interfaces of this firewall, switch or access point answer from this network. Management should only be " +
                    "reachable from a separate admin network.",
                "Allow management (web, SSH, Telnet, SNMP, Winbox) only from an admin VLAN or trusted addresses.", cvss = 3.1,
            ) { c ->
                val g = Gear.identify(c.host)
                val kind = g?.kind ?: c.host.type
                if (kind !in setOf(FW, SW, AP)) return@Plugin emptyList()
                val open = MGMT.keys.filter { c.has(it) }
                if (open.isEmpty()) emptyList()
                else listOf(Hit(open.first(), evidence = listOfNotNull(g?.name, open.joinToString(", ") { "${MGMT[it]} $it" }).joinToString(": ")))
            },
            Plugin("IS-GEAR-ROSAPI", Family.NETWORK, Severity.MEDIUM, "RouterOS API without encryption",
                "The MikroTik API on port 8728 sends the login and every command in cleartext.",
                "Disable the 'api' service or use 'api-ssl' (8729), allowed only from admin addresses.", cvss = 5.3,
            ) { c -> if (c.has(8728)) listOf(Hit(8728, evidence = "TCP 8728 open")) else emptyList() },
            Plugin("IS-GEAR-PPTP", Family.NETWORK, Severity.MEDIUM, "PPTP VPN enabled",
                "PPTP relies on MS-CHAPv2, which can be cracked offline; captured VPN traffic can then be decrypted.",
                "Replace PPTP with IKEv2/IPsec, WireGuard or OpenVPN.", cvss = 5.9,
            ) { c -> if (c.has(1723)) listOf(Hit(1723, evidence = c.banner(1723)?.take(80) ?: "TCP 1723 open")) else emptyList() },
            Plugin("IS-GEAR-UBNT", Family.NETWORK, Severity.LOW, "Ubiquiti discovery service answers",
                "UDP 10001 tells anyone the model, firmware, name and MAC of the device, and has been abused to amplify DDoS attacks.",
                "Turn off the discovery service in the device settings, or block UDP 10001 from user networks.", cvss = 3.7,
            ) { c ->
                if (c.f.keys.none { it.startsWith("ubnt.") }) return@Plugin emptyList()
                listOf(Hit(10001, evidence = listOfNotNull(c.f["ubnt.model"] ?: c.f["ubnt.platform"], c.f["ubnt.firmware"]).joinToString(", ")))
            },
            Plugin("IS-GEAR-VPN", Family.NETWORK, Severity.INFO, "VPN or admin portal",
                "A remote-access or admin portal answers here. Portals are the most attacked part of firewalls: keep the firmware current and require MFA.",
                "Make sure the portal is meant to be reachable from this network, is up to date and requires MFA.",
            ) { c ->
                c.ports("gear").mapNotNull { p -> c.fact("gear", p, "portal")?.let { Hit(p, evidence = "$it (${c.fact("gear", p, "path")})") } }
            },
            Plugin("IS-GEAR-INTERCEPT", Family.NETWORK, Severity.INFO, "The network answers ports for every address",
                "These ports answered even at addresses where no device lives, so a firewall or proxy in the path answers them " +
                    "(for example an FTP or web proxy). SherSec left them out of the other devices' results.",
                "Nothing to fix if the proxy is intended. Otherwise check the firewall's proxy and transparent rules.",
            ) { c -> c.host.extra[Gear.INTERCEPTED]?.let { listOf(Hit(null, evidence = "ports $it")) } ?: emptyList() },
        ) + ADVISORIES.map { a ->
            Plugin(a.id, Family.NETWORK, Severity.HIGH, a.title, a.synopsis, a.solution,
                seeAlso = listOf(KEV) + a.cves.take(3).map { NVD + it }, cves = a.cves, cvss = a.cvss, exploitability = 0.9) { c -> check(a, c) }
        }
    }
}
